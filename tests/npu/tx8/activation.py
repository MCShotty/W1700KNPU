"""Offline EN7581 boot and first-start test. No synthetic worker acknowledgments.

Initial exchanges use the compiled control clients and host RRO oracle.
The patched Linux provider issues the last 38 cold commands and all live reset
operations. The radio inputs and MCU completions are modeled. MMIO is
register storage only. There is no radio, DMA transfer or physical interrupt.
"""

import argparse
import ctypes as C
import errno
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / p) for p in ("tools", "tests/npu", "tests")]
sys.dont_write_bytecode = True
os.environ.setdefault("NPU_EMULATION_TIMEOUT_US", "120000000")
import unicorn as u
from unicorn import riscv_const as rv
import test_npu_raw_pair as raw
import test_rro_wire_native_pair as rro
import test_mt7996_bootstrap_sequence as wlan
from test_provider_plan_native import ProviderRequest
from emulation_layout import STATE
from test_bootstrap_native import ADM
from test_firmware_mailbox_dispatch import MBOX, DISPATCH
from test_firmware_memory_layout import STACK_TOPS
from test_firmware_stop_counterexample import END
from test_multihart_cold_boot import STARTUPS
import host as linux
import tx8_candidate
from control import Control
from meter import Meter, report


def digest(p):
    return sha256(p.read_bytes()).hexdigest()


class Peer(ProviderRequest):
    def message(self, words, **kwargs):
        if not getattr(self, "measure", False):
            return super().message(words, **kwargs)
        before = self.counter.read()
        reply = super().message(words, **kwargs)
        name = f"control-{words[5]}" if len(words) == 20 else f"bootstrap-{words[1]}"
        self.costs.append(
            (words[16] if len(words) == 20 else 0, name, self.counter.read() - before)
        )
        return reply

    def register_model(self, address, write):
        if 0x1FB50000 <= address < 0x1FB60000:
            return "FE register storage"
        return super().register_model(address, write)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for base in range(0x1FB50000, 0x1FB60000, 0x1000):
            if not any(a <= base <= b for a, b, _ in self.cpu.mem_regions()):
                self.cpu.mem_map(base, 4096)


def test_ppe(h, lib):
    address = h.request_address
    before = len(h.mmio)
    init = linux.exchange(lib, h, address, "PPE_HW_NAT_INIT")
    assert init["flags"] == "0x2801" and init["reply"] == "0x2807" and init["linux_rc"] == 0
    applied = [
        e
        for e in h.mmio[before:]
        if e["kind"] == "mmio-write" and e["address"].startswith("0x1fb5")
    ]
    assert any(e["address"] == "0x1fb50e04" and e["value"] for e in applied)
    packet = init["request"]
    before = len(h.mmio)
    refusals = 0
    for flags, length, buffer in (
        (1, 28, address),
        (0x2801, 24, address),
        (0x2801, 28, address + 4),
        (0x802, 28, address),
        (0x2801, 32, address),
    ):
        reply = h.message(packet, address=buffer, flags=flags, length=length)
        refusals += 1
        assert not reply["reads"] and not (reply["flags"] & 0x1C)
    for k, v in [(0, 2), (1, 3), (1, 4), (2, 1), (3, 1), (4, 2), (5, 2), (6, 1)]:
        refusals += 1
        bad = packet.copy()
        bad[k] = v
        assert h.message(bad, flags=0x2801)["flags"] == 0x2803
    # Linux statistics setup carries a host DMA address in stats_info.foe_stats_addr.
    stats = [1, 4, 0, 0x88000000, 0, 0, 0]
    assert h.message(stats, flags=0x2801)["flags"] == 0x2803
    refusals += 1
    assert not any(e["address"].startswith("0x1fb5") for e in h.mmio[before:])
    stop = linux.exchange(lib, h, address, "PPE_DEINIT")
    assert stop["linux_rc"] == 0 and stop["reply"] == "0x2807"
    return dict(
        linux_init=init,
        linux_deinit=stop,
        register_writes=len(applied),
        refusals=refusals,
    )


def boot(pair, publication, driver, work, result):
    code, data = [(publication / f).read_bytes() for f in ("CODE-copied.bin", "DATA-published.bin")]
    (addr,) = struct.unpack_from("<I", data, 0x6328)
    h, paths, files, m = raw.load(pair, factory=partial(Peer, request=addr), published=(code, data))
    h.hart = 0
    h.cpu.context_restore(h.fresh)
    assert h.reset() == 0x8400420A

    lib = linux.build_host(work, driver)
    result["deadline_controls"] = lib.deadline_controls()
    assert result["deadline_controls"] == 6
    h.driver = driver
    version = linux.exchange(lib, h, addr, "WLAN_VERSION")
    assert version["linux_rc"] == 0 and version["reply_words"][2] == 0x457
    result["before_discovery"] = test_ppe(h, lib)
    h.costs = []
    h.counter = Meter(h.cpu, work)
    h.measure = True
    host = raw.composition.control.Host(paths)
    assert raw.composition.control.exchange(host, h)[0] == 1
    raw.composition.boot.setup(h, run_clear=True)
    raw.composition.control.advance(host, h)
    h.finish_coordinator()
    for i in range(1, 8):
        h.worker(i)
    h.on_core0()
    assert raw.composition.control.exchange(host, h)[0] == 1

    assert rro.words(h.cpu.mem_read(STATE, 104)) == [1, 0, 0, 0, 0] + [1] * 8 + [0] * 13
    h.measure = False
    h.counter.close()
    assert len(h.costs) == 10
    result["parked"] = test_ppe(h, lib)
    h.parked_client = bytes(host.state)
    return h, files


def w32(cpu, addr, val):
    cpu.mem_write(addr, struct.pack("<I", val))


def rd(cpu, addr):
    return struct.unpack("<I", cpu.mem_read(addr, 4))[0]


def isolate(cpu):
    """Copy memory without installing, replacing or skipping any guest instructions."""
    other = u.Uc(u.UC_ARCH_RISCV, u.UC_MODE_RISCV32)
    for lo, hi, perm in cpu.mem_regions():
        other.mem_map(lo, hi + 1 - lo, perm)
        other.mem_write(lo, bytes(cpu.mem_read(lo, hi + 1 - lo)))
    return other


def watch_clear(cpu, inode, result):
    # Copy just one real interior store. Corrupt only the separate machine,
    # after the original store, before the RV32 readback. The live execution
    # must independently complete all 1026 writes.
    store = inode["npu_emulation_inode_e196_store"]
    publish = inode["npu_emulation_inode_publish"]
    result["icv_stores"] = 0

    def visit(machine, pc, size, data):
        index = result["icv_stores"]
        addr = machine.reg_read(rv.UC_RISCV_REG_A5)
        assert addr == 0x3E8BC470 + index * 4
        result["icv_stores"] += 1
        if index != 1:
            return
        peer = isolate(machine)
        peer.context_restore(machine.context_save())
        peer.emu_start(pc, publish, count=100)
        assert peer.reg_read(rv.UC_RISCV_REG_PC) == publish and rd(peer, addr) == 0
        w32(peer, addr, 1)
        ret = peer.reg_read(rv.UC_RISCV_REG_RA)
        peer.emu_start(publish, ret, count=100000)
        assert peer.reg_read(rv.UC_RISCV_REG_PC) == ret and peer.reg_read(rv.UC_RISCV_REG_A0) == 0
        assert rd(peer, inode["npu_emulation_inode_state"] + 8) == 1
        assert rd(peer, STATE + 16) == 1 and rd(peer, ADM) == 1 and rd(peer, STATE + 8) == 0
        result["bad_icv_readback_rejected"] = True

    return cpu.hook_add(u.UC_HOOK_CODE, visit, begin=store, end=store)


def watch_readback(cpu, files, component, publish, result):
    # Corrupt only a clone between the real store and checked publication.
    # The third publication is inside the bulk loop, past initial metadata.
    pc = raw.image.symbols(files[component])[publish]
    calls = 0

    def visit(machine, start, size, data):
        nonlocal calls
        calls += 1
        if calls != 3:
            return
        addr = machine.reg_read(rv.UC_RISCV_REG_A0)
        width = machine.reg_read(rv.UC_RISCV_REG_A1)
        assert width in (1, 2, 4)
        probe = isolate(machine)
        probe.context_restore(machine.context_save())
        probe.mem_write(addr, bytes([probe.mem_read(addr, 1)[0] ^ 1]))
        ret = probe.reg_read(rv.UC_RISCV_REG_RA)
        probe.emu_start(start, ret, count=2000000)
        assert probe.reg_read(rv.UC_RISCV_REG_PC) == ret
        assert probe.reg_read(rv.UC_RISCV_REG_A0) == 0
        assert rd(probe, STATE + 16) == 1 and rd(probe, ADM) == 1
        assert rd(probe, STATE + 4) == rd(probe, STATE + 8) == 0
        result[component + "_bad_readback_rejected"] = True

    handle = cpu.hook_add(u.UC_HOOK_CODE, visit, begin=pc, end=pc)

    def finish():
        cpu.hook_del(handle)
        assert result[component + "_bad_readback_rejected"]
        return calls

    return finish


class Live:
    def __init__(self, h, work):
        self.work = work
        self.h = h
        self.c = isolate(h.cpu)
        c = self.c
        c.mem_map(0x48000000, 0xC00000)
        c.mem_write(0x48000000, b"\xa5" * 0xC00000)
        self.contexts = h.contexts.copy()
        self.costs = h.costs.copy()
        self.meter = Meter(c, work)
        self.hart = 0
        c.context_restore(self.contexts[0])
        for pc in (0x84004212, 0x840048F4):
            c.hook_add(u.UC_HOOK_CODE, self.stub, begin=pc, end=pc)
        c.hook_add(u.UC_HOOK_MEM_READ, self.clear, begin=MBOX, end=MBOX)
        c.hook_add(u.UC_HOOK_MEM_READ, self.lock, begin=0x1EC03000, end=0x1EC030FF)

    def fork(self):
        # Cloning the register and memory state creates a disposable guest.
        # The host control and all ownership records in the live run stay untouched.
        other = object.__new__(Live)
        other.h = self.h
        other.c = isolate(self.c)
        other.contexts = self.contexts.copy()
        other.hart = 0
        other.c.hook_add(u.UC_HOOK_MEM_READ, other.clear, begin=MBOX, end=MBOX)
        other.costs = []
        other.meter = Meter(other.c, self.work)
        return other

    def stub(self, c, pc, n, _):
        c.reg_write(rv.UC_RISCV_REG_A0, self.hart if pc == 0x84004212 else 0)
        c.reg_write(rv.UC_RISCV_REG_PC, c.reg_read(rv.UC_RISCV_REG_RA))

    def clear(self, c, *args):
        w32(c, MBOX, 0)

    def lock(self, c, op, a, size, value, ctx):
        w32(c, a, 0x10000 | (self.hart << 8))

    def msg(self, words, flags=1):
        c = self.c
        start_count = self.meter.read()
        c.context_restore(self.contexts[0])
        c.mem_write(self.h.request_alias, rro.packed(words))
        w32(c, MBOX + 0x30, self.h.request_address)
        w32(c, MBOX + 0x34, len(words) * 4)
        w32(c, MBOX + 0x3C, flags)
        for reg, val in [
            (rv.UC_RISCV_REG_SP, STACK_TOPS[0] - 0x1000),
            (rv.UC_RISCV_REG_RA, END),
            (rv.UC_RISCV_REG_A0, 8),
            (rv.UC_RISCV_REG_MSTATUS, 0),
        ]:
            c.reg_write(reg, val)
        try:
            start = time.monotonic()
            pc = DISPATCH
            for _ in range(180):
                c.emu_start(pc, END, timeout=10000000)
                pc = c.reg_read(rv.UC_RISCV_REG_PC)
                if pc == END:
                    break
                print(
                    "slow",
                    words[11:14],
                    round(time.monotonic() - start),
                    hex(pc),
                    flush=True,
                )
        finally:
            pc = c.reg_read(rv.UC_RISCV_REG_PC)
            if pc != END:
                print(
                    "stalled at",
                    hex(pc),
                    hex(c.reg_read(rv.UC_RISCV_REG_RA)),
                    flush=True,
                )
        assert pc == END
        assert c.reg_read(rv.UC_RISCV_REG_SP) == STACK_TOPS[0] - 0x1000
        assert rd(c, MBOX + 0x3C) == flags | 6
        count = self.meter.read() - start_count
        assert count > 0
        if len(words) == 64:
            name = "rro-" + str(words[6])
            seq = words[5]
        elif words[1] == 1:
            name = f"cold-{words[11]:02x}-{words[12]}"
            seq = words[6]
        else:
            seq, name = words[16], "status"
        self.costs.append((seq, name, count))
        if 296 <= seq <= 349:
            print("Mailbox", seq, name, count, flush=True)
        return rro.words(c.mem_read(self.h.request_alias, len(words) * 4))

    def seq(self):
        return rd(self.c, 0x3E906390) + 1

    def setup(self, files, result):
        c = self.c
        boot, high, nonce, nhi, _ = rro.words(c.mem_read(0x3E906380, 20))
        mailbox = [self.h.request_address + i * 256 for i in range(8)]
        tx = [0x96000000 + i * 0x100000 for i in range(6)]
        event = 0x97000000
        for i, span in enumerate(tx):
            c.mem_map(span - 0x40000000, 0x20000 if i < 2 else 0x40000)
        commands = [(0x1F, 0x100, 0x20000000), (0x1F, 0x101, 0x100000)]
        commands += [(0x1F, 0x102 + i, x) for i, x in enumerate(mailbox)]
        commands += [(0x1F, 0x110, event)]
        commands += [(0x1F, 0x10A + i, x) for i, x in enumerate(tx)]

        def command(cmd):
            while self.seq() in [7, 17, 18]:
                rsp = self.msg(
                    [
                        0x3F,
                        0,
                        0x3243514E,
                        2,
                        80,
                        3,
                        1,
                        nonce,
                        nhi,
                        *([0] * 7),
                        self.seq(),
                        boot,
                        high,
                        0,
                    ]
                )
                assert rsp[9:16] == [0, 39, 255, 0, 0, 0, 0], rsp
            words = [
                0x3F,
                1,
                0x3253434E,
                2,
                80,
                1,
                self.seq(),
                nonce,
                nhi,
                boot,
                high,
                *cmd,
                *([0] * 6),
            ]
            if hasattr(self, "control"):
                self.control.call("cold_command", *cmd)
                sent, out = self.control.calls[-1]
                assert sent == words
            else:
                out = self.msg(words)
            if words[6] >= 327:
                print("Completed setup sequence", words[6], flush=True)
            assert out[:2] == words[:2] and out[3:13] == words[3:13] and not any(out[15:])
            assert out[2] == 0x3252434E and out[14] == 0, (cmd, out)

        for cmd in commands:
            command(cmd)
        assert self.seq() == 25
        rsp = self.msg(
            [
                0x3F,
                0,
                0x3243514E,
                2,
                80,
                3,
                1,
                nonce,
                nhi,
                *([0] * 7),
                self.seq(),
                boot,
                high,
                0,
            ]
        )
        assert rsp[9:16] == [0, 39, 255, 0, 0, 0, 0], rsp
        native = rro.words(c.mem_read(0x3E906220, 48))
        plan = [
            0x11223344,
            0xDEADBEEF,
            0x55667788,
            0x9ABCDEF0,
            boot,
            high,
            nonce,
            nhi,
            1,
            0,
        ]
        plan += [word for address in mailbox for word in (address, 256)]
        plan += [
            word
            for i, address in enumerate(tx)
            for word in (address, 0x20000 if i < 2 else 0x40000)
        ]
        plan += [event, 8192, *native, 0x20000000, 0x100000]
        broker = raw.image.symbols(files["rro-wire"])["npu_emulation_rro_session_state"]
        self.broker = broker
        self.plan = rro.packed(plan)
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            exe = d / "oracle"
            subprocess.run(
                [
                    "gcc",
                    "-O2",
                    "-I",
                    "firmware/npu",
                    "firmware/npu/rro-lifetime.c",
                    "firmware/npu/rro-wire.c",
                    rro.HELPER,
                    "-o",
                    exe,
                ],
                check=True,
            )
            oracle = rro.Oracle(exe, rro.packed(plan), d)
            try:
                for op, num in ((1, 1), (2, 139), (3, 129), (4, 1)):
                    for i in range(num):
                        req, journal = oracle.request(op, self.seq(), i, 0)
                        out = self.msg(rro.words(req))
                        rro.reply(req, rro.packed(out))
                        assert (
                            c.mem_read(broker + oracle.layout["owner_offset"], len(journal))
                            == journal
                        )
                        if not i % 32:
                            print("rro", op, i, self.seq(), flush=True)
            finally:
                oracle.close(True)
        self.journal_offset = oracle.layout["owner_offset"]
        self.control = Control(
            self, self.plan, journal, self.h.parked_client, self.h.driver, self.work
        )
        self.control.compare()
        result["early_resets_deferred"] = 0
        for offset, value in [
            (0xA0, 0x83040000),
            (0xA4, 1024),
            (0xB0, 0x83A80000),
            (0xB4, 1024 if result["revision"] == "r6" else 512),
            (0x180, 0x83038000),
            (0x190, 0x8303C000),
        ]:
            w32(c, 0x1EC0D000 + offset, value)
        change = dict(zip(wlan.A, tx))
        change[wlan.TXFREE] = event
        txbuf = watch_readback(c, files, "cold-tx-buffer", "npu_emulation_txbuf_publish", result)
        txdone = watch_readback(c, files, "cold-txdone", "npu_emulation_desc10_publish", result)
        watch = watch_clear(c, raw.image.symbols(files["cold-inode"]), result)
        for item in wlan.expected(True, 2):
            if item["kind"] != "message":
                continue
            # Try before the first command and between every pair. Each refusal
            # must preserve the ticket, journal, sequence and mailbox.
            ticket = C.c_uint32(0)
            serial = self.control.lib.serial()
            self.control.call("reset_slot", 0, 1, C.byref(ticket), expected=-errno.EAGAIN)
            assert not ticket.value and self.control.lib.serial() == serial == self.seq() - 1
            assert len(self.control.calls) == result["early_resets_deferred"]
            self.control.compare()
            result["early_resets_deferred"] += 1
            cmd = (item["word0"], item["api"], change.get(item["value"], item["value"]))
            command(cmd)
        c.hook_del(watch)
        result["txbuf_publications"] = txbuf()
        result["txdone_publications"] = txdone()
        assert result["txbuf_publications"] == 53260 and result["txdone_publications"] == 25606
        assert result["icv_stores"] == 1026 and result["bad_icv_readback_rejected"]
        assert self.seq() == 334
        assert len(self.control.calls) == result["early_resets_deferred"] == 38
        self.control.compare()
        result["provider_cold_commands"] = len(self.control.calls)
        assert len(self.costs) == 339
        result["model_exchanges"] = len(self.costs)
        result["rro_journal_compares"] = 270


def run_until(cpu, context, target):
    cpu.context_restore(context)
    pc = cpu.reg_read(rv.UC_RISCV_REG_PC)
    if pc == target:
        cpu.emu_start(pc, END, count=1)
        pc = cpu.reg_read(rv.UC_RISCV_REG_PC)
    cpu.emu_start(pc, target, timeout=5000000)
    assert cpu.reg_read(rv.UC_RISCV_REG_PC) == target, hex(cpu.reg_read(rv.UC_RISCV_REG_PC))
    return cpu.context_save()


def exercise_gate(live, result):
    h, c = live.h, live.c
    window = h.raw_cold_ring_gate[1]
    poll = h.rv.symbols["npu_barrier_poll"]
    cold = h.rv.symbols["npu_emulation_cold_setup_state"]
    # Fault injections run on isolated copies of the actual pre-release
    # guest, never on the success path. No completion is injected anywhere.
    controls = {
        "missing_inode": (cold + 404, 1),
        "invalid_rro": (live.broker, 0),
        "lost_worker": (STATE + 20 + 7 * 4, 0),
        "deferred_irq": (ADM + 20, 1),
        "overlap": (0x1EC0D0B0, 0x83040000),
        "mailbox_alias": (0x1EC0D0A0, 0x83000000),
        "wrong_primary_depth": (0x1EC0D0A4, 512),
        "wrong_depth": (0x1EC0D0B4, 512 if result["revision"] == "r6" else 1024),
        "stale_boot": (cold + 16, 0),
    }
    if result["revision"] == "r6":
        # The extra 512 host entries consume 0x1a000 more bytes. Put RX0 at
        # the old end to ensure the full enlarged interval is protected.
        controls["upper_ring_tail_alias"] = (0x1EC0D180, 0x83A9A000)
        # npu_cold_setup.tx2_register, the accepted HIF2 address.
        assert rd(c, cold + 388) == 0x200D8450
        controls["single_hif"] = (cold + 388, 0x200D4450)
    for label, (address, value) in controls.items():
        guest = isolate(c)
        assert rd(guest, address) != value
        w32(guest, address, value)
        run_until(guest, live.contexts[0], window)
        assert not rd(guest, STATE + 4) and not rd(guest, STATE + 8) and rd(guest, ADM) == 1, label
        assert not rd(guest, 0x3E904708), label
    result["blocked_start"] = list(controls)

    def resume(hart, stop):
        live.hart = hart
        live.contexts[hart] = run_until(c, live.contexts[hart], stop)

    resume(0, window)
    assert rd(c, STATE + 4) == 1 and not rd(c, STATE + 8)
    resume(0, window)
    assert rd(c, STATE + 52) == 1
    for i in range(1, 8):
        if i == 7:
            resume(0, window)
            assert rd(c, STATE + 8) == 0 and rd(c, ADM) == 1 and rd(c, 0x3E904708) == 0
        resume(i, poll)
        assert rd(c, STATE + 52 + 4 * i) == 1
    # End immediately after the unmodified native start-word store.
    resume(0, 0x8400E38E)
    barrier = rro.words(c.mem_read(STATE, 104))
    assert barrier == [1, 1, 1, 1, 0] + [1] * 16 + [0] * 5
    assert rd(c, ADM) == 0 and rd(c, 0x3E904708) == 1
    assert rro.words(c.mem_read(0x3E90470C, 16)) == [
        0x4303C000,
        0x43038000,
        0x43A80000,
        0x43040000,
    ]
    result.update(
        ready=sum(barrier[13:21]),
        armed=barrier[2],
        released=barrier[1],
        admission_closed=rd(c, ADM),
        start=rd(c, 0x3E904708),
        drains=barrier[-5:],
    )
    print("Started", result["ready"], "workers", flush=True)
    # Run through each worker adapter to its stock continuation.
    continued = []
    for i in range(1, 8):
        live.hart = i
        c.context_restore(live.contexts[i])
        targets = [pc for pc in STARTUPS[i][2:] if pc]
        handles = [
            c.hook_add(u.UC_HOOK_CODE, lambda cpu, *args: cpu.emu_stop(), begin=pc, end=pc)
            for pc in targets
        ]
        c.ctl_flush_tb()
        c.emu_start(poll, END, count=1000, timeout=1000000)
        for handle in handles:
            c.hook_del(handle)
        pc = c.reg_read(rv.UC_RISCV_REG_PC)
        assert pc in targets, (i, hex(pc))
        continued.append(hex(pc))
        if i == 2 and result["revision"] == "r6":
            from triband.cdm4 import started_worker

            # Exercise the ordinary handoff using the real initialized rings.
            # Keep the modeled FE input out of the live reset/drain tests.
            shadow = isolate(c)
            shadow.context_restore(c.context_save())
            result["cdm4_startup"] = started_worker(shadow)
    result["worker_continuations"] = continued
    live.hart = 0
    refuse_invalid_resets(live, result)
    exercise_resets(live, result)
    # Use the Linux provider's actual close request (it carries the original
    # epoch). Its acknowledgement must stop admission without recycling DMA.
    live.control.call("close_session")
    live.control.compare()
    sent = len(live.control.calls)
    live.control.call("close_session")
    assert len(live.control.calls) == sent
    assert rd(c, STATE) == 2 and rd(c, ADM) == 1
    assert rd(c, STATE + 4) == rd(c, STATE + 8) == 1
    assert rro.words(c.mem_read(STATE + 84, 20)) == [0] * 5
    result["closed_epoch"] = rd(c, STATE)
    post = live.fork()
    seq = post.seq()
    late = rro.probe(live.plan, rro.RESET, seq, [(10, 0), (11, 2), (12, 1156), (13, 3), (14, 0)])
    assert post.msg(rro.words(late))[7] == 5 and post.seq() == seq
    assert rd(post.c, ADM) == 1 and rd(post.c, STATE) == 2 and rd(post.c, STATE + 8) == 1
    post.meter.close()
    result["reset_after_close_refused"] = True


def refuse_invalid_resets(live, result):
    """Negative copies include the native mailbox and actual live journal."""
    # Shared host/guest state must be identical before and after each refusal.
    invalid = {
        "missing_worker": (STATE + 52 + 7 * 4, 0),
        "unarmed": (STATE + 8, 0),
        "wrong_epoch": (STATE, 2),
        "closed_admission": (ADM, 1),
        "deferred_irq": (ADM + 20, 1),
        "stale_boot": (0x3E906380, 0),
    }
    seq = live.seq()
    fields = [(10, 0), (11, 1), (12, 130), (13, 3), (14, 0)]
    valid = rro.words(rro.probe(live.plan, rro.RESET, seq, fields))
    cases = {key: (valid, edit, 5) for key, edit in invalid.items()}
    for label, index, value, status in (
        ("replay", 5, seq - 1, 4),
        ("gap", 5, seq + 1, 4),
        ("identity", 8, 1, 3),
        ("ticket", 20, 131, 5),
        ("generation", 19, 2, 5),
    ):
        bad = valid.copy()
        bad[index] = value
        cases[label] = (bad, None, status)
    for phase in (rro.MCU_BEGIN, rro.MCU_COMPLETE):
        cases[f"early_mcu_{phase}"] = (
            rro.words(rro.probe(live.plan, phase, seq, fields[:3])),
            None,
            5,
        )
    # These inject errors into separate, disposable machines. No fault
    # latch is ever cleared to make a positive transaction pass.
    for label, (request, edit, status) in cases.items():
        peer = live.fork()
        c = peer.c
        if edit:
            assert rd(c, edit[0]) != edit[1]
            w32(c, *edit)
        before = bytes(c.mem_read(live.broker, 30588))
        payload = bytes(c.mem_read(0x48000000, 0xC00000))
        response = peer.msg(request)
        rro.reply(rro.packed(request), rro.packed(response), status)
        assert c.mem_read(live.broker, 30588) == before and peer.seq() == seq, label
        assert c.mem_read(0x48000000, 0xC00000) == payload, label
        peer.meter.close()
    result["refused_resets"] = list(cases)

    # A wrong table binding must fail before the first write and retain
    # the possible operation. An MCU failure cannot grant a new generation.
    for kind in ("wrong_table", "negative_mcu"):
        peer = live.fork()
        c = peer.c
        if kind == "wrong_table":
            w32(c, 0x3E901FDC, 0x48010000)
            c.mem_write(0x48000000, b"\x55" * 8192)
            assert peer.msg(valid)[7] != 0
            assert c.mem_read(0x48000000, 8192) == b"\x55" * 8192
        else:
            assert peer.msg(valid)[7] == 0
            begin = rro.probe(live.plan, rro.MCU_BEGIN, seq + 1, fields[:3])
            assert peer.msg(rro.words(begin))[7] == 0
            error = rro.probe(live.plan, rro.MCU_COMPLETE, seq + 2, fields[:3] + [(13, 0xFFFFFFFB)])
            assert peer.msg(rro.words(error))[7] != 0
        assert rd(c, ADM) == 1 and rd(c, STATE + 16) == 1 and rd(c, live.broker + 4)
        assert rro.words(c.mem_read(STATE + 84, 20)) == [0] * 5
        peer.meter.close()
    result["sticky_failures"] = ["wrong_table", "negative_mcu"]


def exercise_resets(live, result):
    """Model DELBA work and MCU outcomes after all seven worker continuations."""
    ctl, c = live.control, live.c
    sessions = range(1025)
    writes = []

    def write(cpu, op, address, width, value, _):
        assert width == 1 and value == 0xFF
        writes.append(address)

    hook = c.hook_add(u.UC_HOOK_MEM_WRITE, write, begin=0x48000000, end=0x48BFFFFF)
    for index, session in enumerate(sessions):
        addr = 0x48801000 if session == 1024 else 0x48000000 + 8192 * session
        # Model data left by the radio, without asserting an MCU state or drain.
        c.mem_write(addr, b"\x35" * 8192)
        writes.clear()
        ticket = C.c_uint32()
        ctl.call("reset_slot", session, 1, C.byref(ticket))
        assert ticket.value == 130 + index
        ctl.compare()
        assert writes == list(range(addr + 7, addr + 8192, 8))
        assert c.mem_read(addr, 8192) == (b"\x35" * 7 + b"\xff") * 1024
        ctl.call("mcu_begin", session, 1, ticket.value)
        ctl.compare()
        ctl.call("mcu_complete", session, 1, ticket.value, 0)
        ctl.compare()
        assert rd(c, ADM) == 0 and rd(c, STATE + 8) == 1 and not rd(c, STATE + 16)
        sent = len(ctl.calls)
        ctl.call("reset_slot", session, 1, C.byref(ticket), expected=-errno.ESTALE)
        assert len(ctl.calls) == sent
        assert len(writes) == 1024
        if session % 256 == 0:
            print("Recovered through session", session, flush=True)
    c.hook_del(hook)
    result["live_reset_sessions"] = len(sessions)
    result["stale_requests_denied"] = len(sessions)
    result["live_host_journal_compares"] = 3 * len(sessions)


def receive_cases(code, data):
    # Isolated selected-image producer cases. DMA completion is modeled.
    folder = ROOT / "research/checkpoints/2026-12-04-tx6p4-pending-stop"
    sys.path.insert(0, str(folder))
    from rx_publication import trial
    from rx_copy import finish

    ref = json.loads((folder / "RX_PUBLICATION.json").read_bytes())["cases"]
    for row in ref:
        assert trial(code, data, row["group"], row["head"], row["busy"], row["reloaded"]) == row
    copies = 0
    for group in [0, 1]:
        for head in [37, 511]:
            for early in [False, True]:
                reply = trial(code, data, group, head, False, False, partial(finish, early=early))
                assert reply["publication"] == [
                    "extra",
                    "info",
                    "fence",
                    "owner",
                    "fence",
                    "index",
                ]
                copies += 1
    return dict(selection=len(ref), congested=sum(x["busy"] for x in ref), copies=copies)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pair", type=Path, required=True)
    p.add_argument("--publication", type=Path, required=True)
    p.add_argument("--driver", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    args = p.parse_args()
    if not __debug__:
        p.error("Run with Python assertions enabled")
    if Path.cwd() != ROOT:
        p.error("Run from the project root")
    lock = json.loads((ROOT / "firmware/source-lock.json").read_bytes())
    revision = tx8_candidate.selected_revision(lock)
    spec = tx8_candidate.read_spec(ROOT, revision)
    pair = args.pair.resolve()
    assert digest(args.driver) == spec["driver_sha256"]
    for k in ("code", "data"):
        assert digest(pair / (k.upper() + ".bin")) == spec["checked_npu_pair"][k]
    loader = json.loads((args.publication.parent / "result.json").read_bytes())
    for name, pin in loader["publication_output"].items():
        assert digest(args.publication / name) == pin
    assert loader["passed"] and len(loader["cases"]) == 60 and len(loader["rejected_mutants"]) == 8
    assert loader["inputs"][str(args.driver.resolve().relative_to(ROOT))] == digest(args.driver)
    assert loader["publication_output"]["CODE-copied.bin"] == spec["checked_npu_pair"]["code"]
    result = dict(
        pair=spec["checked_npu_pair"],
        physical=False,
        driver=digest(args.driver),
        revision=revision,
        full_radio=False,
        physical_drain=False,
        host_kernel_booted=False,
        limits="Modeled MMIO, serialized RV32 harts, host C and AArch64 control clients, modeled hardware setup inputs. No measured throughput.",
    )
    with tempfile.TemporaryDirectory(dir=ROOT / ".local") as tmp:
        h, files = boot(pair, args.publication, args.driver, Path(tmp), result)
        live = Live(h, Path(tmp))
        live.setup(files, result)
        exercise_gate(live, result)
        live.meter.close()
        print("Worst", max(live.costs, key=lambda r: r[2]), flush=True)
        summary = report(live.costs)
        assert len(live.costs) == 339 + 3 * 1025 + 1
        assert summary["peak_instructions"] <= summary["regression_limit"], summary
        result["mailbox"] = summary
    result["isolated_rx"] = receive_cases(
        *[
            (args.publication / name).read_bytes()
            for name in ("CODE-copied.bin", "DATA-published.bin")
        ]
    )
    with args.report.open("x") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    print("TX8 offline checks passed", args.report)


if __name__ == "__main__":
    main()
