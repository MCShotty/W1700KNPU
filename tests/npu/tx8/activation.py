"""Offline EN7581 boot and first-start test. No synthetic worker acknowledgments.

The initial control exchanges use the compiled host clients. The remaining
cold requests use the dual-HIF command model and host RRO oracle. MMIO is
register storage only. There is no radio, DMA transfer or physical interrupt.
"""

import argparse
import ctypes as C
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
import test_npu_pcie_tail_scan as sc
import host as linux


def digest(p):
    return sha256(p.read_bytes()).hexdigest()


class Peer(ProviderRequest):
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
    assert not any(e["address"].startswith("0x1fb5") for e in h.mmio[before:])
    stop = linux.exchange(lib, h, address, "PPE_DEINIT")
    assert stop["linux_rc"] == 0 and stop["reply"] == "0x2807"
    return dict(linux_init=init, linux_deinit=stop, register_writes=len(applied), refusals=refusals)


def boot(pair, publication, driver, work, result):
    code, data = [(publication / f).read_bytes() for f in ("CODE-copied.bin", "DATA-published.bin")]
    (addr,) = struct.unpack_from("<I", data, 0x6328)
    h, paths, files, m = raw.load(pair, factory=partial(Peer, request=addr), published=(code, data))
    h.hart = 0
    h.cpu.context_restore(h.fresh)
    assert h.reset() == 0x8400420A

    lib = linux.build_host(work, driver)
    version = linux.exchange(lib, h, addr, "WLAN_VERSION")
    assert version["linux_rc"] == 0 and version["reply_words"][2] == 0x457
    result["before_discovery"] = test_ppe(h, lib)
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
    result["parked"] = test_ppe(h, lib)
    return h, files


# This repo's separately tested host comparator re-reads guest RAM for each
# scan. It never completes a mailbox or changes the state of a worker.
sys.path.insert(0, str(sc.SRC))
import build_scan


def start_scanner(peer, d):
    build_scan.build(d)
    c = peer.c
    lib = C.CDLL(str(d / "scan.so"))
    lib.start_scan.argtypes = (C.c_void_p, C.POINTER(sc.B))
    lib.start_scan.restype = C.c_void_p
    lib.watch_geometry.argtypes = (C.c_void_p, C.c_void_p)
    lib.end_scan.argtypes = (C.c_void_p, C.c_void_p)
    lib.scan_stats.argtypes = (C.c_void_p, C.POINTER(sc.S))

    def read(a):
        return struct.unpack("<I", c.mem_read(a, 4))[0]

    b = sc.B(
        0x57000000,
        0x50C00000,
        0x8A000000,
        read(0x3E901BC0),
        read(0x3E901B84),
        0x8401DE00,
        0x84021E00,
    )
    print("bounds", hex(b.temp), hex(b.skb), flush=True)
    h = lib.start_scan(c._uch, C.byref(b))
    assert h and lib.watch_geometry(c._uch, h) == 0
    c.ctl_flush_tb()

    def check(last=False):
        z = sc.S()
        lib.scan_stats(h, C.byref(z))

        assert not z.bad
        if last:
            assert z.native and not z.pending and z.words == 20998 * z.translated
            assert lib.end_scan(c._uch, h) == 0
        return z.native + z.translated

    return check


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


class Live:
    def __init__(self, h, work):
        self.work = work
        self.h = h
        self.c = isolate(h.cpu)
        c = self.c
        c.mem_map(0x48000000, 0xC00000)
        c.mem_write(0x48000000, b"\xa5" * 0xC00000)
        self.contexts = h.contexts.copy()
        self.hart = 0
        c.context_restore(self.contexts[0])
        for pc in (0x84004212, 0x840048F4):
            c.hook_add(u.UC_HOOK_CODE, self.stub, begin=pc, end=pc)
        c.hook_add(u.UC_HOOK_MEM_READ, self.clear, begin=MBOX, end=MBOX)
        c.hook_add(u.UC_HOOK_MEM_READ, self.lock, begin=0x1EC03000, end=0x1EC030FF)

    def stub(self, c, pc, n, _):
        c.reg_write(rv.UC_RISCV_REG_A0, self.hart if pc == 0x84004212 else 0)
        c.reg_write(rv.UC_RISCV_REG_PC, c.reg_read(rv.UC_RISCV_REG_RA))

    def clear(self, c, *args):
        w32(c, MBOX, 0)

    def lock(self, c, op, a, size, value, ctx):
        w32(c, a, 0x10000 | (self.hart << 8))

    def msg(self, words, flags=1):
        c = self.c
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
                print("slow", words[11:14], round(time.monotonic() - start), hex(pc), flush=True)
                if hasattr(self, "stats"):
                    self.stats()
        finally:
            pc = c.reg_read(rv.UC_RISCV_REG_PC)
            if pc != END:
                print("stalled at", hex(pc), hex(c.reg_read(rv.UC_RISCV_REG_RA)), flush=True)
        assert pc == END
        assert c.reg_read(rv.UC_RISCV_REG_SP) == STACK_TOPS[0] - 0x1000
        assert rd(c, MBOX + 0x3C) == flags | 6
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
            if self.seq() == 328:
                assert self.h.rv.symbols["npu_cold_txbuf_dma_valid"] == 0x84042C04
                assert self.h.desc10.symbols["npu_emulation_desc10_read"] == sc.READER
                self.stats = start_scanner(self, self.work / "scans")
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
            out = self.msg(words)
            if words[6] >= 327:
                print("Completed setup sequence", words[6], flush=True)
            assert out[:2] == words[:2] and out[3:13] == words[3:13] and not any(out[15:])
            assert out[2] == 0x3252434E and out[14] == 0, (cmd, out)

        for cmd in commands:
            command(cmd)
        assert self.seq() == 25
        rsp = self.msg(
            [0x3F, 0, 0x3243514E, 2, 80, 3, 1, nonce, nhi, *([0] * 7), self.seq(), boot, high, 0]
        )
        assert rsp[9:16] == [0, 39, 255, 0, 0, 0, 0], rsp
        native = rro.words(c.mem_read(0x3E906220, 48))
        plan = [0x11223344, 0xDEADBEEF, 0x55667788, 0x9ABCDEF0, boot, high, nonce, nhi, 1, 0]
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
        for offset, value in [
            (0xA0, 0x83040000),
            (0xA4, 1024),
            (0xB0, 0x83A80000),
            (0xB4, 512),
            (0x180, 0x83038000),
            (0x190, 0x8303C000),
        ]:
            w32(c, 0x1EC0D000 + offset, value)
        change = dict(zip(wlan.A, tx))
        change[wlan.TXFREE] = event
        watch = watch_clear(c, raw.image.symbols(files["cold-inode"]), result)
        for item in wlan.expected(True, 2):
            if item["kind"] != "message":
                continue
            cmd = (item["word0"], item["api"], change.get(item["value"], item["value"]))
            prior = self.stats() if hasattr(self, "stats") else 0
            command(cmd)
            if cmd[1] == 24:
                result.setdefault("inode_table_scans", []).append(self.stats() - prior)
        c.hook_del(watch)
        assert result["icv_stores"] == 1026 and result["bad_icv_readback_rejected"]
        result["tail_table_scans"] = self.stats(True)
        assert self.seq() == 334
        result["model_exchanges"] = 339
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
        "wrong_depth": (0x1EC0D0B4, 1024),
        "stale_boot": (cold + 16, 0),
    }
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
    assert rro.words(c.mem_read(0x3E90470C, 16)) == [0x4303C000, 0x43038000, 0x43A80000, 0x43040000]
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
    result["worker_continuations"] = continued
    live.hart = 0
    # RRO CLOSE changes the stop generation. It does not grant a drain.
    close = rro.probe(live.plan, rro.CLOSE, live.seq(), [(10, 2), (11, 130)])
    ack = live.msg(rro.words(close))
    rro.reply(close, rro.packed(ack))
    assert rd(c, STATE) == 2 and rd(c, ADM) == 1
    assert rd(c, STATE + 4) == rd(c, STATE + 8) == 1
    assert rro.words(c.mem_read(STATE + 84, 20)) == [0] * 5
    result["closed_epoch"] = rd(c, STATE)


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
                assert reply["publication"] == ["extra", "info", "fence", "owner", "fence", "index"]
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
    spec = json.loads((ROOT / "firmware/tx8.json").read_bytes())
    pair = args.pair.resolve()
    assert digest(args.driver) == "e3b8356f852e232a3384d043a0ddca41c66631431a15a0770beff0561a6d5211"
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
