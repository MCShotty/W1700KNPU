"""Check r6 provider allocation, mailbox routing and the RRO refill guard.

Execute the selected ARM64 Kbuild functions with synthetic device state.
Model mailbox registers and clock calls. Stop before radio setup. The driver objects
and the kernel are never installed. Use only trusted, matching build inputs.
"""

import argparse
import errno
import json
import re
import subprocess
import tempfile
from collections import Counter
from itertools import product
from pathlib import Path

import air_kernel as air
import gcc_replay
import unicorn as uc
from elftools.elf.elffile import ELFFile
from g2_kernel import IMPORTS, ROOT, STOP, TEXT, X, digest
from unicorn import arm64_const as arm

PROVIDER = gcc_replay.ETH / "airoha_npu.o"
RADIO = (Path("mt7996/dma.o"), Path("npu.o"))
DEV, LEASE, PDEV, BUS, OPS, TASK, STACK = range(0x1000000, 0x11C0000, 0x40000)
RX_INIT = STOP - 32


def link(work, objects):
    # Resolve the inter-driver calls before laying out the kernel services.
    combined = work / "gates.o"
    subprocess.run(["ld.lld", "-r", *objects, "-o", combined], check=True)
    with combined.open("rb") as stream:
        elf = ELFFile(stream)
        assert elf["e_machine"] == "EM_AARCH64" and elf.has_dwarf_info()
        imports = sorted(
            s.name
            for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s.name and s["st_shndx"] == "SHN_UNDEF"
        )
    assert all(re.fullmatch(r"[A-Za-z_]\w*", name) for name in imports)
    assert IMPORTS + 32 * len(imports) <= RX_INIT
    calls = {IMPORTS + 32 * i: name for i, name in enumerate(imports)}
    subprocess.run(
        [
            "ld.lld",
            f"-Ttext={TEXT:#x}",
            "--entry=mt7996_dma_rro_start",
            *[f"--defsym={name}={addr:#x}" for addr, name in calls.items()],
            combined,
            "-o",
            work / "test.elf",
        ],
        check=True,
    )
    air.layout(work)
    return calls


class Machine:
    def __init__(self, work, services):
        self.cpu = cpu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        self.fields = json.loads((work / "fields.json").read_bytes())
        cpu.mem_map(IMPORTS, 0x20000)
        cpu.mem_map(DEV, 0x200000)
        cpu.reg_write(arm.UC_ARM64_REG_SP_EL0, TASK)
        with (work / "test.elf").open("rb") as stream:
            elf = ELFFile(stream)
            pages = set()
            for seg in elf.iter_segments():
                if seg["p_type"] != "PT_LOAD":
                    continue
                start = seg["p_vaddr"]
                for page in range(start & ~4095, start + seg["p_memsz"], 4096):
                    if page not in pages:
                        cpu.mem_map(page, 4096)
                        pages.add(page)
                cpu.mem_write(start, seg.data())
            self.symbols = {
                s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()
            }
        self.services = {**services, RX_INIT: "rx_queue_init"}
        cpu.hook_add(uc.UC_HOOK_CODE, self.service, begin=IMPORTS, end=STOP - 1)
        for name in (
            "__airoha_npu_send_msg",
            "airoha_npu_wlan_cold_command",
        ):
            pc = self.symbols[name]
            self.services[pc] = name
            cpu.hook_add(uc.UC_HOOK_CODE, self.service, begin=pc, end=pc)

    def address(self, structure, field, base=DEV):
        return base + self.fields[structure][field]

    def put(self, addr, value, size=8):
        self.cpu.mem_write(addr, (value % (1 << (8 * size))).to_bytes(size, "little"))

    def service(self, cpu, pc, size, _):
        name = self.services[pc]
        a, b, c = [cpu.reg_read(r) for r in X[:3]]
        self.calls.append(name)
        result = 0
        if name == "__airoha_npu_send_msg":
            assert a == DEV and b == 0 and c == BUS and cpu.reg_read(X[3]) == 12
            assert int.from_bytes(cpu.mem_read(BUS + 4, 4), "little") == self.command
            self.route = name, int.from_bytes(cpu.mem_read(BUS, 4), "little")
            cpu.emu_stop()
            return
        if name == "airoha_npu_wlan_cold_command":
            assert a == DEV and c == self.command
            self.route = name, b & 0xFFFFFFFF
            cpu.emu_stop()
            return
        if name == "__kmalloc_noprof":
            assert a == 12
            result = BUS
            cpu.mem_write(BUS, bytes(12))
        elif name == "memcpy":
            assert a == BUS + 8 and b == LEASE and c == 4
            cpu.mem_write(a, bytes(cpu.mem_read(b, c)))
            result = a
        elif name == "devm_platform_ioremap_resource":
            assert a == PDEV and b == 0
            # The successful mapping is deliberately inaccessible.
            result = -errno.ENODEV if self.fail == 0 else 0x70000000
        elif name == "devm_kmalloc":
            index = self.calls.count(name)
            assert PDEV <= a < PDEV + 0x1000 and 1 <= index <= 2
            struct = ("airoha_npu_priv", "airoha_npu_dma_lifetime")[index - 1]
            assert b == self.fields[struct]["size"] < LEASE - DEV
            result = 0 if index == self.fail else (DEV, LEASE)[index - 1]
        elif name == "__mutex_init":
            assert a == self.address("airoha_npu_priv", "wlan_session_lock")
        elif name == "__devm_regmap_init_mmio_clk":
            assert c == 0x70000000
            # Stop the probe here, before hardware and firmware setup.
            result = -errno.EIO
        elif name == "rx_queue_init":
            assert a == DEV and c == self.symbols["mt76_dma_rx_poll"]
            self.refills.append(b)
        elif name == "_raw_spin_lock_irqsave":
            assert a == self.irq_lock and not self.locked
            self.locked = True
        elif name == "_raw_spin_unlock_irqrestore":
            assert a == self.irq_lock and self.locked
            self.locked = False
        else:
            raise AssertionError((name, hex(pc)))
        cpu.reg_write(X[0], result & ((1 << 64) - 1))
        cpu.reg_write(arm.UC_ARM64_REG_PC, cpu.reg_read(arm.UC_ARM64_REG_LR))

    def run(self, name, *args):
        self.calls, self.refills, self.route, self.locked = [], [], None, False
        self.cpu.reg_write(arm.UC_ARM64_REG_SP, STACK)
        self.cpu.reg_write(arm.UC_ARM64_REG_LR, STOP)
        for reg, arg in zip(X, args):
            self.cpu.reg_write(reg, arg & ((1 << 64) - 1))
        self.cpu.emu_start(self.symbols[name], STOP, timeout=15_000_000, count=500_000)
        assert not self.locked
        if self.route is not None:
            return None
        assert self.cpu.reg_read(arm.UC_ARM64_REG_PC) == STOP
        assert self.cpu.reg_read(arm.UC_ARM64_REG_SP) == STACK
        value = self.cpu.reg_read(X[0]) & 0xFFFFFFFF
        return (value ^ 0x80000000) - 0x80000000

    def probe(self):
        statuses = []
        for self.fail, expected in enumerate(
            (-errno.ENODEV, -errno.ENOMEM, -errno.ENOMEM, -errno.EIO)
        ):
            self.cpu.mem_write(DEV, bytes(self.fields["airoha_npu_priv"]["size"]))
            status = self.run("airoha_npu_probe", PDEV)
            assert status == expected, (self.fail, status, self.calls)
            assert self.calls.count("devm_kmalloc") == min(2, self.fail)
            ptr = self.address("airoha_npu_priv", "wlan_lease_capture")
            assert int.from_bytes(self.cpu.mem_read(ptr, 8), "little") == (
                LEASE if self.fail == 3 else 0
            )
            assert ("__devm_regmap_init_mmio_clk" in self.calls) == (self.fail == 3)
            statuses.append(status)
        return statuses

    def routes(self):
        # Command numbers and selector sets follow the pinned provider ABI.
        # Observe the handoff, without synthesizing a mailbox reply.
        totals = Counter()
        for get, cmd, allowed in (
            (False, 24, {2, 7}),  # inode TX/RX
            (False, 21, {0, 5, 10, 2, 7, 12}),  # buffer space
            (False, 22, {0}),  # TXDONE
            (True, 4, {0, 2, 10, 11, 12, 8, 5, 7}),  # RX descriptor bases
        ):
            self.command = cmd
            prefix = "airoha_npu_wlan_msg_" + ("get" if get else "send")
            for checked, selector in product((0, 1), range(-1, 17)):
                self.put(self.address("airoha_npu_priv", "checked_pair"), checked, 1)
                status = self.run(prefix + "_session", DEV, selector, cmd, LEASE, 4, 0)
                if not checked:
                    assert self.route == (
                        "__airoha_npu_send_msg",
                        (0x30 if get else 0x10) | (selector & 15),
                    )
                    totals["legacy"] += 1
                elif selector in allowed:
                    assert self.route == (
                        "airoha_npu_wlan_cold_command",
                        (0x30 if get else 0x10) | selector,
                    )
                    totals["cold"] += 1
                else:
                    assert self.route is None and status == -errno.EINVAL
                    totals["rejected"] += 1
        return dict(totals)

    def rro(self):
        # The provider pointer is a non-null tag. No provider accesses or
        # descriptor writes are required for the checked V3 start guard.
        size = self.fields["mt7996_dev"]["size"]
        assert size < LEASE - DEV
        self.cpu.mem_write(DEV, bytes(size))

        def md(name):
            return self.address("mt76_dev", name)

        self.cpu.mem_write(BUS, bytes(128))
        self.put(md("rev"), 0x79900000, 4)
        self.put(md("bus"), BUS)
        self.put(md("queue_ops"), OPS)
        self.put(self.address("mt76_queue_ops", "rx_queue_init", OPS), RX_INIT)
        irq = self.address("mt76_mmio", "npu_irq", md("mmio"))
        self.irq_lock = self.address("mt76_mmio", "irq_lock", md("mmio"))
        provider = self.address("mt76_mmio", "npu", md("mmio"))
        hold = self.address("mt76_npu_dma_lifetime", "hold", md("npu_dma"))
        self.put(hold, 1, 1)
        self.put(md("hwrro_mode"), 1, 4)
        flags = ("npu_rro_owned", "npu_txd_prepared", "npu_txd_claimed")
        totals = Counter()
        for bits, active, running, closing, error in product(
            range(8), (0, 1), (0, 1), (0, 1), (0, -errno.EIO)
        ):
            for i, flag in enumerate(flags):
                self.put(self.address("mt7996_dev", flag), bits >> i & 1, 1)
            self.put(provider, 0x70000000 if active else 0)
            self.put(self.address("mt76_npu_irq", "running", irq), running, 1)
            self.put(self.address("mt76_npu_irq", "closing", irq), closing, 1)
            self.put(self.address("mt76_npu_irq", "error", irq), error, 4)
            expected = 0 if bits == 7 else -errno.EAGAIN
            if not running or closing:
                expected = -errno.ESHUTDOWN
            if error:
                expected = error
            if not active:
                expected = -errno.ENODEV
            before = self.cpu.mem_read(DEV, size)
            status = self.run("mt7996_dma_rro_start", DEV)
            assert status == expected and not self.refills, (bits, status, self.calls)
            assert self.cpu.mem_read(DEV, size) == before
            totals[errno.errorcode[-status] if status else "accepted"] += 1
        # Controls must still reach generic queue initialization on the
        # other paths. Stop at that callback, without allocating RX pages.
        controls = {}
        for label, marked, mode in (("unmarked", 0, 1), ("other_mode", 1, 2)):
            self.put(hold, marked, 1)
            self.put(md("hwrro_mode"), mode, 4)
            assert not self.run("mt7996_dma_rro_start", DEV)
            assert len(self.refills) == len(set(self.refills)) == (6 if mode == 1 else 5)
            controls[label] = self.refills
        return {"checked": dict(totals), "generic_refills": 0, "control_queue_ids": controls}


class Mailbox(Machine):
    """Execute the linked wait loops against a deterministic virtual clock."""

    def __init__(self, work, services, kernel):
        super().__init__(work, services)
        offsets = (kernel / "include/generated/asm-offsets.h").read_text()
        self.preempt = TASK + int(
            re.search(r"^#define TSK_TI_PREEMPT (\d+)", offsets, re.MULTILINE)[1]
        )
        core = self.address("airoha_npu", "cores")
        self.pending = self.address("airoha_npu_core", "mbox_pending", core)
        self.waiting = self.address("airoha_npu_core", "mbox_waiting", core)
        self.lock = self.address("airoha_npu_core", "lock", core)
        self.put(self.address("airoha_npu", "regmap"), LEASE)
        self.put(self.address("airoha_npu_core", "buf", core), PDEV)
        self.put(self.address("airoha_npu_core", "addr", core), 0x80000000)

    def read(self, address, size=1):
        return int.from_bytes(self.cpu.mem_read(address, size), "little")

    def service(self, cpu, pc, size, _):
        a, b, c = [cpu.reg_read(r) for r in X[:3]]
        name = self.services[pc]
        result = 0
        if name == "__airoha_npu_send_msg":
            return  # Execute the transport function itself.
        if name == "__local_bh_enable_ip":
            assert b == self.read(self.preempt, 4) == 0x200
            self.put(self.preempt, 0, 4)
        elif name == "memcpy":
            assert self.read(self.lock, 4) == 1
            assert (a, b, c) in ((PDEV, BUS, 80), (OPS, PDEV + 72, 8))
            cpu.mem_write(a, bytes(cpu.mem_read(b, c)))
            result = a
        elif name == "regmap_write":
            assert a == LEASE and self.read(self.lock, 4) == 1
            self.writes.append((b - 0x30C030, c & 0xFFFFFFFF))
        elif name == "regmap_read":
            assert a == LEASE
            self.reads += 1
            if b == 0x30C038:
                self.put(c, 0xFFFFFFFF, 4)  # Sequence wrap
            else:
                assert b == 0x30C03C and self.read(self.pending)
                done = self.now >= self.ready
                if done:
                    cpu.mem_write(PDEV + 72, b"response")
                self.put(c, (2 | (self.status << 2)) if done else 1, 4)
        elif name == "ktime_get":
            result = self.now * 1000
        elif name in ("usleep_range_state", "__const_udelay"):
            if self.sleep:
                assert name == "usleep_range_state" and (a, b) == (26, 100)
            else:
                assert name == "__const_udelay" and a == 4295 * 100
            assert self.read(self.lock, 4) == int(not self.sleep)
            assert self.read(self.waiting) == self.sleep and self.read(self.pending)
            self.now += 100
        elif name == "___ratelimit":
            self.logs += 1
        else:
            raise AssertionError((name, hex(pc)))
        cpu.reg_write(X[0], result)
        cpu.reg_write(arm.UC_ARM64_REG_PC, cpu.reg_read(arm.UC_ARM64_REG_LR))

    def poll(self, sleep, ready, expected, *, status=1):
        self.writes = []
        self.sleep, self.ready, self.status = sleep, ready, status
        self.logs = self.now = self.reads = 0
        self.cpu.mem_write(BUS, bytes(range(80)))
        self.cpu.mem_write(OPS, bytes(8))
        rc = self.run("__airoha_npu_send_msg", DEV, 0 if sleep else 5, BUS, 80, OPS, 8, int(sleep))
        assert rc == expected, (sleep, ready, self.now, rc, expected)
        assert self.read(self.lock, 4) == self.read(self.preempt, 4) == 0
        assert bytes(self.cpu.mem_read(OPS, 8)) == (b"response" if rc == 0 else bytes(8))
        if rc == -errno.EBUSY:
            assert not self.writes and self.now == 0 and self.read(self.pending)
            return
        assert self.writes == [
            (0, 0x80000000),
            (4, 80),
            (12, 1 if sleep else (5 << 11) | 1),
            (8, 0),
        ]
        assert self.read(self.pending) == int(rc == -errno.ETIMEDOUT)
        assert not self.read(self.waiting)
        assert self.logs == int(sleep and self.now >= 400000)
        assert self.now == min(ready, 500100)
        return self.now

    def verify_waits(self):
        result = {}
        for sleep in (False, True):
            sampled = {}
            for at in (0, 399900, 400000, 499900, 500000, 500100, 500200):
                expected = 0 if at <= 500100 else -errno.ETIMEDOUT
                sampled[at] = self.poll(sleep, at, expected)
            # A late completion cannot be overwritten by the next atomic
            # call. First try with no DONE, then with a sleeping owner.
            self.cpu.mem_write(PDEV, b"x" * 80)
            self.poll(False, 100, -errno.EBUSY)
            assert self.reads == 1 and self.cpu.mem_read(PDEV, 80) == b"x" * 80
            self.put(self.waiting, 1, 1)
            self.poll(False, 0, -errno.EBUSY)
            assert self.reads == 0 and self.cpu.mem_read(PDEV, 80) == b"x" * 80
            self.put(self.waiting, 0, 1)
            self.poll(False, 0, 0)
            self.poll(sleep, 0, -errno.EINVAL, status=0)
            result["sleepable" if sleep else "atomic"] = {
                "ready_and_return_us": sampled,
                "timeout_at_us": sampled[500200],
                "busy_controls": 2,
                "late_done_recovered": True,
                "error_status_rejected": True,
            }
        return result


def verify(kernel, mt76, toolchain=None):
    kernel = kernel.resolve(strict=True)
    mt76 = mt76.resolve(strict=True)
    if toolchain:
        toolchain = toolchain.resolve(strict=True)
    spec = json.loads((ROOT / "firmware/tx8-r6.json").read_bytes())
    assert digest(kernel / PROVIDER.with_suffix(".c")) == spec["driver_sha256"]
    assert digest(kernel / "include/linux/soc/airoha/airoha_offload.h") == spec["header_sha256"]
    for name, pin in spec["radio_files"].items():
        assert digest(mt76 / name) == pin
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        pairs = [(kernel, PROVIDER), *((mt76, name) for name in RADIO)]
        build = gcc_replay.Build(toolchain, work) if toolchain else None
        objects = []
        for source, obj in pairs:
            if build and obj == PROVIDER:
                # The provider is a composite module. Rebuild its main
                # translation unit and replay the original Kbuild link.
                build.compile(source, work, gcc_replay.ETH / "w1700k/provider-main.o")
                build.aggregate(source, work, obj)
            elif build:
                build.compile(source, work, obj)
            objects.append((work if build else source) / obj)
        services = link(work, objects)
        vm = Machine(work, services)
        return {
            "scope": "ARM64 Kbuild with modeled kernel services. Virtual clock and registers. No IRQ delivery, DMA or RF.",
            "physical": False,
            "objects": build.hashes
            if build
            else {str(obj): digest(src / obj) for src, obj in pairs},
            "probe": vm.probe(),
            "selectors": vm.routes(),
            "rro": vm.rro(),
            "mailbox_model": Mailbox(work, services, kernel).verify_waits(),
        }


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--kernel", type=Path, required=True)
    cli.add_argument("--mt76", type=Path, required=True)
    cli.add_argument(
        "--toolchain", type=Path, help="Use the OpenWrt GCC build and compare stripped objects"
    )
    print(json.dumps(verify(**vars(cli.parse_args())), indent=2))
