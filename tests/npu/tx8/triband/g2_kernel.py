#!/usr/bin/env python3
"""Replay the ARM64 Kbuild PPE object with modeled table hardware and QDMA.

Only the named driver entry points and their local code run in Unicorn.
Model the kernel services reached by these paths. Unexpected calls fail.
This optional test requires the exact prepared r6 kernel with DWARF.
"""

import argparse
import json
import re
import struct
import subprocess
import tempfile
from collections import Counter
from functools import lru_cache
from hashlib import sha256
from io import BytesIO
from pathlib import Path

import unicorn as uc
from elftools.elf.elffile import ELFFile
from unicorn import arm64_const as arm

ROOT = Path(__file__).resolve().parents[4]
X = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(31)]
TEXT, IMPORTS, STOP = 0x400000, 0x900000, 0x910000
PPE, ETH, SOC, ACCT = 0x1000000, 0x1010000, 0x1030000, 0x1040000
POOLS = (0x1050000, 0x1060000)
SKB, STACK, TASK = 0x1070000, 0x1090000, 0x1091000
COPY, STATS, REPORT = 0x10A0000, 0x10A1000, 0x10A2000
FLOWS, TIMES, ENTRIES, TABLE = 0x1100000, 0x1200000, 0x1300000, 0x1400000
FE, QDMA = 0x1FB50000, (0x1FB54000, 0x1FB56000)
RAM_CTRL = (0xF1C, 0x1F1C)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def link(kernel, work, *, ethernet=False, flowtable=None, text_addr=TEXT):
    src = kernel / "drivers/net/ethernet/airoha"
    spec = json.loads((ROOT / "firmware/tx8-r6.json").read_text())
    for name, pin in spec["network_files"].items():
        assert digest(kernel / name) == pin, name
    for name, pin in spec["ppe_sources"].items():
        assert digest(src / name) == pin, name
    obj = src / ("airoha-eth.o" if ethernet else "airoha_ppe.o")
    with obj.open("rb") as f:
        elf = ELFFile(f)
        assert elf["e_machine"] == "EM_AARCH64" and elf.has_dwarf_info()
        assert b"w1700k_ppe=qdma-v10\0" in elf.get_section_by_name(".modinfo").data()
    objects = [obj] + ([flowtable] if flowtable else [])
    undefined, defined = set(), set()
    for item in objects:
        with item.open("rb") as stream:
            for symbol in ELFFile(stream).get_section_by_name(".symtab").iter_symbols():
                if not symbol.name or symbol["st_info"]["bind"] == "STB_LOCAL":
                    continue
                (undefined if symbol["st_shndx"] == "SHN_UNDEF" else defined).add(symbol.name)
    imports = sorted(undefined - defined)
    cfg = (kernel / ".config").read_text()
    assert "CONFIG_ARM64_4K_PAGES=y" in cfg
    offsets = (kernel / "include/generated/asm-offsets.h").read_text()
    (work / "platform.json").write_text(
        json.dumps(
            {
                "inline_bh": "CONFIG_INLINE_SPIN_LOCK_BH=y" in cfg,
                "nonpreempt": "CONFIG_PREEMPT_NONE=y" in cfg,
                "preempt": int(
                    re.search(r"^#define TSK_TI_PREEMPT (\d+)", offsets, re.MULTILINE)[1]
                ),
                "va_bits": int(re.search(r"^CONFIG_ARM64_VA_BITS=(\d+)$", cfg, re.MULTILINE)[1]),
                "hz": int(re.search(r"^CONFIG_HZ=(\d+)$", cfg, re.MULTILINE)[1]),
            }
        )
    )
    assert IMPORTS + 32 * len(imports) < STOP
    assert all(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", n) for n in imports)
    addresses = {name: IMPORTS + i * 32 for i, name in enumerate(imports)}
    path = work / "ppe.elf"
    subprocess.run(
        [
            "ld.lld",
            "-m",
            "aarch64elf",
            "--entry=airoha_ppe_check_skb",
            f"-Ttext={text_addr:#x}",
            *[f"--defsym={n}={a:#x}" for n, a in addresses.items()],
            *objects,
            "-o",
            path,
        ],
        check=True,
    )
    return path, addresses, digest(obj)


@lru_cache(maxsize=2)
def layouts(payload):
    # A stress test can boot dozens of isolated guests with the same
    # object. Cache only the DWARF offsets, keyed by the complete ELF.
    elf = ELFFile(BytesIO(payload))
    fields = {}
    for unit in elf.get_dwarf_info().iter_CUs():
        for die in unit.iter_DIEs():
            if (
                die.tag != "DW_TAG_structure_type"
                or not die.has_children
                or "DW_AT_name" not in die.attributes
            ):
                continue
            name = die.attributes["DW_AT_name"].value.decode()
            if name not in (
                "page",
                "device",
                "resource",
                "net_device",
                "possible_net_t",
            ) and not name.startswith(
                (
                    "airoha_",
                    "tx8_",
                    "bucket_table",
                    "flow_cls_offload",
                    "flow_stats",
                    "sk_buff",
                    "net_device_path",
                    "rhashtable",
                    "seq_file",
                )
            ):
                continue
            fields[name] = {
                f.attributes["DW_AT_name"].value.decode(): f.attributes[
                    "DW_AT_data_member_location"
                ].value
                for f in die.iter_children()
                if f.tag == "DW_TAG_member"
                and "DW_AT_name" in f.attributes
                and "DW_AT_data_member_location" in f.attributes
            }
            fields[name]["size"] = die.attributes["DW_AT_byte_size"].value
    return fields


class Machine:
    def __init__(self, path, addresses, mask=3):
        self.u = u = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        u.mem_map(0x200000, 0x300000)
        u.mem_map(IMPORTS, 0x20000)
        u.mem_map(PPE, 0x700000, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        payload = path.read_bytes()
        self.fields = layouts(payload)
        self.platform = json.loads(path.with_name("platform.json").read_bytes())
        with BytesIO(payload) as file:
            elf = ELFFile(file)
            for segment in elf.iter_segments():
                if segment["p_type"] == "PT_LOAD":
                    u.mem_write(segment["p_vaddr"], segment.data())
            self.symbols = {
                s.name: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()
            }
        self.services = {a: n for n, a in addresses.items()}
        # In the full Ethernet object the MMIO accessors are local.
        # Use the same register model as the standalone PPE replay.
        for name in ("airoha_rr", "airoha_wr", "airoha_rmw"):
            if name not in addresses:
                pc = self.symbols[name]
                self.services[pc] = name
                u.hook_add(uc.UC_HOOK_CODE, self.service, begin=pc, end=pc)
        self.external_lock = False
        self.rcu = 0
        self.mmio = Counter()
        self.cfg = [0, 0]
        self.selected = [0, 0]
        self.regs = [bytearray(80), bytearray(80)]
        self.ram = {}
        self.commands = []
        self.values = Counter()
        self.calls = Counter()
        self.fail_write = False
        self.strip_tag = False
        self.acked = True
        self.ticks = 1000
        u.hook_add(uc.UC_HOOK_CODE, self.service, begin=IMPORTS, end=STOP - 1)
        # TASK holds the modeled NPU device. Keep the CPU's preemption
        # count and stack canary in a separate task_struct.
        current = 0x10A4000
        self.preempt = current + self.platform["preempt"]
        u.reg_write(arm.UC_ARM64_REG_SP_EL0, current)
        self.put(addresses["jiffies"], 1000)
        self.put(self.symbols["tx8_ppe_counters"], 1, 1)
        self.put(self.symbols["tx8_g2_direct"], mask, 4)
        self.put(PPE + self.off("airoha_ppe_dev", "priv"), PPE)
        for name, addr in dict(
            eth=ETH, foe=TABLE, foe_flow=FLOWS, foe_check_time=TIMES, tx8=ACCT
        ).items():
            self.put(PPE + self.off("airoha_ppe", name), addr)
        for name, addr in dict(soc=SOC, fe_regs=FE, npu=TASK, ppe=PPE).items():
            self.put(ETH + self.off("airoha_eth", name), addr)
        self.put(SOC + self.off("airoha_eth_soc_data", "num_ppe"), 2, 4)
        for b, base in enumerate(QDMA):
            q = ETH + self.off("airoha_eth", "qdma") + b * self.off("airoha_qdma", "size")
            self.put(q + self.off("airoha_qdma", "regs"), base)
            assert self.off("tx8_g2_bank", "size") < 65536
            self.put(ACCT + self.off("tx8_accounting", "g2") + 8 * b, POOLS[b])
        self.call("tx8_start", PPE)
        assert self.cfg == [1 << 31, 1 << 31]

    @property
    def held(self):
        if self.platform["inline_bh"]:
            return self.get(self.symbols["ppe_lock"], 4) == 1
        return self.external_lock

    @property
    def in_rcu(self):
        # Nonpreemptible RCU uses compiler barriers only. There is no
        # guest context switch during a synchronous entry point.
        return self.rcu > 0 or (
            self.platform["nonpreempt"] and "__rcu_read_lock" not in self.symbols
        )

    def off(self, t, n):
        return self.fields[t][n]

    def put(self, addr, v, n=8):
        self.u.mem_write(addr, v.to_bytes(n, "little"))

    def get(self, addr, n=8):
        return int.from_bytes(self.u.mem_read(addr, n), "little")

    def fe(self, addr, write, val):
        if addr == 0x10:
            assert not write
            return 0x379
        for b, ctl in enumerate(RAM_CTRL):
            if addr == ctl:
                if not write:
                    return 1 << 31 if self.acked else 0
                assert val & 1
                self.acked = not (self.fail_write and (val & 2))
                index = (val >> 8) & 0xFFFF
                assert (index >= 8192) == bool(b)
                if val & 2:
                    if self.strip_tag:
                        word = struct.unpack_from("<I", self.regs[b], 64)[0]
                        struct.pack_into("<I", self.regs[b], 64, word & ~(127 << 9))
                    self.ram[index] = bytes(self.regs[b])
                else:
                    self.regs[b][:] = self.ram[index]
                return 0
            if ctl + 4 <= addr <= ctl + 80 and addr % 4 == 0:
                offset = addr - ctl - 4
                if write:
                    struct.pack_into("<I", self.regs[b], offset, val)
                    return 0
                return struct.unpack_from("<I", self.regs[b], offset)[0]
        raise AssertionError(hex(addr))

    def qdma(self, bank, addr, write, val):
        if addr == 0x800:
            assert not write
            return self.cfg[bank]
        if addr == 0x804:
            if not write:
                return 1 << 30
            family, idx = val >> 17, val & 0xFFFF
            assert family < 3 and 0 < idx < (63, 31, 127)[family]
            self.commands.append((bank, family, idx))
            self.selected[bank] = val
            return 0
        assert not write and addr in (0x808, 0x80C)
        command = self.selected[bank]
        v = self.values[bank, command >> 17, command & 0xFFFF, (command >> 16) & 1]
        return (v >> (32 if addr == 0x80C else 0)) & 0xFFFFFFFF

    def service(self, cpu, pc, size, data):
        name = self.services[pc]
        a, b, c, d = [cpu.reg_read(reg) for reg in X[:4]]
        self.calls[name] += 1
        result = 0
        if name == "_raw_spin_lock_bh":
            assert not self.held
            self.external_lock = True
        elif name == "_raw_spin_unlock_bh":
            assert self.held
            self.external_lock = False
        elif name == "__local_bh_enable_ip":
            count = self.get(self.preempt, 4)
            assert b == 0x200 and count >= b
            self.put(self.preempt, count - b, 4)
        elif name == "__rcu_read_lock":
            self.rcu += 1
        elif name == "__rcu_read_unlock":
            assert self.rcu
            self.rcu -= 1
        elif name in ("bcmp", "memcmp"):
            assert c <= 80
            left, right = cpu.mem_read(a, c), cpu.mem_read(b, c)
            if name == "bcmp":
                result = int(left != right)
            else:
                result = ((left > right) - (left < right)) & 0xFFFFFFFF
        elif name == "memset":
            # GCC calls out for the local L2 key that Clang zeros inline.
            assert b == 0 and c == 64 and STACK - 4096 <= a <= STACK - c
            cpu.mem_write(a, bytes(c))
            result = a
        elif name == "airoha_rmw":
            assert self.held and a in QDMA and b == 0x800 and not c and d == 1 << 31
            self.cfg[QDMA.index(a)] |= d
            result = self.cfg[QDMA.index(a)]
        elif name in ("airoha_rr", "airoha_wr"):
            assert self.held
            write = name == "airoha_wr"
            self.mmio[name] += 1
            result = self.fe(b, write, c) if a == FE else self.qdma(QDMA.index(a), b, write, c)
        elif name == "__const_udelay":
            assert self.fail_write
        else:
            raise AssertionError(name)
        cpu.reg_write(X[0], result)
        cpu.reg_write(arm.UC_ARM64_REG_PC, cpu.reg_read(arm.UC_ARM64_REG_LR))

    def call(self, symbol, *args, budget=120000):
        u = self.u
        u.reg_write(arm.UC_ARM64_REG_SP, STACK)
        u.reg_write(arm.UC_ARM64_REG_LR, STOP)
        for reg, arg in zip(X, args):
            u.reg_write(reg, arg)
        try:
            u.emu_start(self.symbols[symbol], STOP, count=budget)
        except uc.UcError as exc:
            raise AssertionError((symbol, hex(u.reg_read(arm.UC_ARM64_REG_PC)), exc)) from exc
        assert u.reg_read(arm.UC_ARM64_REG_PC) == STOP and u.reg_read(arm.UC_ARM64_REG_SP) == STACK
        assert not self.held and not self.rcu and not self.get(self.preempt, 4)
        return u.reg_read(X[0])

    def entry(self, h):
        return self.ram[h] if h < 16384 else bytes(self.u.mem_read(TABLE + 80 * h, 80))

    def bind(self, b, n):
        # Use both SRAM banks and DRAM-backed slots. Seed a classified
        # unbound row and a flow table rule, as the hardware and TC would.
        kind = (0, 1, 4, 5)[n % 4]
        row = bytearray(80)
        h = n + (8192 if b else 0) + (16384 if n & 1 else 0)
        self.ticks += 1000
        self.put(self.symbols["jiffies"], self.ticks)
        idx = ENTRIES + (b * 512 + n) * 256
        assert n < 512 and self.off("airoha_flow_table_entry", "size") <= 256
        self.u.mem_write(idx, bytes(256))
        struct.pack_into("<IIII", row, 0, (kind << 25) | (2 << 28), h + 1, 0xCA123456, 0x0700AABB)
        struct.pack_into("<I", row, 0x28, 0x7F0000 | 0x800)
        struct.pack_into("<I", row, 0x10 if kind < 2 else 0x2C, (31 << 13) | ((b + 1) << 5) | 0x200)
        self.u.mem_write(idx + self.off("airoha_flow_table_entry", "data"), bytes(row))
        self.put(idx + self.off("airoha_flow_table_entry", "tx8_port"), 1 + b, 1)
        assert self.call("airoha_ppe_foe_flow_commit_entry", PPE, idx) == 0
        row[3] = (row[3] & ~0x30) | 0x10
        if h < 16384:
            self.ram[h] = bytes(row)
        else:
            self.u.mem_write(TABLE + h * 80, bytes(row))
        self.call("airoha_ppe_check_skb", PPE, SKB, h, 0)
        actual = self.get(idx + self.off("airoha_flow_table_entry", "hash"), 4)
        if self.fail_write:
            assert h < 16384 and actual == 0xFFFF and not self.acked
        else:
            assert actual == h
        bound = self.entry(h)
        assert bound[3] & 0x30 == 0x20
        tag = struct.unpack_from("<I", bound, 0x40)[0] >> 9
        return h, idx, tag

    def snapshot(self, h):
        self.u.mem_write(STATS, bytes(16))
        assert self.call("airoha_tx8_snapshot", PPE, h, COPY, STATS, REPORT) == 1

        def field(name):
            return self.get(REPORT + self.off("airoha_tx8_report", name), 2 if name == "id" else 1)

        return (
            field("valid"),
            field("family"),
            field("id"),
            field("check"),
            self.get(STATS + 8),
            self.get(STATS),
        )

    def remove(self, item):
        h, idx, _ = item
        self.call("airoha_ppe_foe_flow_remove_entry", PPE, idx)
        assert self.get(idx + self.off("airoha_flow_table_entry", "hash"), 4) == 0xFFFF
        assert self.entry(h)[3] & 0x30 == 0

    def traffic(self, bank, family, id_, packets, size):
        self.values[bank, family, id_, 0] += packets * size
        self.values[bank, family, id_, 1] += packets

    def passed(self, bank):
        return self.get(POOLS[bank] + self.off("tx8_g2_bank", "passed"), 1)

    def train(self, b):
        refs = []
        for n, tag in enumerate([1, 66, 63, 64, 126]):
            item = self.bind(b, n)
            h = item[0]
            refs.append(item)
            assert item[2] == tag
            assert self.snapshot(h) == (1, 0, n + 1, tag, 0, 0)
            for j in (1, 2):
                self.traffic(b, 0, n + 1, 5 + n, 160 + n)
                self.traffic(b, 2, tag, 5 + n, 160 + n)
                p = (5 + n) * j
                for _ in range(2):
                    assert self.snapshot(h) == (1, 0, n + 1, tag, p, p * (160 + n))
                assert self.passed(b) == (1 << (n + j - 1)) - 1
        for item in refs:
            self.remove(item)
        assert self.passed(b) == 31

    def exercise(self):
        rows = []
        for b in (0, 1):
            self.train(b)
            bank = []
            for index in range(218):
                item = self.bind(b, 10 + index)
                h, _, tag = item
                if index < 91:
                    family, id_ = (0, index + 1 + (index >= 30)) if index < 61 else (1, index - 60)
                    assert not tag
                elif index < 217:
                    family, id_ = 2, index - 90
                    assert tag == id_
                else:
                    assert not tag and not self.snapshot(h)[0]
                    continue
                num = 1 + index + 300 * b
                self.traffic(b, family, id_, num, 900 + index)
                bank.append((item, (1, family, id_, 0, num, num * (900 + index))))
            rows.append(bank)
        # Sample after both tables have filled. The original object does
        # all entry parsing, bank selection, MMIO and 64-bit accumulation.
        for b, bank in enumerate(rows):
            for item, want in bank:
                self.commands.clear()
                assert self.snapshot(item[0]) == want, (item, want)
                assert self.commands == [(b, want[1], want[2])] * 6
        # Reuse a slot, tuple and ID, then deliver a stale unbind with
        # the old ownership token. Do not put the stale node on the list.
        old = rows[0][155][0]
        assert old[2] == 65
        stale = ENTRIES + 0xF0000
        self.u.mem_write(
            stale,
            bytes(self.u.mem_read(old[1], self.off("airoha_flow_table_entry", "size"))),
        )
        self.u.mem_write(stale, bytes(16))
        self.remove(old)
        fresh = self.bind(0, 165)
        assert old == fresh
        self.call("airoha_ppe_foe_flow_remove_entry", PPE, stale)
        self.traffic(0, 2, 65, 4, 1024)
        assert self.snapshot(fresh[0]) == (1, 2, 65, 0, 4, 4096)
        assert self.snapshot(rows[0][91][0][0]) == rows[0][91][1]
        # A write may reach SRAM without an acknowledgement. The
        # uncertain ID must not be reused on the next insertion.
        original = rows[1][154][0]
        assert original[2] == 64 and original[0] < 16384
        self.remove(original)
        self.fail_write = True
        failed = self.bind(1, 164)
        self.fail_write = False
        self.strip_tag = False
        assert failed[2] == 64
        assert not self.snapshot(failed[0])[0]
        next_item = self.bind(1, 260)
        assert not next_item[2] and not self.snapshot(next_item[0])[0]
        return dict(
            regular=182,
            direct=252,
            simultaneous=434,
            sram_and_dram=True,
            stale_unbind_rejected=True,
            missing_sram_ack_retired=True,
            calls=dict(self.calls),
            mmio=dict(self.mmio),
        )


def verify(kernel, work, machine=Machine):
    path, addresses, pin = link(kernel, work)
    result = machine(path, addresses).exercise()
    negative = machine(path, addresses)
    item = negative.bind(0, 6)
    assert item[2] == 1
    negative.traffic(0, 0, 1, 3, 1500)
    negative.traffic(0, 2, 65, 3, 1500)
    assert negative.snapshot(item[0]) == (1, 0, 1, 1, 3, 4500)
    fault = negative.get(POOLS[0] + negative.off("tx8_g2_bank", "fault"))
    assert fault and bytes(negative.u.mem_read(fault, 6)) == b"alias\0"
    assert not negative.bind(0, 7)[2]
    negative.train(1)
    # A table that acknowledges the command but drops the tag must
    # preserve the ordinary reference, refuse G2 and allow clean unbind.
    stripped = machine(path, addresses)
    stripped.strip_tag = True
    ref = stripped.bind(0, 8)
    assert ref[2] == 0
    stripped.traffic(0, 0, 1, 3, 96)
    assert stripped.snapshot(ref[0]) == (1, 0, 1, 0, 3, 288)
    fault = stripped.get(POOLS[0] + stripped.off("tx8_g2_bank", "fault"))
    assert fault and bytes(stripped.u.mem_read(fault, 9)) == b"readback\0"
    stripped.remove(ref)
    stripped.strip_tag = False
    assert not stripped.bind(0, 10)[2]
    stripped.train(1)
    stripped.put(stripped.symbols["tx8_g2_first"], 1, 1)
    stripped.strip_tag = True
    measured = stripped.bind(1, 8)
    assert measured[2] == 0 and not stripped.snapshot(measured[0])[0]
    fault = stripped.get(POOLS[1] + stripped.off("tx8_g2_bank", "fault"))
    assert fault and bytes(stripped.u.mem_read(fault, 9)) == b"readback\0"
    stripped.remove(measured)
    stripped.strip_tag = False
    assert not stripped.bind(1, 10)[2]
    result.update(
        object_sha256=pin,
        alias_rejected=True,
        opposite_bank_independent=True,
        stripped_reference_recovered=True,
        stripped_direct_rejected=True,
        physical=False,
        registers_modeled=True,
        kernel_services_modeled=True,
    )
    return result


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", type=Path, required=True)
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        print(json.dumps(verify(args.kernel, Path(tmp)), indent=2))
