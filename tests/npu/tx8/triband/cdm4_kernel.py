"""Exercise a Kbuild ARM64 PPE object against the actual checked RV32 CDM4 worker.

The mt76 lookup and Wi-Fi ingress callback run against synthetic peer records.
The frame engine supplies synthetic unbound rows. Kernel services and regmap
are modeled, with each Linux SRAM operation applied to the same RV32 guest.
No board is used. Build the r6 kernel objects with DWARF before running.
"""

import argparse
import ctypes
import random
import json
from pathlib import Path
import struct
import re
import subprocess
import tempfile
from collections import Counter

import cdm4
import air_kernel
import g2_kernel as g
from g2_kernel import PPE, ETH, TASK, SKB, TABLE, ENTRIES, REPORT, X, arm

DL = 0x1700000
ARM_INDEX, NPU_DEV, NODE = 0x1800000, 0x16BD000, 0x16BE000
RX, TABLE_L2, TABLE_L4, TC, ALLOC, FLOW, OUTPUT = [
    0x16A0000 + i * 0x1000 for i in (0, 1, 2, 3, 32, 5, 6)
]
SEQ = 0x16AF000
MAP = 0x16B0000
DEV, PORT, GDM, POOL, ENTRY, DESC = [MAP + i * 4096 for i in (1, 3, 6, 9, 10, 11)]
DST = bytes.fromhex("020304050607")
SRC = bytes.fromhex("021001020304")


class Pair(g.Machine):
    def __init__(
        self,
        elf,
        addresses,
        pair,
        radio,
        *,
        mode=1,
        qdma=False,
        stale=None,
        limit=512,
        region=None,
        allow_spill=True,
    ):
        self.radio = radio
        self.rv = cdm4.Worker(pair)
        if stale is not None:
            self.rv.put(cdm4.RAM + stale, 0xDEADBEEF)
        self.region = region
        self.mode = mode
        self.mutex = False
        self.read_fail = None
        self.write_fail = None
        self.torn = None
        self.ops = Counter()
        self.gates = []
        self.sources = {}
        self.allocated = []
        self.freed = set()
        super().__init__(elf, addresses, mask=0)
        assert self.get(self.symbols["tx8_cdm4_accounting"], 4) == 1
        self.put(self.symbols["tx8_cdm4_accounting"], mode, 4)
        assert self.get(self.symbols["tx8_cdm4_limit"], 4) == 512
        self.put(self.symbols["tx8_cdm4_limit"], limit, 4)
        self.allow_spill = allow_spill
        assert self.get(self.symbols["tx8_cdm4_spill"], 1) == 1
        self.put(self.symbols["tx8_cdm4_spill"], int(allow_spill), 1)
        if not qdma:
            self.put(PPE + self.off("airoha_ppe", "tx8"), 0)
            self.put(self.symbols["tx8_ppe_counters"], 0, 1)
        assert TABLE + 32768 * 80 <= RX - 64
        assert self.off("tx8_downlink", "size") <= 0x40000
        self.u.mem_map(DL, 0x40000, g.uc.UC_PROT_READ | g.uc.UC_PROT_WRITE)
        if hasattr(self.rv, "index"):
            self.u.mem_map_ptr(
                ARM_INDEX,
                len(self.rv.index),
                g.uc.UC_PROT_READ | g.uc.UC_PROT_WRITE,
                ctypes.addressof(self.rv.index),
            )
            self.u.hook_add(
                g.uc.UC_HOOK_MEM_READ | g.uc.UC_HOOK_MEM_WRITE,
                self.directory,
                begin=ARM_INDEX,
                end=ARM_INDEX + len(self.rv.index) - 1,
            )
        self.put(ETH + self.off("airoha_eth", "dev"), DEV)
        self.put(TASK + self.off("airoha_npu", "dev"), NPU_DEV)
        self.put(NPU_DEV + self.off("device", "of_node"), NODE)
        assert self.off("airoha_flow_table_entry", "size") <= 256
        self.put(PPE + self.off("airoha_ppe", "downlink"), DL if mode in (1, 2) else 0)
        self.put(TASK + self.off("airoha_npu", "regmap"), MAP)
        self.put(ETH + self.off("airoha_eth", "state"), 2)
        self.put(SKB + self.off("sk_buff", "head"), RX)
        self.put(SKB + self.off("sk_buff", "data"), RX)
        self.u.mem_write(RX, DST + SRC + b"\x08\x00")
        self.rv.cpu.mem_write(cdm4.CACHE, bytes([0xA5]) * 128)
        self.call("tx8_dl_start", PPE, TASK)
        if self.rv.read(cdm4.CTL + 16) == cdm4.GATE:
            assert not any(self.rv.cpu.mem_read(cdm4.CACHE, 128))

        # A single completed wired descriptor on the LAN QDMA. Match the
        # prepared ARM64 kernel's virtual page metadata for this buffer.
        bits, size = self.platform["va_bits"], self.off("page", "size")
        assert bits in (39, 48, 52) and size > 0
        # For a 4 KiB kernel VMEMMAP_END is -1 GiB and VA_BITS_MIN
        # is capped at 48 even on the 52-bit comparison kernel.
        page_end = -(1 << (min(bits, 48) - 1))
        page = (-(1 << 30) + ((RX - page_end) >> 12) * size) & ((1 << 64) - 1)
        self.u.mem_map(page & ~4095, 4096)
        self.put(ETH + self.off("airoha_eth", "dev"), DEV)
        self.put(ETH + self.off("airoha_eth", "soc"), self.symbols["en7581_soc_data"])
        self.put(ETH + self.off("airoha_eth", "ports") + 8, PORT)
        self.put(PORT + self.off("airoha_gdm_port", "devs"), GDM)
        qdma = ETH + self.off("airoha_eth", "qdma")
        self.put(qdma + self.off("airoha_qdma", "eth"), ETH)
        self.lan = qdma + self.off("airoha_qdma", "q_rx")
        for name, addr in (
            ("qdma", qdma),
            ("desc", DESC),
            ("entry", ENTRY),
            ("page_pool", POOL),
        ):
            self.put(self.lan + self.off("airoha_queue", name), addr)
        for name, val in (("ndesc", 2), ("buf_size", 2048)):
            self.put(self.lan + self.off("airoha_queue", name), val, 4)
        self.put(ENTRY, RX)
        self.put(ENTRY + self.off("airoha_queue_entry", "dma_addr"), 0x86000000)
        self.put(ENTRY + self.off("airoha_queue_entry", "dma_len"), 1500, 2)
        self.gro = 0

    def receive_lan(self, h, reason=15):
        self.put(self.lan + self.off("airoha_queue", "tail"), 0, 2)
        self.put(self.lan + self.off("airoha_queue", "head"), 1, 2)
        self.put(self.lan + self.off("airoha_queue", "queued"), 1, 4)
        self.put(DESC + self.off("airoha_qdma_desc", "ctrl"), (1 << 31) | 192, 4)
        self.put(DESC + self.off("airoha_qdma_desc", "msg1"), 2 << 21 | reason << 16 | h, 4)
        napi = self.lan + self.off("airoha_queue", "napi")
        before = self.gro
        assert self.call("airoha_qdma_rx_napi_poll", napi, 1) == 1
        assert self.gro == before + 1
        self.radio.counts["wired_ingress" if reason == 15 else "wired_other_reason"] += 1

    def print_seq(self, cpu, fmt, length=None):
        def string(ptr):
            return bytes(cpu.mem_read(ptr, 256)).split(b"\0", 1)[0].decode()

        if length is not None:
            self.text.append(bytes(cpu.mem_read(fmt, length)).decode())
            return

        # Model seq_printf only for formats emitted by these two files.
        # Kernel address formatters get redacted stand-ins.
        args = iter(
            [cpu.reg_read(x) for x in X[2:8]]
            + [self.get(cpu.reg_read(arm.UC_ARM64_REG_SP) + 8 * n) for n in range(4)]
        )

        def render(token):
            value = next(args)
            spec = token[0]
            if spec.startswith("%p"):
                return "hidden"
            if spec.endswith("s"):
                return spec % string(value)
            if spec.endswith("llu"):
                return str(value)
            # AArch64 variadic int arguments occupy eight-byte slots, but
            # only the low four bytes belong to the value.
            value &= 0xFFFFFFFF
            if spec.endswith("d") and value & (1 << 31):
                value -= 1 << 32
            return spec % value

        self.text.append(re.sub(r"%p(?:I4h|I6|M)|%[0-9]*(?:llu|[uxds])", render, string(fmt)))

    def read_file(self, func):
        self.text = []
        self.put(SEQ + self.off("seq_file", "private"), PPE)
        if func.startswith("airoha_ppe_debugfs_foe_"):
            pos = SEQ + 0x800
            self.put(pos, 0)
            v = self.call("airoha_foe_start", SEQ, pos)
            groups = 0
            while v:
                assert v == pos and groups == self.get(pos) and groups < 4096
                begin = len(self.text)
                assert self.call(func, SEQ, v) == 0
                rows = "".join(self.text[begin:])
                assert rows.count("\n") <= 8 and len(rows) < 4096
                v = self.call("airoha_foe_next", SEQ, v, pos)
                groups += 1
            self.call("airoha_foe_stop", SEQ, 0)
            assert self.get(pos) == groups
            self.dump_groups = groups
        else:
            assert self.call(func, SEQ, 0) == 0
        return "".join(self.text)

    def directory(self, cpu, kind, addr, size, value, data):
        assert self.held and size == 4 and not addr % 4
        self.ops["directory_read" if kind == g.uc.UC_MEM_READ else "directory_write"] += 1

    def service(self, cpu, pc, size, data):
        name = self.services[pc]
        a, b, c, d = [cpu.reg_read(reg) for reg in X[:4]]
        val = 0
        if name in ("seq_write", "seq_printf"):
            assert a == SEQ
            self.print_seq(cpu, b, c if name == "seq_write" else None)
        elif name == "__dma_sync_single_for_cpu":
            assert a == DEV and b == 0x86000000 and c == 1500
        elif name == "napi_build_skb":
            assert a == RX - 64 and b == 2048
            self.u.mem_write(SKB, bytes(self.off("sk_buff", "size")))
            self.put(SKB + self.off("sk_buff", "head"), a)
            self.put(SKB + self.off("sk_buff", "data"), a)
            self.put(SKB + self.off("sk_buff", "end"), b, 4)
            val = SKB
        elif name == "eth_type_trans":
            assert a == SKB and self.get(a + self.off("sk_buff", "data")) == RX
            self.put(a + self.radio.mac_header, 64, 2)
            self.put(a + self.off("sk_buff", "data"), RX + 14)
            self.put(a + self.off("sk_buff", "len"), 178, 4)
            val = 8
        elif name == "gro_receive_skb":
            assert b == SKB
            self.gro += 1
        elif name == "page_pool_alloc_frag":
            assert a == POOL
        elif name == "of_reserved_mem_region_to_resource":
            assert self.allow_spill and not self.held and a == NODE and b == 0
            if self.region == "missing":
                val = -2
            else:
                base = 0x85000000 if self.region == "base" else cdm4.img.CODE
                length = 0x100000 if self.region == "short" else 0xA00000
                self.put(c + self.off("resource", "start"), base)
                self.put(c + self.off("resource", "end"), base + length - 1)
        elif name == "devm_ioremap":
            assert not self.held and a == DEV
            assert b == cdm4.img.CDM4_INDEX and c == cdm4.img.CDM4_INDEX_BYTES
            val = 0 if self.region == "map" else ARM_INDEX
        elif name == "__sw_hweight8":
            assert self.held
            val = (a & 255).bit_count()
        elif name == "_find_first_zero_bit":
            assert self.held and b == 512
            bits = int.from_bytes(cpu.mem_read(a, 64), "little")
            val = next((i for i in range(b) if not bits & (1 << i)), b)
        elif name in ("regmap_read", "regmap_write"):
            assert self.held and a == MAP and 0x4754 <= b < 0x8000 and not b % 4, (
                name,
                a,
                b,
            )
            self.ops[name] += 1
            if name == "regmap_write":
                assert (
                    b in (0x4754, 0x4768)
                    or 0x4780 <= b < 0x4800
                    or 0x5000 <= b < 0x6000
                    or 0x4800 <= b < 0x4E00
                    or 0x6480 <= b < 0x7000
                    or 0x7100 <= b < 0x8000
                ), hex(b)
                if b == self.write_fail:
                    val = -5
                else:
                    self.rv.put(cdm4.RAM + b, c & 0xFFFFFFFF)
                    if cdm4.RAM + b == cdm4.CTL + 16:
                        self.gates.append(c & 0xFFFFFFFF)
            elif b == self.read_fail:
                val = -5
            else:
                self.put(c, self.rv.read(cdm4.RAM + b), 4)
                if b == self.torn:
                    self.rv.put(cdm4.RAM + b, self.rv.read(cdm4.RAM + b) + 2)
        elif name == "airoha_rr" and not self.held and self.mutex and a == g.FE and b == 0x10:
            val = self.fe(b, False, 0)
        elif name == "mutex_lock":
            assert not self.mutex
            self.mutex = True
        elif name == "mutex_unlock":
            assert self.mutex
            self.mutex = False
        elif name in ("__kmalloc_cache_noprof", "__kmalloc_noprof"):
            assert self.held
            val = ALLOC + len(self.allocated) * 256
            assert val + 256 <= 0x16F0000
            self.allocated.append(val)
            self.u.mem_write(val, bytes(256))
        elif name == "kfree":
            assert a in self.allocated and a not in self.freed
            self.freed.add(a)
        elif name == "memcpy":
            assert c <= 256
            self.u.mem_write(a, bytes(self.u.mem_read(b, c)))
            val = a
        elif name == "memset":
            assert c <= 256
            self.u.mem_write(a, bytes([b]) * c)
            val = a
        elif name == "dsa_port_from_netdev":
            val = -19
        elif name == "dev_fill_forward_path":
            assert self.in_rcu
            self.put(b, 1, 4)
            base = b + self.off("net_device_path_stack", "path")
            route = self.radio.forward(bytes(cpu.mem_read(a, 32)), self.band, self.explicit_mld)
            assert route[8:16] == bytes(cpu.mem_read(a, 8))
            self.u.mem_write(base, route)
        else:
            return super().service(cpu, pc, size, data)
        cpu.reg_write(X[0], val & ((1 << 64) - 1))
        cpu.reg_write(arm.UC_ARM64_REG_PC, cpu.reg_read(arm.UC_ARM64_REG_LR))

    def entry_off(self, k):
        return self.off("airoha_flow_table_entry", k)

    def slot(self, i, field):
        return (
            DL
            + self.off("tx8_downlink", "slot")
            + i * self.off("tx8_dl_owner", "size")
            + self.off("tx8_dl_owner", field)
        )

    def info(self, k):
        return self.get(DL + self.off("tx8_downlink", k), 4)

    def lookup(self, table, base, node):
        # A one-bucket kernel rhashtable with an existing rule.
        params = self.symbols[
            "airoha_l2_flow_table_params" if base == TABLE_L2 else "airoha_flow_table_params"
        ]
        self.u.mem_write(
            table + self.off("rhashtable", "p"),
            bytes(self.u.mem_read(params, self.off("rhashtable_params", "size"))),
        )
        self.put(table, base)
        self.put(base, 1, 4)
        head = base + self.off("bucket_table", "buckets")
        self.put(head, node)
        self.put(node, head | 1)

    def tc(self, idx):
        cookie = 0x123000 + idx
        self.put(idx + self.entry_off("cookie"), cookie)
        self.lookup(
            ETH + self.off("airoha_eth", "flow_table"),
            TABLE_L4,
            idx + self.entry_off("node"),
        )
        self.u.mem_write(TC, bytes(128))
        self.put(TC + self.off("flow_cls_offload", "command"), 2, 4)
        self.put(TC + self.off("flow_cls_offload", "cookie"), cookie)
        assert self.call("airoha_ppe_setup_tc_block_cb", PPE, TC) == 0 and not self.mutex
        a = TC + self.off("flow_cls_offload", "stats")
        return self.get(a), self.get(a + 8)

    def prepare(self, kind, band):
        self.band = band
        self.u.mem_write(FLOW, bytes(256))
        self.u.mem_write(FLOW, DST + SRC)
        assert (
            self.call(
                "airoha_ppe_foe_entry_prepare",
                ETH,
                OUTPUT,
                RX + 0x100,
                kind,
                FLOW,
                17,
                0,
            )
            == 0
        )
        return bytearray(self.u.mem_read(OUTPUT, 80))

    def bind_wifi(self, h, index, band, wifi, kind=0, *, bridge=False, existing=False):
        self.sources[h] = 7 if wifi else 2
        self.explicit_mld = bool(kind & 1)
        idx = ENTRIES + index * 256
        if not existing:
            self.u.mem_write(idx, bytes(256))
            row = self.prepare(2 if bridge else kind, band)
            if bridge:
                self.u.mem_write(idx + self.entry_off("data"), bytes(row))
                self.put(idx + self.entry_off("type"), 1, 4)
                self.lookup(PPE + self.off("airoha_ppe", "l2_flows"), TABLE_L2, idx)
        if bridge:
            row = bytearray(80)
            struct.pack_into("<I", row, 0, (kind << 25) | (1 << 30))
        struct.pack_into("<II", row, 4, h + 1, 0xCA123456)
        struct.pack_into("<I", row, 12 if kind < 2 else 36, (0x1900 + h) | (443 << 16))
        if not bridge:
            self.u.mem_write(idx + self.entry_off("data"), bytes(row))
            assert self.call("airoha_ppe_foe_flow_commit_entry", PPE, idx) == 0
        row[3] = row[3] & ~0x30 | 0x10
        self.set_row(h, row)
        self.ticks += 1000
        self.put(self.symbols["jiffies"], self.ticks)
        if wifi:
            self.u.mem_write(SKB, bytes(self.off("sk_buff", "size")))
            self.put(SKB + self.off("sk_buff", "head"), RX)
            self.put(SKB + self.off("sk_buff", "data"), RX)
            header = bytes(self.u.mem_read(SKB, self.off("sk_buff", "size")))
            new, args = self.radio.receive(header, 7 << 21 | 15 << 16 | h)
            self.u.mem_write(SKB, new)
            self.call("airoha_ppe_check_skb", *args)
        else:
            if not self.gro:
                self.receive_lan(h, reason=14)
                assert self.entry(h)[3] & 0x30 == 0x10
            self.receive_lan(h)
        assert self.entry(h)[3] & 0x30 == 0x20, (h, index, kind, bridge)
        owner = self.allocated[-1] if bridge else idx
        assert self.get(owner + self.entry_off("hash"), 4) == h
        return (h, idx, 0)

    def set_row(self, h, row):
        if h < 16384:
            self.ram[h] = bytes(row)
        else:
            self.u.mem_write(TABLE + 80 * h, bytes(row))

    def sample(self, h):
        valid, _, slot, _, packets, size = self.snapshot(h)

        def field(k, n=1):
            return self.get(REPORT + self.off("airoha_tx8_report", k), n)

        path = field("path", 8)
        s = bytes(self.u.mem_read(path, 32)).split(b"\0")[0].decode() if path else None
        return valid, slot, packets, size, s, field("bridge"), field("cookie", 4)

    def send(self, h, band, length, count=1):
        self.rv.send(
            h,
            100 + band,
            int(band != 0),
            12 + band,
            length,
            ring=band % 2,
            count=count,
            source=self.sources[h],
        )


def matrix(guest):
    observed = Counter()
    for mode in (1, 2):
        d = guest(mode=mode, qdma=mode == 2)
        assert d.rv.read(cdm4.CTL + 16) == cdm4.GATE
        for bridge in (False, True):
            for wifi in (False, True):
                for band in range(3):
                    for region in range(4):
                        for kind in (0, 1, 4, 5):
                            h = region * 8192 + 64 + kind
                            item = d.bind_wifi(h, 0, band, wifi, kind, bridge=bridge)
                            valid, slot, pkts, size, path, child, lease = d.sample(h)
                            assert not valid and not pkts and not size and child == bridge and lease
                            assert path == ("wifi-to-wifi" if wifi else "wired-to-wifi")
                            assert d.info("active") == 1 and d.info("bridges") == int(bridge)
                            assert d.info("wifi") == int(wifi)
                            assert d.tc(item[1]) == (0, 0)
                            length = 200 + kind * 100 + band * 50
                            d.send(h, band, length, 3)
                            expected = (1, slot, 3, 3 * length, path, child, lease)
                            assert d.sample(h) == d.sample(h) == expected
                            assert d.tc(item[1]) == ((3, 3 * length) if mode == 2 else (0, 0))
                            assert d.tc(item[1]) == (0, 0)
                            d.send(h, band, 99, 2)
                            assert d.tc(item[1]) == ((2, 198) if mode == 2 else (0, 0))
                            assert d.sample(h) == (
                                1,
                                slot,
                                5,
                                3 * length + 198,
                                path,
                                child,
                                lease,
                            )
                            if bridge:
                                d.call("airoha_ppe_foe_flow_remove_entry", PPE, item[1])
                                assert d.allocated[-1] in d.freed and d.entry(h)[3] & 0x30 == 0
                            else:
                                d.remove(item)
                            assert not d.rv.record(slot)[0] and not d.info("active")
                            observed[path + ("_bridge" if child else "_routed")] += 1
        assert not d.info("faults") and not d.info("rejected")
        assert not d.commands
    return dict(observed)


def pressure(guest):
    d = guest(mode=2)
    items = []
    for h in range(512):
        band = h % 3
        item = d.bind_wifi(h, h, band, bool(h % 2), 5 if h % 4 < 2 else 0)
        items.append(item)
        d.send(h, band, 1000 + h)
    assert d.info("active") == 512 and d.info("wifi") == 256 and d.info("full") == 0
    extra = d.bind_wifi(512, 512, 2, True)
    assert d.info("full") == 1 and not d.sample(512)[0]
    assert d.entry(512)[3] & 0x30 == 0x20
    d.send(512, 2, 800)
    assert not d.sample(512)[0]
    d.remove(extra)
    assert sorted(d.sample(h)[1] for h, _, _ in items) == list(range(512))
    for h, idx, tag in items:
        assert d.sample(h)[2:4] == (1, 1000 + h)
        assert d.tc(idx) == (1, 1000 + h)
        assert d.tc(idx) == (0, 0)
    for item in reversed(items):
        d.remove(item)
    assert not d.info("active")
    return dict(simultaneous=512, overflow_kept_forwarding=True, operations=dict(d.ops))


def collision_load(guest):
    """Assign every physical counter with real Linux code, then cross-check
    the independent 64-bit totals, lease IDs and one-shot TC consumption.
    """
    results = {}
    for name, hashes in cdm4.workloads().items():
        d = guest(mode=2)
        d.rv.complete = True
        assert len(hashes) == len(set(hashes)) == 512
        items = []
        by_slot = {}
        for i, h in enumerate(hashes):
            band = i % 3
            item = d.bind_wifi(h, i, band, i % 2, 5 if i % 4 < 2 else 0)
            items.append(item)
            ok, slot, pkts, size, path, child, lease = d.sample(h)
            assert not ok and lease and not pkts and not size and slot not in by_slot
            assert path == ("wifi-to-wifi" if i % 2 else "wired-to-wifi") and not child
            place = d.get(d.slot(slot, "place"), 1)
            if place != 15:
                first = cdm4.alternate(h, place) if place else cdm4.bucket(h)
                assert slot // 4 == first // 4
            by_slot[slot] = (h, i, lease, place)
        assert d.info("active") == len(by_slot) == 512
        assert d.info("wifi") == 256 and not d.info("full") and not d.info("faults")
        spills = d.info("spill")
        assert spills == sum(row[-1] == 15 for row in by_slot.values())
        if name in ("v2_collision", "v3_collision", "concentrated"):
            assert not spills and not d.info("alternate")
        if name == "v4_collision":
            assert d.info("alternate") + spills == 504
        if name == "v4_concentrated":
            assert d.info("alternate") == 448 and not spills
        # Identical route fields across many different hashes, plus
        # distinct byte totals. Exercise all rows again in reverse order.
        costs = Counter()
        for rows in (by_slot.values(), reversed(by_slot.values())):
            for h, i, lease, place in rows:
                d.send(h, i % 3, 64 + i)
                costs[d.rv.insns] += 1
        assert 2 * spills <= d.rv.index_reads <= 4 * spills
        assert d.rv.read(cdm4.CTL + 20) == 1024 and not any(d.rv.cpu.mem_read(cdm4.CTL + 24, 16))
        for slot, (h, i, lease, place) in by_slot.items():
            record = d.sample(h)
            assert record[:4] == (1, slot, 2, 2 * (64 + i)) and record[-1] == lease
            assert d.tc(items[i][1]) == record[2:4]
            assert d.tc(items[i][1]) == (0, 0)
        results[name] = dict(
            measured=len(items),
            alternate=d.info("alternate"),
            third_set=sum(12 <= row[-1] < 15 for row in by_slot.values()),
            spill=spills,
            directory_reads=d.rv.index_reads,
            calls=sum(costs.values()),
            instructions_per_handoff=sum(k * n for k, n in costs.items()) / 1024,
            max_instructions=max(costs),
        )
        # First packet may need the directory. Keep measuring the same
        # flow to distinguish compulsory reads from sustained traffic.
        before = d.rv.index_reads
        burst_cost = 0
        for h, i, _, place in by_slot.values():
            if place != 15:
                continue
            d.send(h, i % 3, 512)
            warm = d.rv.index_reads
            d.send(h, i % 3, 512, 32)
            assert d.rv.index_reads == warm
            burst_cost += d.rv.insns
            assert d.tc(items[i][1]) == (33, 33 * 512)
        if spills:
            results[name]["burst"] = dict(
                frames=33 * spills,
                warm_frames=32 * spills,
                directory_reads=d.rv.index_reads - before,
                warm_directory_reads=0,
                warm_instructions_per_handoff=burst_cost / (32 * spills),
            )
        if name == "compact":
            assert spills and d.info("alternate")
            results[name]["pool_check"] = full_pool_snapshot(d, items)
            saturated_rebind(d, items)
            results[name]["saturated_rebind"] = True
        # Tear down out of insertion order and ensure each shared hint
        # remains active until its last user has left.
        random.Random(7581).shuffle(items)
        for item in items:
            h, idx, _ = item
            i = (idx - ENTRIES) // 256
            d.send(h, i % 3, 301)
            assert d.tc(idx) == (1, 301)
            d.remove(item)
        assert not any(d.info(k) for k in ("active", "alternate", "spill", "faults", "rejected"))
        assert d.rv.returned == d.rv.calls
        results[name]["modeled_completions"] = d.rv.returned
        assert not any(d.rv.index.raw) and not any(d.rv.cpu.mem_read(cdm4.HINT, 128))
        assert not any(d.u.mem_read(DL + d.off("tx8_downlink", "reverse"), 65536))
    return results


def churn(guest):
    """Force the least flexible replacement pattern. Exactly one vacancy
    remains between a removal and a fresh bind. Never move a live lease.
    """
    d = guest(mode=2)
    d.rv.complete = True
    keys = random.Random(512).sample(range(32768), 3 * 512)
    live = []
    report = []
    for epoch in range(3):
        for i in range(512):
            band = i % 3
            h = keys[epoch * 512 + i]
            if epoch:
                item, previous_slot, previous_lease = live[i]
                d.remove(item)
                assert d.info("active") == 511
            item = d.bind_wifi(h, i, band, i % 2, 5 if i % 4 < 2 else 0)
            ok, slot, pkts, size, _, _, lease = d.sample(h)
            assert not ok and not pkts and not size and lease
            if epoch:
                assert (slot, lease > previous_lease) == (previous_slot, True)
                live[i] = item, slot, lease
            else:
                live.append((item, slot, lease))
        assert d.info("active") == len({slot for _, slot, _ in live}) == 512
        reads = d.rv.index_reads
        instructions = 0
        for i, ((h, idx, _), slot, lease) in enumerate(live):
            amount = 64 + i
            d.send(h, i % 3, amount)
            instructions += d.rv.insns
            assert d.sample(h)[1:4] == (slot, 1, amount)
            assert d.tc(idx) == (1, amount) and d.tc(idx) == (0, 0)
        local = {h & 127 for (h, _, _), slot, _ in live if d.get(d.slot(slot, "place"), 1) != 15}
        assert d.info("exclusive") == sum((h & 127) not in local for (h, _, _), _, _ in live)
        assert d.rv.index_reads - reads == 2 * d.info("spill")
        assert d.info("gate") == d.rv.read(cdm4.CTL + 16)
        assert d.info("gate") == (cdm4.INDEX_FIRST if epoch else cdm4.GATE)
        report.append(
            {
                "index_first": epoch > 0,
                "exclusive": d.info("exclusive"),
                "replacements": 512 * epoch,
                "active": d.info("active"),
                "alternate": d.info("alternate"),
                "spill": d.info("spill"),
                "instructions_per_handoff": instructions / 512,
                "directory_reads": d.rv.index_reads - reads,
            }
        )
    for item, _, _ in live:
        d.remove(item)
    assert not any(d.info(k) for k in ("active", "alternate", "spill", "faults", "full"))
    assert not any(d.rv.cpu.mem_read(cdm4.HINT, 128)) and not any(d.rv.index.raw)
    assert d.rv.returned == d.rv.calls == 1536
    assert not d.info("exclusive") and d.info("gate") == cdm4.GATE
    assert d.gates == [cdm4.GATE, cdm4.INDEX_FIRST, cdm4.GATE]
    return report


def budget(guest):
    for invalid in (0, 513):
        d = guest(limit=invalid)
        assert not d.rv.read(cdm4.CTL + 16) and not d.ops["regmap_write"]
    d = guest(limit=128, mode=2)
    bound = []
    for h in range(129):
        bound.append(d.bind_wifi(h, h, h % 3, bool(h % 2)))
        d.send(h, h % 3, 768)
    assert d.info("active") == 128 and d.info("limited") == 1 and d.info("full") == 0
    assert d.entry(128)[3] & 0x30 == 0x20 and not d.sample(128)[0]
    assert d.tc(bound[-1][1]) == (0, 0)
    d.remove(bound[0])
    replacement = d.bind_wifi(129, 129, 0, False)
    d.send(129, 0, 700)
    assert d.info("active") == 128 and d.tc(replacement[1]) == (1, 700)
    assert "cdm4_limit=128 limited=1" in d.read_file("airoha_tx8_counters_show")
    for item in [replacement, *bound[1:]]:
        d.remove(item)
    d = blocked_home(guest, True, allow_spill=False)
    item = d.bind_wifi(0, 0, 1, True)
    assert d.info("limited") == 1 and d.info("alternate") == 1
    assert d.entry(0)[3] & 0x30 == 0x20 and not d.info("spill")
    d.send(0, 1, 900)
    assert not d.sample(0)[0] and d.tc(item[1]) == (0, 0)
    d.send(256, 0, 1200)
    assert d.sample(256)[2:4] == (1, 1200)
    assert d.rv.index_reads == 0 and not d.ops["directory_write"]
    status = d.read_file("airoha_tx8_counters_show")
    assert "alternate=1 spill=0 allow_spill=0" in status
    assert "cdm4_seen=2 invalid=0 unmatched=1" in status
    return dict(
        admitted=128,
        excess_forwarded=True,
        returned_capacity=True,
        invalid_refused=2,
        local_only_forwarded=True,
        local_only_directory_reads=d.rv.index_reads,
    )


def races(guest):
    """Interleave real driver release/rebind with the single RV32 writer.
    A replacement may be observable only after a successful enrollment.
    """
    d = guest(mode=2)
    old_hash, new_hash = (cdm4.hash_for(127, q) for q in (0, 1))
    assert cdm4.bucket(old_hash) == cdm4.bucket(new_hash)
    seq = cdm4.SEQ + cdm4.bucket(old_hash)
    old = d.bind_wifi(old_hash, 0, 2, False)
    d.send(old_hash, 2, 100)
    assert d.sample(old_hash)[2:4] == (1, 100)
    # Reference path length. Cut before every instruction of a successful
    # hit, including the interval after publishing odd but before commit.
    steps = d.rv.insns + d.rv.forward_insns
    events = Counter()
    d.remove(old)
    for step in range(1, steps + 1):
        old = d.bind_wifi(old_hash, 0, 2, False)
        cur = []

        def swap(cpu, pc, size, data):
            if d.rv.insns + d.rv.forward_insns != step or cur:
                return
            busy = d.rv.read(seq) & 1
            d.remove(old)
            new = d.bind_wifi(new_hash, 1, 2, True)
            assert d.info("active") == 1
            assert d.sample(new_hash)[1] == cdm4.bucket(old_hash) + int(bool(busy))
            events["alternate" if busy else "same_way"] += 1
            cur.append(new)

        handle = d.rv.cpu.hook_add(
            g.uc.UC_HOOK_CODE,
            swap,
            begin=cdm4.img.CDM4_ENTRY,
            end=cdm4.img.CDM4_ENTRY + 4095,
        )
        d.send(old_hash, 2, 700)
        d.rv.cpu.hook_del(handle)
        assert len(cur) == 1 and not d.rv.read(seq) & 1
        assert not d.sample(new_hash)[0] and d.tc(cur[0][1]) == (0, 0)
        if d.info("active"):
            d.send(new_hash, 2, 311)
            assert d.tc(cur[0][1]) == (1, 311)
        d.remove(cur[0])
    assert events["alternate"] and events["same_way"] and not d.info("faults")
    # Even a full home set with one pending writer can use a remote
    # counter immediately. The old way stays untouched until retirement.
    old = d.bind_wifi(old_hash, 0, 2, False)
    occupied = [d.bind_wifi(cdm4.hash_for(127, k), k, 2, True) for k in (2, 3, 4)]
    cut = []

    def full(cpu, pc, size, data):
        if cut or not d.rv.read(seq) & 1:
            return
        d.remove(old)
        blocked = d.bind_wifi(new_hash, 1, 2, True)
        assert d.info("active") == 4 and d.entry(new_hash)[3] & 0x30 == 0x20
        assert d.sample(new_hash)[1] // 4 != cdm4.bucket(new_hash) // 4
        cut.append(blocked)

    handle = d.rv.cpu.hook_add(
        g.uc.UC_HOOK_CODE,
        full,
        begin=cdm4.img.CDM4_ENTRY,
        end=cdm4.img.CDM4_ENTRY + 4095,
    )
    d.send(old_hash, 2, 700)
    d.rv.cpu.hook_del(handle)
    assert len(cut) == 1 and not d.sample(new_hash)[0]
    d.send(new_hash, 2, 912)
    assert d.tc(cut[0][1]) == (1, 912)
    d.remove(cut[0])
    new = d.bind_wifi(new_hash, 1, 2, True)
    d.send(new_hash, 2, 700)
    assert d.tc(new[1]) == (1, 700)
    for item in [new, *occupied]:
        d.remove(item)
    return dict(events, cut_points=steps, full_busy_set_recovered=True)


def saturated_rebind(d, items):
    """The only free slot is still being written on the other core."""
    h, idx, _ = old = items[0]
    slot = d.sample(h)[1]
    seq = cdm4.SEQ + (slot // 4) * 4
    replacement = next(h for h in range(32768) if h not in d.sources)
    cut = []

    def swap(cpu, pc, size, data):
        if cut or not d.rv.read(seq) & 1:
            return
        d.remove(old)
        cut.append(d.bind_wifi(replacement, 512, 0, True))
        assert d.info("active") == 511 and d.info("unstable") == 1
        assert not d.info("full") and d.entry(replacement)[3] & 0x30 == 0x20
        assert not d.sample(replacement)[0]

    handle = d.rv.cpu.hook_add(
        g.uc.UC_HOOK_CODE, swap, begin=cdm4.img.CDM4_ENTRY, end=cdm4.img.CDM4_ENTRY + 4095
    )
    d.send(h, 0, 616)
    d.rv.cpu.hook_del(handle)
    assert cut and not d.rv.read(seq) & 1
    d.send(replacement, 0, 911)
    assert d.tc(cut[0][1]) == (0, 0)
    d.remove(cut[0])
    items[0] = d.bind_wifi(h, 0, 0, False, 5)
    assert d.info("active") == 512 and d.sample(h)[1] == slot
    assert not d.sample(h)[0] and d.tc(idx) == (0, 0)


def blocked_home(guest, spill, *, mode=2, allow_spill=True, third=False):
    """Force the secondary set, the last local set or the index."""
    d = guest(mode=mode, allow_spill=allow_spill)
    d.blockers = []
    for i, group in enumerate((0, 1, cdm4.bucket(256) // 4)):
        for q in range(8, 12):
            h = cdm4.hash_for(group, q)
            d.blockers.append(d.bind_wifi(h, 4 + i * 4 + q, 1, False))
    if spill or third:
        # Pin residue zero's selector with a different high byte.
        # Fill the alternate locations of both test hashes separately.
        d.blockers.append(d.bind_wifi(256, 30, 0, True))
        assert d.info("alternate") == 1 and d.rv.read(cdm4.HINT, 1) == 1
        for i, h in enumerate((0, 16384)):
            group = cdm4.alternate(h, 1) // 4
            for q in range(1, 5):
                d.blockers.append(d.bind_wifi(cdm4.hash_for(group, q), 30 + 4 * i + q, 2, False))
    if spill:
        # The second candidate for the last set, 18, is already full.
        assert cdm4.alternate(0, 13) == cdm4.bucket(256)
        for i, place in enumerate((12, 14)):
            group = cdm4.alternate(0, place) // 4
            for q in range(12, 16):
                d.blockers.append(d.bind_wifi(cdm4.hash_for(group, q), 30 + 4 * i + q, 2, False))
    return d


def displaced_races(guest):
    """Release one counter and reuse its slot or residue at every PC."""
    out = {}
    for route in ("alternate", "third_set", "cold", "cached", "stale"):
        spill = route not in ("alternate", "third_set")
        third = route == "third_set"
        d = blocked_home(guest, spill, third=third)
        initial = d.info("active")
        old = d.bind_wifi(0, 0, 1, False)
        slot = d.sample(0)[1]
        assert d.get(d.slot(slot, "place"), 1) == (15 if spill else 12 if third else 1)
        seq = cdm4.SEQ + (slot // 4) * 4

        def prepare():
            if route == "cold":
                d.rv.cpu.mem_write(cdm4.CACHE, bytes(128))
            if route in ("cached", "stale"):
                d.send(0, 1, 456)
                if route == "stale":
                    d.rv.put(cdm4.CACHE + 4, 0)

        prepare()
        d.send(0, 1, 890)
        assert d.sample(0)[2] == (2 if route in ("cached", "stale") else 1)
        steps = d.rv.insns + d.rv.forward_insns
        d.remove(old)
        busy = 0
        for step in range(1, steps + 1):
            old = d.bind_wifi(0, 0, 1, False)
            assert d.sample(0)[1] == slot
            prepare()
            cut = []

            replacement = 16384 if spill or third else 25186
            # Target the very same free slot with another FOE ID.
            # The third-set and spill cases also reuse the hint byte.
            if third:
                assert cdm4.alternate(replacement, 12) == cdm4.alternate(0, 12)
            if not spill and not third:
                assert cdm4.bucket(replacement) == cdm4.bucket(0)
                assert cdm4.alternate(replacement, 1) == cdm4.alternate(0, 1)

            def swap(cpu, pc, size, data):
                if cut or d.rv.insns + d.rv.forward_insns != step:
                    return
                pending = d.rv.read(seq) & 1
                d.remove(old)
                new = d.bind_wifi(replacement, 1, 1, True)
                cut.append((pending, new))
                assert d.info("active") == initial + 1
                assert (d.sample(replacement)[1] != slot) == bool(pending)

            handle = d.rv.cpu.hook_add(
                g.uc.UC_HOOK_CODE, swap, begin=cdm4.img.CDM4_ENTRY, end=cdm4.img.CDM4_ENTRY + 4095
            )
            d.send(0, 1, 891)
            d.rv.cpu.hook_del(handle)
            assert len(cut) == 1 and not d.rv.read(seq) & 1
            pending, new = cut[0]
            busy += pending
            assert not d.sample(replacement)[0] and d.tc(new[1]) == (0, 0)
            d.send(replacement, 1, 1200)
            assert d.tc(new[1]) == (1, 1200)
            d.remove(new)
        assert 0 < busy < steps and not d.info("faults")
        out[route] = dict(cuts=steps, busy=busy)
    return out


def spill_controls(guest):
    for spill in (False, True):
        d = blocked_home(guest, spill)
        item = d.bind_wifi(0, 0, 2, True, bridge=True)
        d.send(0, 2, 1140)
        assert d.sample(0)[5] and d.tc(item[1]) == (1, 1140)
        slot = d.sample(0)[1]
        assert d.get(d.slot(slot, "place"), 1) == (15 if spill else 1)
        d.send(0, 2, 900)
        if spill:
            d.put(ARM_INDEX + 4, 0, 4)
        else:
            d.rv.put(cdm4.HINT, 0, 1)
        assert not d.sample(0)[0] and d.info("faults") == 1
        assert d.tc(item[1]) == (0, 0)
        d.call("airoha_ppe_foe_flow_remove_entry", PPE, item[1])
        if spill:
            assert not d.rv.read(cdm4.CTL + 16) and d.info("faults") == 2

    for corrupt in ("owner", "tag", "hint"):
        d = blocked_home(guest, True)
        if corrupt == "hint":
            d.write_fail = 0x4780
        else:
            d.put(ARM_INDEX + (4 if corrupt == "owner" else 0), 17, 4)
        item = d.bind_wifi(0, 0, 1, False)
        assert d.info("faults") == 1 and not d.rv.read(cdm4.CTL + 16)
        assert d.entry(0)[3] & 0x30 == 0x20
        d.send(0, 1, 1000)
        assert not d.sample(0)[0] and d.tc(item[1]) == (0, 0)
        d.remove(item)
    return dict(bridge_paths=2, refused_publications=3, torn_samples_refused=True)


def controls(guest):
    d = guest(mode=2)
    old = d.bind_wifi(512, 0, 1, False)
    d.send(512, 1, 700, 2)
    snapshot = d.sample(512)
    assert snapshot[2:4] == (2, 1400)
    slot = snapshot[1]
    d.torn = 0x4E00 + slot // 4 * 4
    assert not d.sample(512)[0] and d.tc(old[1]) == (0, 0)
    d.torn = None
    assert d.sample(512) == snapshot and d.tc(old[1]) == (2, 1400)
    assert d.info("unstable") == 2
    # Same slot, tuple and radio after a fresh hardware bind. A stale
    # teardown must not invalidate or consume the new owner's credits.
    replacement = d.bind_wifi(512, 1, 1, False)
    assert not d.sample(512)[0]
    d.send(512, 1, 1024, 1)
    fresh = d.sample(512)
    assert fresh[1] == slot and fresh[-1] != snapshot[-1] and fresh[2:4] == (1, 1024)
    assert d.tc(old[1]) == (0, 0)
    d.call("airoha_ppe_foe_flow_remove_entry", PPE, old[1])
    assert d.sample(512) == fresh
    # Live BSS drift or an ingress-supplied packet for another WCID cannot earn credit.
    orig = d.entry(512)
    other = bytearray(orig)
    other[43] ^= 1
    d.set_row(512, other)
    assert not d.sample(512)[0]
    d.set_row(512, orig)
    d.send(512, 2, 901)
    assert d.sample(512) == fresh
    d.send(512, 1, 300, 3)
    assert d.tc(replacement[1]) == (4, 1924)
    # Regression must retire the slot, not issue a huge unsigned TC delta.
    d.rv.put(cdm4.counter(slot), 2)
    assert not d.sample(512)[0] and d.tc(replacement[1]) == (0, 0)
    assert d.info("faults") == 1
    d.remove(replacement)
    new = d.bind_wifi(512, 2, 0, True)
    assert d.sample(512)[1] != slot
    d.send(512, 0, 180, 2)
    assert d.tc(new[1]) == (2, 360)
    d.remove(new)

    d = guest(mode=2)
    h = 350
    d.write_fail = 0x5000 + 8 * cdm4.bucket(h)
    failed = d.bind_wifi(h, 0, 2, True)
    assert d.info("faults") == 1 and not d.rv.read(cdm4.CTL + 16)
    assert d.entry(h)[3] & 0x30 == 0x20 and not d.sample(h)[0]
    d.remove(failed)

    d = guest(mode=2)
    u = d.bind_wifi(51, 0, 1, False)
    d.send(51, 1, 641, 1)
    assert d.sample(51)[0]
    d.read_fail = cdm4.counter(d.sample(51)[1]) - cdm4.RAM
    assert not d.sample(51)[0] and d.tc(u[1]) == (0, 0)
    assert d.info("faults") == 1
    d.read_fail = None
    d.remove(u)
    return dict(
        stale_remove=True,
        collision=True,
        regression_retired=True,
        bss_drift=True,
        unstable_retried=True,
        access_faults=True,
    )


def bridge_aggregate(guest):
    for wifi in (False, True):
        d = guest(mode=2)
        h = 404
        _, rule, _ = d.bind_wifi(h, 0, 2, wifi, 0, bridge=True)
        child = d.allocated[-1]
        second = 16582
        d.bind_wifi(second, 0, 2, wifi, 5, bridge=True, existing=True)
        assert d.info("active") == d.info("bridges") == 2
        d.send(h, 2, 321, 2)
        d.send(second, 2, 1000, 3)
        assert d.sample(h)[2:4] == (2, 642)
        assert d.sample(second)[2:4] == (3, 3000)
        assert d.tc(rule) == (5, 3642) and d.tc(rule) == (0, 0)
        previous = d.sample(h)[-1]
        # Age out the first row without tearing down the L2 rule.
        row = bytearray(d.entry(h))
        row[3] &= ~0x30
        d.set_row(h, row)
        d.send(second, 2, 700)
        assert d.tc(rule) == (1, 700)
        assert child in d.freed and d.info("bridges") == 1
        d.bind_wifi(h, 0, 2, wifi, 1, bridge=True, existing=True)
        assert not d.sample(h)[0] and d.sample(h)[-1] != previous
        d.send(h, 2, 800)
        d.send(second, 2, 333)
        assert d.tc(rule) == (2, 1133) and d.tc(rule) == (0, 0)
        d.call("airoha_ppe_foe_flow_remove_entry", PPE, rule)
        assert not d.info("active") and len(d.freed) == 3
        assert d.entry(h)[3] & 0x30 == d.entry(second)[3] & 0x30 == 0
    return dict(directions=2, children=2, expired_and_reused=True)


def admission(guest):
    dirty = (0x4754, 0x475C, 0x4768, 0x4780, 0x47FC, 0x5000, 0x4FFC, 0x5FF8, 0x6414, 0x6418)
    for region in ("missing", "base", "short", "map"):
        d = guest(region=region)
        assert not d.ops["regmap_write"] and not d.rv.read(cdm4.CTL + 16)
    for stale in dirty:
        d = guest(stale=stale)
        assert not d.ops["regmap_write"]
        assert not d.get(DL + d.off("tx8_downlink", "map"))
    for mode in (0, 3):
        d = guest(mode=mode)
        assert not d.ops["regmap_read"] and not d.ops["regmap_write"]
        item = d.bind_wifi(313, 0, 1, True)
        d.send(313, 1, 500)
        assert not d.sample(313)[0] and d.tc(item[1]) == (0, 0)
        d.remove(item)
    d = guest()
    d.put(DL + d.off("tx8_downlink", "serial"), 0xFFFFFFFF, 4)
    item = d.bind_wifi(313, 0, 1, True)
    assert not d.info("active") and not d.rv.read(cdm4.CTL + 16)
    d.remove(item)
    return dict(
        stale_boot=len(dirty),
        invalid_regions=4,
        invalid_or_disabled=2,
        serial_exhaustion=True,
    )


def table_dump(d, entries, *, bound=True):
    """Run the actual seq operations over a synthetic table of a specified size."""
    def table_size(cpu, pc, size, data):
        cpu.reg_write(X[0], entries)
        cpu.reg_write(arm.UC_ARM64_REG_PC, cpu.reg_read(arm.UC_ARM64_REG_LR))

    site = d.symbols["airoha_ppe_get_total_num_entries"]
    handle = d.u.hook_add(g.uc.UC_HOOK_CODE, table_size, begin=site, end=site)
    try:
        kind = "bind" if bound else "all"
        rows = d.read_file(f"airoha_ppe_debugfs_foe_{kind}_show")
        assert d.dump_groups == (entries + 7) // 8
        return rows
    finally:
        d.u.hook_del(handle)


def snapshot(d, entries):
    """Exercise both compiled debugfs files and the redaction script."""
    with tempfile.TemporaryDirectory() as tmp:
        ppe = Path(tmp) / "ppe"
        ppe.mkdir()
        (ppe / "bind").write_text(table_dump(d, entries))
        (ppe / "accounting").write_text(d.read_file("airoha_tx8_counters_show"))
        script = g.ROOT / "tools/tx8_counter_snapshot.sh"
        output = subprocess.check_output(["sh", script, tmp], text=True)
        assert "hidden" not in output and "orig=" not in output
        return output


def full_pool_snapshot(d, items):
    from tx8_wifi_delta import check_pool

    entries = max(h for h, _, _ in items) + 1
    assert entries < 4096
    for h in range(entries):
        d.ram.setdefault(h, bytes(80))
    before = snapshot(d, entries)
    for i, (h, _, _) in enumerate(items):
        d.send(h, i % 3, 64 + i)
    result = check_pool(before, snapshot(d, entries), 512)
    assert (result["packets"], result["bytes"]) == (512, sum(range(64, 576)))
    assert result["wired_to_wifi"] == result["wifi_to_wifi"] == 256
    for i, (_, idx, _) in enumerate(items):
        assert d.tc(idx) == (1, 64 + i)
    return result


def debugfs(guest):
    """Use real bind and accounting print sites with a two-row table fixture."""
    from tx8_wifi_delta import check

    d = blocked_home(guest, True, mode=1)
    d.bind_wifi(0, 0, 0, False)
    d.bind_wifi(1, 1, 2, True, 5, bridge=True)
    for item in d.blockers:
        d.remove(item)
    assert d.info("spill") == d.info("alternate") == 1
    d.send(0, 0, 900)
    d.send(1, 2, 1000)

    before = snapshot(d, 2)
    assert "cdm4_layout=4 alternate=1 spill=1 allow_spill=1" in before
    assert "ppe_slot=00000 place=15 path=wired-to-wifi" in before
    assert "ppe_slot=00001 place=3 path=wifi-to-wifi" in before
    d.send(0, 0, 1200, 32)
    middle = snapshot(d, 2)
    d.send(1, 2, 900, 48)
    after = snapshot(d, 2)
    return [
        check(before, middle, 0, "wired-to-wifi", 32, 38400),
        check(middle, after, 1, "wifi-to-wifi", 48, 43200),
    ]


def test(elf, addresses, pair, baseline, radio):
    for band in range(3):
        for why in ("ambiguous", "third"):
            radio.forward(struct.pack("<Q6s18x", RX + 0x100, DST), band, True, why)
    radio.receive(bytes(radio.skb_size), 7 << 21 | 14 << 16 | 666)

    def guest(**kwargs):
        return Pair(elf, addresses, pair, radio, **kwargs)

    reference = None
    if baseline:
        old = Pair(elf, addresses, baseline, radio, mode=1)
        assert not old.rv.read(cdm4.CTL + 16) and not old.ops["regmap_write"]
        if old.rv.v1 or old.rv.v2 or old.rv.v3:
            reference = cdm4.sweep(old.rv, previous=old.rv.v1)
    return dict(
        bindings=matrix(guest),
        capacity=pressure(guest),
        placement=collision_load(guest),
        turnover=churn(guest),
        budget=budget(guest),
        negative=controls(guest),
        interleaving=races(guest),
        displaced_races=displaced_races(guest),
        spill_integrity=spill_controls(guest),
        aggregation=bridge_aggregate(guest),
        admission=admission(guest),
        debugfs=debugfs(guest),
        radio=dict(radio.counts),
        previous_firmware_refused=bool(baseline),
        previous_cost=reference,
        physical=False,
        scope="Compiled mt76 and PPE with RV32. Modeled radio setup, wired descriptors, unbound rows, MSG1 hash, register responses and DMA grants.",
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    p = argparse.ArgumentParser()
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--mt76", type=Path, required=True)
    p.add_argument("--pair", type=Path, required=True)
    p.add_argument("--baseline", type=Path)
    a = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        elf, addresses, digest = g.link(a.kernel, Path(tmp), ethernet=True)
        root = Path(tmp) / "radio"
        air_kernel.link(root, a.mt76, kernel=a.kernel)
        air_kernel.layout(root)
        radio = air_kernel.run(root, None, ppe_callback=(PPE, SKB))
        report = test(elf, addresses, a.pair, a.baseline, radio)
        report["ethernet_object_sha256"] = digest
        print(json.dumps(report, indent=2))
