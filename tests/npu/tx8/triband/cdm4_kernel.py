"""Exercise a Kbuild ARM64 PPE object against the actual checked RV32 CDM4 worker.

Synthetic unbound rows are the frame engine's input. Kernel services and regmap
are modeled, with each Linux SRAM operation applied to the same RV32 guest.
No board is used. Build the r6 kernel objects with DWARF before running.
"""

import argparse
import json
from pathlib import Path
import struct
import tempfile
from collections import Counter

import cdm4
import g2_kernel as g
from g2_kernel import PPE, ETH, TASK, SKB, TABLE, ENTRIES, REPORT, X, arm

DL = 0x1690000
RX, TABLE_L2, TABLE_L4, TC, ALLOC, FLOW, OUTPUT = [
    0x16A0000 + i * 0x1000 for i in (0, 1, 2, 3, 32, 5, 6)
]
MAP = 0x16B0000
DST = bytes.fromhex("020304050607")
SRC = bytes.fromhex("021001020304")


class Pair(g.Machine):
    def __init__(self, elf, addresses, pair, *, mode=1, qdma=False, stale=None):
        self.rv = cdm4.Worker(pair)
        if stale is not None:
            self.rv.put(cdm4.RAM + stale, 0xDEADBEEF)
        self.mode = mode
        self.mutex = False
        self.read_fail = None
        self.write_fail = None
        self.torn = None
        self.ops = Counter()
        self.sources = {}
        self.allocated = []
        self.freed = set()
        super().__init__(elf, addresses, mask=0)
        assert self.get(self.symbols["tx8_cdm4_accounting"], 4) == 1
        self.put(self.symbols["tx8_cdm4_accounting"], mode, 4)
        if not qdma:
            self.put(PPE + self.off("airoha_ppe", "tx8"), 0)
            self.put(self.symbols["tx8_ppe_counters"], 0, 1)
        assert self.off("tx8_downlink", "size") < 65536
        assert self.off("airoha_flow_table_entry", "size") <= 256
        self.put(PPE + self.off("airoha_ppe", "downlink"), DL if mode in (1, 2) else 0)
        self.put(TASK + self.off("airoha_npu", "regmap"), MAP)
        self.put(ETH + self.off("airoha_eth", "state"), 2)
        self.put(SKB + self.off("sk_buff", "head"), RX)
        self.u.mem_write(RX, DST + SRC + b"\x08\x00")
        self.call("tx8_dl_start", PPE, TASK)

    def service(self, cpu, pc, size, data):
        name = self.services[pc]
        a, b, c, d = [cpu.reg_read(reg) for reg in X[:4]]
        val = 0
        if name in ("regmap_read", "regmap_write"):
            assert self.held and a == MAP and 0x4800 <= b < 0x5C28 and not b % 4, (name, a, b)
            self.ops[name] += 1
            if name == "regmap_write":
                assert b == 0x5C10 or (b < 0x5C00 and (b - 0x4800) % 40 < 12)
                if b == self.write_fail:
                    val = -5
                else:
                    self.rv.put(cdm4.RAM + b, c & 0xFFFFFFFF)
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
            assert self.rcu
            self.put(b, 1, 4)
            base = b + self.off("net_device_path_stack", "path")
            self.put(base, 5, 4)
            self.u.mem_write(
                base + 16,
                struct.pack("<BBHBB", int(self.band != 0), 0, 100 + self.band, 12 + self.band, 0),
            )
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
            ETH + self.off("airoha_eth", "flow_table"), TABLE_L4, idx + self.entry_off("node")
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
            self.call("airoha_ppe_foe_entry_prepare", ETH, OUTPUT, RX + 0x100, kind, FLOW, 17, 0)
            == 0
        )
        return bytearray(self.u.mem_read(OUTPUT, 80))

    def bind_wifi(self, h, index, band, wifi, kind=0, *, bridge=False, existing=False):
        self.sources[h] = 7 if wifi else 2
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
        self.call("airoha_ppe_check_skb", PPE, SKB, h, int(wifi))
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
                            assert (
                                not valid and not pkts and not size and child == bridge and lease
                            )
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
    for h in range(128):
        band = h % 3
        item = d.bind_wifi(h, h, band, bool(h % 2), 5 if h % 4 < 2 else 0)
        items.append(item)
        d.send(h, band, 1000 + h)
    assert d.info("active") == 128 and d.info("wifi") == 64 and d.info("full") == 0
    extra = d.bind_wifi(128, 128, 2, True)
    assert d.info("full") == 1 and not d.sample(128)[0]
    assert d.entry(128)[3] & 0x30 == 0x20
    d.remove(extra)
    for h, idx, tag in items:
        assert d.sample(h)[2:4] == (1, 1000 + h)
        assert d.tc(idx) == (1, 1000 + h)
        assert d.tc(idx) == (0, 0)
    for item in reversed(items):
        d.remove(item)
    assert not d.info("active")
    return dict(simultaneous=128, overflow_kept_forwarding=True, operations=dict(d.ops))


def controls(guest):
    d = guest(mode=2)
    old = d.bind_wifi(512, 0, 1, False)
    d.send(512, 1, 700, 2)
    snapshot = d.sample(512)
    assert snapshot[2:4] == (2, 1400)
    slot = snapshot[1]
    cell = 0x4800 + slot * 40
    d.torn = cell + 12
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
    d.rv.put(cdm4.RAM + cell + 20, 2)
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
    d.write_fail = 0x4800 + 40 * cdm4.bucket(h)
    failed = d.bind_wifi(h, 0, 2, True)
    assert d.info("faults") == 1 and not d.rv.read(cdm4.CTL + 16)
    assert d.entry(h)[3] & 0x30 == 0x20 and not d.sample(h)[0]
    d.remove(failed)

    d = guest(mode=2)
    u = d.bind_wifi(51, 0, 1, False)
    d.send(51, 1, 641, 1)
    assert d.sample(51)[0]
    d.read_fail = 0x4800 + 40 * d.sample(51)[1] + 16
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
    for stale in (0x5C04, 0x5C10, 0x4800, 0x4800 + 127 * 40 + 12, 0x4800 + 64 * 40 + 16):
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
    return dict(stale_boot=5, invalid_or_disabled=2, serial_exhaustion=True)


def test(elf, addresses, pair, baseline):
    def guest(**kwargs):
        return Pair(elf, addresses, pair, **kwargs)

    if baseline:
        old = Pair(elf, addresses, baseline, mode=1)
        assert not old.rv.read(cdm4.CTL + 16) and not old.ops["regmap_write"]
    return dict(
        bindings=matrix(guest),
        capacity=pressure(guest),
        negative=controls(guest),
        aggregation=bridge_aggregate(guest),
        admission=admission(guest),
        previous_firmware_refused=bool(baseline),
        physical=False,
        scope="ARM64 driver and RV32 handoffs. Injected WDMA route, PPE rows, MSG1 hash, register responses and DMA grants.",
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    p = argparse.ArgumentParser()
    p.add_argument("--kernel", type=Path, required=True)
    p.add_argument("--pair", type=Path, required=True)
    p.add_argument("--baseline", type=Path)
    a = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        elf, addresses, digest = g.link(a.kernel, Path(tmp))
        report = test(elf, addresses, a.pair, a.baseline)
        report["ppe_object_sha256"] = digest
        print(json.dumps(report, indent=2))
