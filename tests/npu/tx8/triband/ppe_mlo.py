"""Linked Airoha + mac80211/cfg80211 + mt76 + RV32 PPE bind replay.

Run with Kbuild objects from a matched r6 export. The kernel's netdev
lookup and memory allocation, radio measurements, direct routes, unbound rows,
register replies and DMA are fixtures. The netfilter rule/TC cases run real
Kbuild rule construction and driver registration. Other cases inject TC
templates to vary the hardware inputs. Wireless path ops, the DSCP map,
association setup, route packing, revalidation, bind, hardware accounting
lease and worker handoff execute guest code. No RF or physical timing.
"""

import argparse
import json
import shutil
import struct
import subprocess
import tempfile
from collections import Counter
from itertools import permutations
from pathlib import Path

import air_kernel
import cdm4_kernel as c
import g2_kernel as g

NETDEV = 0x16F1000
IFINDEX = 11
MASK = 0xF9
# EF, AF41, unmarked best effort, AF21, CS5, CS1 and CS6.
CLASSES = ((46, 6), (34, 4), (0, 0), (18, 3), (40, 5), (8, 1), (48, 7))


class MultiLink(c.Pair):
    def __init__(self, elf, imports, pair, radio, **kwargs):
        super().__init__(elf, imports, pair, radio, **kwargs)
        self.lookups = 0
        self.rule_allocations = []
        self.bad_band = None
        self.present = True
        for name, value, width in (
            ("ifindex", IFINDEX, 4),
            ("nd_net", imports["init_net"], 8),
            ("ieee80211_ptr", NETDEV + 0x1000, 8),
            ("state", 1, 8),
        ):
            self.put(NETDEV + self.off("net_device", name), value, width)

    def service(self, cpu, pc, size, data):
        name = self.services[pc]
        a, b, size = [cpu.reg_read(reg) for reg in g.X[:3]]
        if name in ("down_read", "up_read"):
            ret = 0
        elif name == "dev_get_by_index":
            assert a == self.symbols["init_net"] and b == IFINDEX
            ret = NETDEV
        elif name.startswith("__kmalloc") and not self.held:
            amount = size if "cache" in name else a
            assert 0 < amount < 0x4000 and len(self.rule_allocations) < 3, (name, amount)
            ret = 0x10B0000 + 0x4000 * len(self.rule_allocations)
            self.rule_allocations.append((ret, amount))
            self.u.mem_write(ret, bytes(amount))
        elif name == "memset" and size > 256:
            assert size <= 0x4000
            self.u.mem_write(a, bytes([b & 255]) * size)
            ret = a
        elif name not in ("dev_fill_forward_path", "dev_get_by_index_rcu"):
            return super().service(cpu, pc, size, data)
        elif name == "dev_get_by_index_rcu":
            assert self.in_rcu and self.held and a == self.symbols["init_net"] and b == IFINDEX
            self.lookups += 1
            ret = NETDEV if self.present else 0
        else:
            assert self.in_rcu and self.get(a) == NETDEV
            ctx = bytes(cpu.mem_read(a, self.off("net_device_path_ctx", "size")))
            assert bool(ctx[self.off("net_device_path_ctx", "airoha_bind")]) == bool(self.held)
            path = self.radio.mld_path(ctx)
            ret = 0 if path else -1
            if path:
                # mtk_wdma.mld_band occupies the padding before the
                # association cookie. Groups alone cannot distinguish
                # the two high bands.
                assert 1 <= path[22] <= 3 and path[16] == int(path[22] > 1)
                if self.held and self.bad_band is not None:
                    path = path[:22] + bytes([self.bad_band]) + path[23:]
                self.put(b, 1, 4)
                self.u.mem_write(b + self.off("net_device_path_stack", "path"), path)
        cpu.reg_write(g.X[0], ret & ((1 << 64) - 1))
        cpu.reg_write(g.arm.UC_ARM64_REG_PC, cpu.reg_read(g.arm.UC_ARM64_REG_LR))

    def register(self, ipv6, bridge, direction, dscp, priority, protocol, encap):
        # Give the driver's real rhashtable_insert_fast() four empty
        # buckets. Every case starts with a fresh table and TC block.
        table = g.ETH + self.off("airoha_eth", "flow_table")
        self.put(table, c.TABLE_L4)
        self.put(c.TABLE_L4, 4, 4)
        self.put(table + self.off("rhashtable", "max_elems"), 32, 4)
        self.u.mem_write(
            table + self.off("rhashtable", "p"),
            bytes(
                self.u.mem_read(
                    self.symbols["airoha_flow_table_params"], self.off("rhashtable_params", "size")
                )
            ),
        )
        rc = self.call(
            "test_route", g.PPE, ipv6, bridge, direction, dscp, priority, protocol, encap
        )
        assert rc == 1 and len(self.rule_allocations) == 3, (
            rc,
            self.rule_allocations,
            ipv6,
            bridge,
            direction,
            dscp,
            protocol,
            encap,
            self.radio.hints,
        )
        idx, amount = self.rule_allocations[-1]
        assert amount == self.entry_off("size")
        assert self.get(idx + self.entry_off("mld")) == self.radio.association
        assert self.get(idx + self.entry_off("tx8_bridged"), 1) == bridge
        assert not self.mutex
        return idx

    def install(self, h, n, kind, bridge, dscp, priority=None):
        """Give the TC template its real prepared entry and association identity."""
        idx = g.ENTRIES + n * 256
        self.u.mem_write(idx, bytes(256))
        self.u.mem_write(c.FLOW, c.DST + c.SRC + bytes(244))
        meta = c.FLOW + self.off("airoha_flow_data", "mld")
        if priority is not None:
            self.put(meta + self.off("tx8_mld", "up"), priority + 1, 1)
        assert not self.call(
            "airoha_ppe_foe_entry_prepare",
            g.ETH,
            c.OUTPUT,
            NETDEV,
            2 if bridge else kind,
            c.FLOW,
            17,
            dscp << 2,
        )
        assert self.get(meta) == self.radio.association
        assert self.get(meta + self.off("tx8_mld", "ifindex"), 4) == IFINDEX
        raw = bytes(self.u.mem_read(meta, self.off("tx8_mld", "size")))
        self.u.mem_write(idx + self.entry_off("mld"), raw)
        row = bytearray(self.u.mem_read(c.OUTPUT, 80))
        if bridge:
            self.put(idx + self.entry_off("type"), 1, 4)
            self.lookup(g.PPE + self.off("airoha_ppe", "l2_flows"), c.TABLE_L2, idx)
        else:
            struct.pack_into("<II", row, 4, h + 1, 0xCA123456)
            struct.pack_into("<I", row, 12 if kind < 2 else 36, (0x1900 + h) | (443 << 16))
        self.u.mem_write(idx + self.entry_off("data"), bytes(row))
        if not bridge:
            assert not self.call("airoha_ppe_foe_flow_commit_entry", g.PPE, idx)
        return idx

    def hit(self, h, wifi):
        self.sources[h] = 7 if wifi else 2
        self.ticks += 1000
        self.put(self.symbols["jiffies"], self.ticks)
        if wifi:
            self.u.mem_write(g.SKB, bytes(self.off("sk_buff", "size")))
            self.put(g.SKB + self.off("sk_buff", "head"), c.RX)
            self.put(g.SKB + self.off("sk_buff", "data"), c.RX)
            header = bytes(self.u.mem_read(g.SKB, self.off("sk_buff", "size")))
            new, args = self.radio.receive(header, (7 << 21) | (15 << 16) | h)
            self.u.mem_write(g.SKB, new)
            self.call("airoha_ppe_check_skb", *args)
        else:
            self.receive_lan(h)

    def admit(self, idx, h, wifi, kind, bridge=False, reject=False, routed_bridge=False):
        if bridge:
            raw = bytearray(80)
            struct.pack_into("<I", raw, 0, (kind << 25) | (1 << 30))
        else:
            raw = bytearray(self.u.mem_read(idx + self.entry_off("data"), 80))
        raw[3] = raw[3] & ~0x30 | 0x10
        self.set_row(h, raw)
        before = self.lookups
        self.hit(h, wifi)
        assert self.lookups == before + 1
        row = self.entry(h)
        if reject:
            assert row == raw
            return
        assert row[3] & 0x30 == 0x20, (h, kind, wifi, bridge, self.lookups, self.radio.hints[-2:])
        assert bool(row[3] & 1) != bool(bridge or routed_bridge)
        # The two high bands share output group one, with distinct
        # WCID and BSS. The lower band uses group zero.
        wdma = struct.unpack_from("<H", row, 50 if kind >= 4 else 46)[0]
        ib2 = struct.unpack_from("<I", row, 44 if kind >= 4 else 16)[0]
        band = (wdma & 2047) - 100
        assert band in (0, 1, 2), row.hex()
        assert (ib2 >> 5) & 15 == 7
        assert (ib2 & 31) == (wdma >> 11 & 1) == int(band != 0)
        assert row[43] == 12 + band
        return band

    def counter(self, name):
        return self.get(g.PPE + self.off("airoha_ppe", name))

    def reported_band(self, h):
        self.snapshot(h)
        return self.get(g.REPORT + self.off("airoha_tx8_report", "mld_band"), 1) - 1


def check_nat(row, encap, direction):
    src, dst = 0xC0000201, 0xC6336402
    private = (src, dst, 443, 45000)
    public = (0xCB007163, dst, 443, 56789) if encap == 3 else (src, 0xCB007163, 56789, 45000)
    if direction:
        private, public = [(b, a, sp, dp) for a, b, dp, sp in (public, private)]
    assert struct.unpack_from("<IIHH", row, 4) == private
    assert struct.unpack_from("<IIHH", row, 20) == public


def wan_rules(guest, radio):
    """Route from an encapsulated wired input to a native MLO destination.

    Linux sees the ingress tuple after the route lookup. The PPE UNBIND
    hit is a fixture and cannot demonstrate hardware VLAN or SID matching.
    """
    totals = Counter()
    # Match WAN_VLAN and WAN_PPPOE in flowtable.c. Each tested radio
    # pair gets queue pressure on its preferred leg after registration.
    vlan, pppoe = 1 << 3, 1 << 4
    for layout, flags in (("vlan", vlan), ("pppoe", pppoe), ("pppoe_vlan", vlan | pppoe)):
        for primary, secondary in ((0, 1), (1, 2), (2, 0)):
            for direction in (0, 1):
                for protocol in (6, 17):
                    # A WAN download is an original DNAT or a reply to SNAT.
                    nat = 3 if direction else 4
                    for ipv6, dscp, up, edit in (
                        (0, 0, 0, 0),
                        (0, 46, 6, nat),
                        (1, 34, 4, 0),
                        (1, 8, 1, 0),
                    ):
                        d = guest(mode=2)
                        radio.setup_mld(primary, secondary)
                        idx = d.register(ipv6, 0, direction, dscp, 0, protocol, flags | edit)
                        assert radio.hints == [(0, up + 1)]
                        preferred, alt = (secondary, primary) if up & 1 else (primary, secondary)
                        pending = [0, 0, 0]
                        pending[preferred] = 120
                        radio.queues(pending)
                        band = d.admit(idx, 531, False, 5 if ipv6 else 0)
                        assert band == (alt if MASK & (1 << up) else preferred)
                        assert radio.hints == [(0, up + 1), (1, up + 1)]
                        row = d.entry(531)
                        # No VLAN layer or PPPoE push in the published FOE row.
                        assert not row[2] & 0x4F
                        if edit:
                            check_nat(row, edit, direction)
                        length = 1492 if flags & pppoe else 1500
                        d.send(531, band, length)
                        assert d.sample(531)[2:4] == (1, length)
                        assert d.tc(idx) == (1, length)
                        d.remove((531, idx, 0))
                        assert not d.info("active")
                        totals[layout] += 1
                        totals[f"band_{band}"] += 1
                        totals["ipv6" if ipv6 else "ipv4"] += 1
                        totals["ipv4_nat"] += int(bool(edit))
                        totals["tcp" if protocol == 6 else "udp"] += 1
                        totals["reply" if direction else "original"] += 1
    return dict(totals)


def rules(guest, radio):
    """Real netfilter match, actions and TC registration for direct routes."""
    result = Counter()
    for ipv6 in (0, 1):
        for bridge in (0, 1):
            for direction in (0, 1):
                for protocol in (6, 17):
                    for dscp, prio, up, encap in (
                        (46, 0, 6, 0),
                        (34, 0, 4, 1),
                        (0, 0, 0, 0),
                        (46, 259, 3, 0),
                        (46, 42, 6, 0),
                        (8, 0, 1, 0),
                        (18, 0, 3, 2),
                        (40, 0, 5, 3),
                        (46, 0, 6, 4),
                    ):
                        if (encap >= 2 and bridge) or (encap >= 3 and ipv6):
                            continue
                        d = guest(mode=2)
                        radio.setup_mld()
                        idx = d.register(ipv6, bridge, direction, dscp, prio, protocol, encap)
                        assert radio.hints == [(0, up + 1)], (radio.hints, dscp, prio)
                        preferred = 1 + (up & 1)
                        radio.queues((0, 88, 0) if preferred == 1 else (0, 0, 88))
                        band = d.admit(
                            idx, 531, bool(direction), 5 if ipv6 else 0, routed_bridge=bridge
                        )
                        row = d.entry(531)
                        assert row[2] & 15 == int(encap == 1)
                        assert bool(row[2] & 0x40) == (encap == 2)
                        if encap == 1:
                            assert struct.unpack_from("<H", row, 48 if ipv6 else 44)[0] == 24
                        if encap in (3, 4):
                            check_nat(row, encap, direction)
                        assert band == (3 - preferred if MASK & (1 << up) else preferred)
                        assert radio.hints[-1] == (1, up + 1)
                        d.send(531, band, 128)
                        assert d.sample(531)[2:4] == (1, 128) and d.sample(531)[5] == bridge
                        d.remove((531, idx, 0))
                        result["ipv6" if ipv6 else "ipv4"] += 1
                        result["bridged" if bridge else "routed"] += 1
                        result["vlan"] += int(encap == 1)
                        result["pppoe"] += int(encap == 2)
                        result["ipv4_nat"] += int(encap in (3, 4))
                        result["tcp" if protocol == 6 else "udp"] += 1
                        result["reply" if direction else "original"] += 1
    return dict(result)


def active_dump(guest, radio):
    """Cross two page boundaries, an empty group and a partial final group."""
    d = guest(mode=2)
    radio.setup_mld()
    rows = {}
    for i, h in enumerate((7, 8, 23, 33)):
        radio.queues((0, 0, 90) if i % 2 else (0, 90, 0))
        kind = 5 if i % 2 else 0
        idx = d.install(h, i, kind, False, 46)
        band = d.admit(idx, h, bool(i % 2), kind)
        d.send(h, band, 218)
        rows[h] = idx, band
    for h in range(34):
        d.ram.setdefault(h, bytes(80))
    d.set_row(0, struct.pack("<I", 1 << 28) + bytes(76))
    assert not c.table_dump(d, 0)
    for bound in (True, False):
        lines = c.table_dump(d, 34, bound=bound).splitlines()
        if not bound:
            first = lines.pop(0)
            assert first.startswith("00000 UNB") and "mlo_band=" not in first
        assert [int(line.split()[0], 16) for line in lines] == list(rows)
        for line, (idx, band) in zip(lines, rows.values(), strict=True):
            assert f" mlo_band={band} " in line
            assert line.endswith(" packets=1 bytes=218 source=npu-cdm4")
    assert "ppe_mlo_active=4 band0=0 band1=2 band2=2" in c.snapshot(d, 34)
    for h, (idx, _) in rows.items():
        assert d.tc(idx) == (1, 218)  # The diagnostic reads preserved TC credit.
        d.remove((h, idx, 0))
    assert not d.info("active")
    return {"indices": 34, "groups": d.dump_groups, "labelled": len(rows)}


def interactive_binds(guest, radio):
    """Model overlapping long-lived flows with empty host TXQs and changing MIB pressure.

    Traffic is batched into 100 ms windows for accounting. The busy times
    are inputs to the selector, independent of the selected destinations.
    """
    # First window, DSCP, IPv4/IPv6 row type, Wi-Fi input, rate, frames per burst, bytes.
    streams = {
        "game": (0, 0, 0, False, 128, 1, 144),
        "audio": (2, 46, 5, True, 50, 1, 218),
        "video": (4, 34, 5, False, 30, 6, 1200),
        "late_video": (10, 40, 0, True, 30, 4, 1100),
    }
    report = {}
    for mode in ("fixed", "adaptive"):
        radio.setup_mld()
        radio.reset_radio("fixed" if mode == "fixed" else None)
        d = guest(mode=2)
        active, admissions, totals = {}, {}, Counter()
        costs = {}
        airtime = [0, 0, 0]
        for band in (1, 2):
            assert radio.survey(band, 4950, (0, 0, 0, 0), switch=True) is None
            assert radio.survey(band, 4975, (0, 0, 0, 0)) is None
        for window in range(20):
            at = 5000 + window * 25
            radio.queues((0, 0, 0), at=at)
            busy = 1 if window < 10 else 2
            for band in (1, 2):
                percent = 84 if band == busy else 11
                airtime[band] += percent * 1000
                assert radio.survey(band, at, (0, 0, airtime[band], 0)) == percent
            for i, (name, spec) in enumerate(streams.items()):
                start, dscp, kind, wifi, hz, width, length = spec
                if window < start:
                    continue
                h = 480 + i * 8192
                if window == start:
                    idx = d.install(h, i, kind, False, dscp)
                    # Only the UNBIND hit through the published row. The TC
                    # template, surveys and subsequent CDM4 handoffs are
                    # outside this interval. Keep both linked guests in scope.
                    counts = Counter()
                    with (
                        air_kernel.meter(d.u, counts, "ethernet", g.TEXT),
                        radio.meter_radio(counts),
                    ):
                        band = d.admit(idx, h, wifi, kind)
                    assert counts["ethernet"] > 0 and counts["radio"] > 0
                    costs[name] = dict(counts, total=sum(counts.values()))
                    assert band == (busy if mode == "fixed" else 3 - busy), (name, mode, band)
                    admissions[name] = band
                    active[h] = idx, band, d.entry(h), d.sample(h)[-1]
                idx, band, row, lease = active[h]
                if window == 10 and start < window:
                    # A second host notification after pressure reverses must
                    # leave both the hardware route and its counter in place.
                    d.hit(h, wifi)
                bursts = ((window + 1) * hz // 10) - (window * hz // 10)
                d.send(h, band, length, bursts * width)
                totals[name] += bursts * width
                valid, _, packets, size, _, _, cookie = d.sample(h)
                assert valid and cookie == lease and d.entry(h) == row
                assert packets == totals[name] and size == length * packets
                assert d.reported_band(h) == band
            assert d.info("active") == d.lookups == len(active)
        assert d.counter("mld_binds") == len(streams)
        for h, (idx, _, _, _) in active.items():
            d.remove((h, idx, 0))
        assert not d.info("active")
        report[mode] = {
            "bands": admissions,
            "packets": dict(totals),
            "bind_lookups": d.lookups,
            "arm64_at_bind": costs,
        }
    assert report["fixed"]["packets"] == report["adaptive"]["packets"]
    return report


def test(guest, radio):
    result = Counter()
    d = guest(mode=2)
    # Deliberately change the load between the TC request and the
    # hardware unbound hit. Reuse the original rule after natural aging.
    radio.setup_mld()
    idx = d.install(355, 0, 0, False, 46)
    assert radio.hints == [(0, 7)]
    radio.queues((0, 80, 0))
    assert d.admit(idx, 355, False, 0) == 2
    assert radio.hints[-1] == (1, 7)
    d.send(355, 2, 218, 3)
    assert d.sample(355)[2:4] == (3, 654)
    assert d.tc(idx) == (3, 654)
    old = d.entry(355), d.sample(355)
    radio.queues((0, 0, 80))
    d.hit(355, False)
    assert d.lookups == 1 and (d.entry(355), d.sample(355)) == old
    assert d.admit(idx, 355, False, 0) == 1
    assert d.info("active") == 1 and old[1][-1] != d.sample(355)[-1]
    d.send(355, 2, 1200)  # late packet of the previous route
    assert not d.sample(355)[0]
    d.send(355, 1, 180)
    assert d.tc(idx) == (1, 180) and d.tc(idx) == (0, 0)
    d.remove((355, idx, 0))
    assert not d.info("active")
    result["aged_rebind"] += 1

    for p, s in permutations(range(3), 2):
        radio.setup_mld(p, s)
        for bridge in (False, True):
            for wifi in (False, True):
                for kind in (0, 1, 4, 5):
                    for dscp, tid in CLASSES:
                        h = (kind & 3) * 8192 + 462
                        preferred = s if tid & 1 else p
                        alt = p if tid & 1 else s
                        pending = [0, 0, 0]
                        pending[preferred] = 120
                        radio.queues(pending)
                        idx = d.install(h, 0, kind, bridge, dscp)
                        band = d.admit(idx, h, wifi, kind, bridge)
                        assert radio.hints[-2:] == [(0, tid + 1), (1, tid + 1)]
                        assert band == (alt if MASK & (1 << tid) else preferred)
                        assert d.info("active") == 1
                        size = (128, 218, 1200)[tid % 3]
                        d.send(h, band, size)
                        assert d.sample(h)[2:4] == (1, size)
                        assert d.tc(idx) == (1, size)
                        d.call("airoha_ppe_foe_flow_remove_entry", g.PPE, idx)
                        assert not d.info("active")
                        result["bridged" if bridge else "routed"] += 1
                        result["wifi_in" if wifi else "wired_in"] += 1
                        result["band_" + str(band)] += 1
    assert d.counter("mld_binds") == 2 + 6 * 4 * 4 * len(CLASSES)
    for band in range(3):
        committed = d.get(g.PPE + d.off("airoha_ppe", "mld_band") + 8 * band)
        assert committed == result[f"band_{band}"] + int(band != 0)
    assert "mlo_binds=674 mlo_rejected=0 band0=224 band1=225 band2=225" in d.read_file(
        "airoha_tx8_counters_show"
    )

    # These faults arrive *after* an admissible template, at the last
    # opportunity before hardware ownership. No stale cookie may bind.
    radio.setup_mld()
    d = guest()
    for fault in (
        "reused",
        "partial",
        "setup",
        "port",
        "released",
        "ttlm",
        "transition",
        "ttlm_third",
        "ttlm_narrow",
        "ttlm_sleep",
        "quiet",
        "advertised",
        "emlsr",
        "emlmr",
        "dormant",
        "unknown",
        "nstr",
        "both_asleep",
        "key",
        "csa",
        "reset",
        "disabled",
        "netdev_gone",
        "peer_transition",
        "key_error",
        "no_band",
        "wrong_group",
        "invalid_band",
    ):
        for bridge in (False, True):
            radio.reset_radio()
            idx = d.install(177, 0, 0, bridge, 0)
            d.present = fault != "netdev_gone"
            d.bad_band = {"no_band": 0, "wrong_group": 1, "invalid_band": 4}.get(fault)
            radio.reset_radio(fault)
            d.admit(idx, 177, bridge, 0, bridge, reject=True)
            assert not d.info("active") and not d.counter("mld_binds"), fault
            d.call("airoha_ppe_foe_flow_remove_entry", g.PPE, idx)
            result["stale_or_ineligible"] += 1
            d.present = True
            d.bad_band = None
    assert d.counter("mld_stale") == result["stale_or_ineligible"]

    for control, priority, expected, chosen in (
        ("fixed", None, 6, 1),
        ("qos_map", None, 5, 2),
        ("qos_map", 3, 3, 2),
        ("asleep", None, 6, 2),
        ("weak_target", None, 6, 1),
        ("ttlm_primary", None, 6, 1),
        ("ttlm_secondary", None, 6, 2),
        ("ttlm_both", None, 6, 2),
        ("ttlm_primary", 3, 3, 1),
    ):
        radio.reset_radio(control)
        radio.queues(
            (0, 0 if control == "qos_map" else 80, 0),
            strength=(55, 55, 85 if control == "weak_target" else 55),
        )
        idx = d.install(176, 0, 5, False, 46, priority)
        assert d.admit(idx, 176, True, 5) == chosen
        assert radio.hints[-1] == (1, expected + 1)
        d.remove((176, idx, 0))
        result["policy_controls"] += 1

    radio.setup_mld()
    radio.queues((0, 0, 0))
    for i, busy in ((1, 82), (2, 12)):
        # Start a separate channel interval, even when an earlier replay
        # used this guest at a later tick with a nonzero MIB baseline.
        assert radio.survey(i, 1950, (0, 0, 0, 0), switch=True) is None
        assert radio.survey(i, 1975, (0, 0, 0, 0)) is None
        assert radio.survey(i, 2000, (5000, 3000, busy * 1000 - 9000, 1000)) == busy
    for tick, expected in ((2000, 2), (2075, 2), (2078, 1)):
        radio.queues((0, 0, 0), at=tick)
        idx = d.install(108, 0, 0, False, 46)
        assert d.admit(idx, 108, True, 0) == expected
        d.remove((108, idx, 0))
        result["channel_pressure"] += 1
    assert radio.survey(1, 2100, (0, 0, 0, 0), switch=True) is None
    assert radio.survey(2, 2100, (0, 0, 0, 0), fault="offset") is None
    assert radio.survey(2, 2125, (0, 0, 0, 0)) is None
    assert radio.survey(2, 2150, (2000000, 0, 0, 0)) is None
    assert radio.survey(2, 2175, (0, 0, 0, 0)) is None

    # Reject late malformed rows and discard the old busy indication on
    # transport failure. A new baseline is needed before steering again.
    at = 2200
    step = (1000, 2000, 3000, 4000)
    for fault in ("tag", "length", "offset", "short", "split", "timeout", "overflow"):
        assert radio.survey(2, at, (0, 0, 0, 0), switch=True) is None
        assert radio.survey(2, at + 25, step) is None
        assert radio.survey(2, at + 50, tuple(x * 2 for x in step)) == 10
        bad = ((1 << 64) - 1, 1, 2, 3) if fault == "overflow" else tuple(x * 3 for x in step)
        totals = radio.survey_totals(2)
        assert radio.survey(2, at + 75, bad, fault=fault) is None
        assert radio.survey(2, at + 100, tuple(x * 4 for x in step)) is None
        assert radio.survey_totals(2) == totals
        assert radio.survey(2, at + 125, tuple(x * 5 for x in step)) == 10
        delta = tuple(x - y for x, y in zip(radio.survey_totals(2), totals, strict=True))
        assert delta == (1000, 2000, 5000, 10000), (fault, delta)
        at += 150
        result["survey_reply_recovery"] += 1

    # One counter can reset while the composite busy total still increases.
    for field in range(4):
        assert radio.survey(2, at, (0, 0, 0, 0), switch=True) is None
        assert radio.survey(2, at + 25, step) is None
        totals = radio.survey_totals(2)
        reset = tuple(0 if i == field else v + 5000 for i, v in enumerate(step))
        assert sum(reset) > sum(step)
        assert radio.survey(2, at + 50, reset) is None
        assert radio.survey_totals(2) == totals
        assert radio.survey(2, at + 75, reset) is None
        resumed = tuple(x + y for x, y in zip(reset, step, strict=True))
        assert radio.survey(2, at + 100, resumed) == 10
        at += 125
        result["survey_reset_recovery"] += 1

    # Aging must revoke the old observer even if revalidation fails.
    # A subsequent statistics poll must not turn the bind template
    # into an UNBIND, or a later successful lookup cannot re-admit it.
    for bridge in (False, True):
        for h in (205, 17411):
            d = guest(mode=2)
            radio.setup_mld()
            idx = d.install(h, 0, 0, bridge, 46)
            assert d.admit(idx, h, True, 0, bridge) == 1
            d.send(h, 1, 218)
            old = d.sample(h)
            assert old[0] and d.info("active") == 1
            radio.reset_radio("key")
            d.admit(idx, h, True, 0, bridge, reject=True)
            assert not d.info("active") and d.tc(idx) == (0, 0)
            radio.reset_radio()
            assert d.admit(idx, h, True, 0, bridge) == 1
            d.send(h, 1, 218)
            assert d.sample(h)[-1] != old[-1] and d.info("active") == 1
            d.call("airoha_ppe_foe_flow_remove_entry", g.PPE, idx)
            assert not d.info("active")
            result["failed_readmission"] += 1

    # Exact ownership also matters without a spare observer. Accept
    # timestamp refreshes, but never erase another WCID at that slot.
    for mode in (0, 1):
        for bridge in (False, True):
            for h in (214, 16481):
                d = guest(mode=mode, limit=1)
                radio.setup_mld()
                if mode:
                    first = d.install(390, 1, 5, False, 0)
                    d.admit(first, 390, True, 5)
                idx = d.install(h, 0, 0, bridge, 46)
                band = d.admit(idx, h, False, 0, bridge)
                assert d.reported_band(h) == band
                assert d.info("active") == mode
                if mode:
                    assert d.info("limited") == 1 and not d.info("full")
                new = bytearray(d.entry(h))
                new[46] ^= 1
                d.set_row(h, new)
                assert d.reported_band(h) == -1
                d.call("airoha_ppe_foe_flow_remove_entry", g.PPE, idx)
                assert d.entry(h) == new
                if mode:
                    d.remove((390, first, 0))
                result["unmetered_stale_remove"] += 1

    # With the same tuple and no observer, a stale callback cannot
    # distinguish a new rule by the row bytes alone.
    for bridge in (False, True):
        d = guest(mode=0)
        radio.setup_mld()
        old = d.install(413, 0, 0, bridge, 0)
        d.admit(old, 413, False, 0, bridge)
        current = d.install(413, 1, 0, bridge, 0)
        d.admit(current, 413, False, 0, bridge)
        bound = d.entry(413)
        d.call("airoha_ppe_foe_flow_remove_entry", g.PPE, old)
        assert d.entry(413) == bound
        d.call("airoha_ppe_foe_flow_remove_entry", g.PPE, current)
        assert d.entry(413)[3] & 0x30 == 0
        result["identical_replacement"] += 1

    # Spread 512 active MLD leases across both ingress classes, SRAM
    # banks and DRAM. A 513th flow must still reach BIND.
    d = guest()
    radio.setup_mld()
    rows = []
    for n in range(513):
        h = (n * 3253 + 347) & 32767
        wifi = bool(n & 1)
        kind = 5 if n & 2 else 0
        dscp, tid = CLASSES[n % len(CLASSES)]
        radio.queues((0, 0, 100) if n & 4 else (0, 100, 0), at=4000 + n)
        idx = d.install(h, n, kind, False, dscp)
        band = d.admit(idx, h, wifi, kind)
        expected = (1 if n & 4 else 2) if MASK & (1 << tid) else (1 + (tid & 1))
        assert band == expected
        rows.append((h, idx, band))
    assert d.counter("mld_binds") == d.lookups == 513
    assert d.info("active") == 512 and d.info("full") == 1
    slots = set()
    for i, (h, idx, band) in enumerate(rows):
        d.send(h, band, 218)
        valid, slot, packets, size, path, bridge, cookie = d.sample(h)
        assert d.reported_band(h) == band
        if i < 512:
            assert valid and cookie and not bridge and (packets, size) == (1, 218)
            assert path == ("wifi-to-wifi" if i & 1 else "wired-to-wifi")
            slots.add(slot)
        else:
            assert not valid and d.entry(h)[3] & 0x30 == 0x20
        d.remove((h, idx, 0))
    assert len(slots) == 512 and not d.info("active") and d.lookups == 513
    result["simultaneous_mld_leases"] = len(slots)
    result["bands_with_and_without_lease"] = len(rows)
    result["overflow_forwarded"] = 1
    return dict(result, physical=False, scope=__doc__)


def build_rules(root, kernel):
    # Use the kernel's own flags, struct layout and inline definitions.
    src = Path(__file__).with_name("flowtable.c")
    shutil.copyfile(src, root / src.name)
    (root / "Makefile").write_text("obj-m := flowtable.o\nccflags-y += -I$(srctree)\n")
    subprocess.run(
        ["make", "-s", "-C", kernel, "ARCH=arm64", "LLVM=1", f"M={root}", "flowtable.o"],
        stdout=subprocess.DEVNULL,
        check=True,
    )
    return root / "flowtable.o"


def scenarios(guest, radio):
    report = test(guest, radio)
    report["netfilter_tc"] = rules(guest, radio)
    report["wan_tc"] = wan_rules(guest, radio)
    report["interactive_binds"] = interactive_binds(guest, radio)
    report["active_dump"] = active_dump(guest, radio)
    return report


def run(kernel, mt76, wireless, pair):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        tc = build_rules(root, kernel)
        elf, addresses, digest = g.link(kernel, root, ethernet=True, flowtable=tc)
        air_kernel.link(root, mt76, wireless=wireless, kernel=kernel)
        air_kernel.layout(root)
        radio = air_kernel.run(root, None, ppe_callback=(g.PPE, g.SKB))

        def guest(**kw):
            return MultiLink(elf, addresses, pair, radio, **kw)

        report = scenarios(guest, radio)
        report["kernel"] = json.loads((root / "platform.json").read_bytes())
        report["objects"] = {
            p.name: g.digest(p)
            for p in (
                tc,
                mt76 / "mt76.o",
                mt76 / "mt7996/mt7996e.o",
                wireless / "net/mac80211/iface.o",
                wireless / "net/wireless/util.o",
            )
        }
        report["objects"]["airoha-eth.o"] = digest
        return report


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("kernel", "mt76", "wireless", "pair"):
        parser.add_argument("--" + arg, type=Path, required=True)
    print(json.dumps(run(**vars(parser.parse_args())), indent=2))
