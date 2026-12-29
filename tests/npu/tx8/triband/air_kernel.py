"""Optional ARM64 Kbuild and checked RV32 handoff replay for the r6 radio.

Uses prepared mt76.o and mt7996e.o with DWARF. The radio TXQ selector, queue
submission, NPU DMA wrapper, descriptor builder and cleanup run as ARM64.
Kernel locks, allocation, DMA addresses, PID/token services and radio credit
are modeled. This records requested band and station identity, never RF.
"""

import argparse
import json
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from hashlib import sha256
from itertools import permutations
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn import arm64_const as arm

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests/npu/tx8"))
X = [getattr(arm, f"UC_ARM64_REG_X{i}") for i in range(31)]
TEXT, IMPORTS, STOP = 0x400000, 0x900000, 0x910000


def link(A, m):
    objs = [m / "mt7996/mt7996e.o", m / "mt76.o"]
    spec = json.loads((ROOT / "firmware/tx8-r6.json").read_bytes())
    for n, digest in spec["radio_files"].items():
        assert sha256((m / n).read_bytes()).hexdigest() == digest, n
    A.mkdir(parents=True, exist_ok=True)
    defined = set()
    needed = set()
    for obj in objs:
        with obj.open("rb") as f:
            elf = ELFFile(f)
            assert elf.has_dwarf_info() and elf["e_machine"] == "EM_AARCH64"
            assert b"w1700k_mlo=v2\0" in elf.get_section_by_name(".modinfo").data()
            for s in elf.get_section_by_name(".symtab").iter_symbols():
                if not s.name or s["st_info"]["bind"] == "STB_LOCAL":
                    continue
                if s["st_shndx"] == "SHN_UNDEF":
                    needed.add(s.name)
                else:
                    assert s.name not in defined, s.name
                    defined.add(s.name)
    addrs = {n: IMPORTS + 32 * i for i, n in enumerate(sorted(needed - defined))}
    assert max(addrs.values()) < STOP
    assert all(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", n) for n in addrs)
    (A / "imports.json").write_text(json.dumps(addrs))
    subprocess.run(
        [
            "ld.lld",
            "-m",
            "aarch64elf",
            "--entry=mt7996_tx_prepare_skb",
            f"-Ttext={TEXT:#x}",
            *[f"--defsym={n}={a:#x}" for n, a in addrs.items()],
            *objs,
            "-o",
            A / "test.elf",
        ],
        check=True,
    )


def layout(A):
    with (A / "test.elf").open("rb") as f:
        elf = ELFFile(f)
        fields = {}
        for cu in elf.get_dwarf_info().iter_CUs():
            for die in cu.iter_DIEs():
                if (
                    die.tag not in ("DW_TAG_structure_type", "DW_TAG_union_type")
                    or "DW_AT_name" not in die.attributes
                    or not die.has_children
                ):
                    continue
                name = die.attributes["DW_AT_name"].value.decode()
                if not name.startswith(
                    (
                        "tx8_",
                        "airoha_",
                        "ieee80211_",
                        "mt76_",
                        "mt7996_",
                        "net_device_path",
                        "sk_buff",
                        "cfg80211_chan_def",
                    )
                ):
                    continue
                if name in fields:
                    continue
                vals = {}

                def walk(die, offset=0, vals=vals):
                    for field in die.iter_children():
                        if field.tag != "DW_TAG_member":
                            continue
                        off = offset + getattr(
                            field.attributes.get("DW_AT_data_member_location"), "value", 0
                        )
                        if "DW_AT_name" not in field.attributes:
                            walk(field.get_DIE_from_attribute("DW_AT_type"), off, vals)
                        else:
                            key = field.attributes["DW_AT_name"].value.decode()
                            vals[key] = off
                            if "DW_AT_bit_size" in field.attributes:
                                vals[key + "@"] = [
                                    field.attributes["DW_AT_data_bit_offset"].value + 8 * offset,
                                    field.attributes["DW_AT_bit_size"].value,
                                ]

                walk(die)
                vals["size"] = die.attributes["DW_AT_byte_size"].value
                fields[name] = vals
    (A / "fields.json").write_text(json.dumps(fields, indent=2))


M = 0x2000000
BUS, DRV, OPS = M + 0x10000, M + 0x11000, M + 0x12000
PHYS = (M, M + 0x13000, M + 0x15000)
Q = M + 0x18000
VIF, STA = M + 0x20000, M + 0x30000
TXQ, SKB, TI, KEY, DATA = M + 0x40000, M + 0xA0000, M + 0x42000, M + 0x43000, M + 0x44000
DESC, ENTRY, CACHE = M + 0x100000, M + 0x180000, M + 0x200000
STRIDE = 0x40000
REGMAP, TX_BASE = M + 0xD0000, 0x30D0A0
STACK, TASK = M + 0xEE000, M + 0xEF000
IDS = (7, 2, 12)


def run(A, pair):
    from streams import RINGS, SIZE, Session

    flds = json.loads((A / "fields.json").read_text())

    def o(t, f):
        return flds[t][f]

    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    u.mem_map(0x200000, 0x300000)
    u.mem_map(IMPORTS, 0x20000)
    u.mem_map(M, 0x300000)
    with (A / "test.elf").open("rb") as stream:
        binary = ELFFile(stream)
        for seg in binary.iter_segments():
            if seg["p_type"] == "PT_LOAD":
                u.mem_write(seg["p_vaddr"], seg.data())
        sym = {s.name: s["st_value"] for s in binary.get_section_by_name(".symtab").iter_symbols()}
    svc = {addr: name for name, addr in json.loads((A / "imports.json").read_text()).items()}

    def put(addr, value, n=8):
        u.mem_write(addr, value.to_bytes(n, "little"))

    def get(addr, n=8):
        return int.from_bytes(u.mem_read(addr, n), "little")

    def field(ptr, t, field, val, n=8):
        put(ptr + o(t, field), val, n)

    def bf(ptr, t, name, val):
        bit, n = o(t, name + "@")
        off = ptr + bit // 8
        mask = ((1 << n) - 1) << (bit % 8)
        put(off, (get(off) & ~mask) | ((val << (bit % 8)) & mask))

    def call(name, *args):
        u.reg_write(arm.UC_ARM64_REG_SP, STACK)
        u.reg_write(arm.UC_ARM64_REG_LR, STOP)
        for reg, val in zip(X, args):
            u.reg_write(reg, val)
        try:
            u.emu_start(sym[name], STOP, count=75000)
        except Exception:
            print(name, hex(u.reg_read(arm.UC_ARM64_REG_PC)), file=sys.stderr)
            raise
        assert u.reg_read(arm.UC_ARM64_REG_PC) == STOP
        return u.reg_read(X[0])

    u.reg_write(arm.UC_ARM64_REG_SP_EL0, TASK)
    pending = set()
    credits = [0, 0]
    index_error = False
    kicks = [0, 0]
    status = []
    calls = Counter()

    def service(cpu, pc, size, data):
        a, b, c, d = [u.reg_read(x) for x in X[:4]]
        name = svc[pc]
        calls[name] += 1
        ret = 0
        if name in ("_raw_spin_lock", "_raw_spin_lock_bh", "_raw_spin_lock_irqsave"):
            assert a not in pending
            pending.add(a)
        elif name in ("_raw_spin_unlock", "_raw_spin_unlock_bh", "_raw_spin_unlock_irqrestore"):
            pending.remove(a)
        elif name == "__sw_hweight16":
            ret = (a & 0xFFFF).bit_count()
        elif name in (
            "__rcu_read_lock",
            "__rcu_read_unlock",
            "is_vmalloc_addr",
            "__dma_sync_single_for_cpu",
            "__dma_sync_single_for_device",
        ):
            pass
        elif name in ("regmap_read", "regmap_write"):
            group, offset = divmod(b - TX_BASE, 16)
            assert a == REGMAP and group in (0, 1)
            if name == "regmap_read":
                assert offset == 12
                if index_error:
                    ret = -5
                else:
                    put(c, credits[group], 4)
            else:
                assert offset == 8
                kicks[group] = c
        elif name == "__wake_up":
            pass
        elif name == "dma_map_page_attrs":
            assert d == 1200
            ret = 0x86000000 + 4096 * calls[name]
        elif name == "memset":
            assert c < 2048
            u.mem_write(a, bytes([b]) * c)
            ret = a
        elif name in ("memmove", "memcpy"):
            assert c < 2048
            u.mem_write(a, bytes(u.mem_read(b, c)))
            ret = a
        elif name == "mt76_token_consume":
            ret = 8192 + calls[name]
        elif name == "mt76_tx_status_skb_add":
            assert a == M and c == SKB + len(status) * 0x400
            status.append(b)
            ret = pid
        else:
            raise AssertionError(name)
        u.reg_write(X[0], ret)
        u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

    u.hook_add(UC_HOOK_CODE, service, begin=IMPORTS, end=STOP - 1)
    for fn in ["mt76_token_consume", "mt76_tx_status_skb_add"]:
        svc[sym[fn]] = fn
        u.hook_add(UC_HOOK_CODE, service, begin=sym[fn], end=sym[fn])

    def md(f, v, n=8):
        field(M, "mt76_dev", f, v, n)

    md("rev", 0x79900000, 4)
    md("bus", BUS)
    md("dma_dev", BUS + 0x800)
    md("tx8_dual", 1, 1)
    md("drv", DRV)
    md("queue_ops", OPS)
    field(M + o("mt76_dev", "npu_dma"), "mt76_npu_dma_lifetime", "hold", 1, 1)
    mm = M + o("mt76_dev", "mmio")
    field(mm, "mt76_mmio", "npu", TASK)
    field(TASK, "airoha_npu", "regmap", REGMAP)
    field(mm + o("mt76_mmio", "npu_irq"), "mt76_npu_irq", "running", 1, 1)
    field(DRV, "mt76_driver_ops", "txwi_size", 76, 2)
    field(DRV, "mt76_driver_ops", "txq_air_phy", sym["mt7996_tx8_air_phy"])
    field(DRV, "mt76_driver_ops", "tx_prepare_skb", sym["mt7996_tx_prepare_skb"])
    field(OPS, "mt76_queue_ops", "tx_queue_skb", sym["mt76_dma_tx_queue_skb"])
    mv = VIF + o("ieee80211_vif", "drv_priv")
    ms = STA + o("ieee80211_sta", "drv_priv")
    addr = bytes.fromhex("020304050607")
    u.mem_write(DATA, addr + bytes.fromhex("0203040607010800") + bytes(1186))
    u.mem_write(STA + o("ieee80211_sta", "addr"), addr)
    links = sum(1 << x for x in IDS)
    field(STA, "ieee80211_sta", "mlo", 1, 1)
    field(STA, "ieee80211_sta", "valid_links", links, 2)
    field(STA, "ieee80211_sta", "wme", 1, 1)
    field(ms, "mt7996_sta", "peer_mld_links", links, 2)
    field(ms, "mt7996_sta", "vif", mv)
    field(ms, "mt7996_sta", "conn_state", 2, 1)
    for k in ("active_links", "valid_links"):
        field(VIF, "ieee80211_vif", k, links, 2)
    field(VIF, "ieee80211_vif", "type", 3, 4)
    field(TXQ, "ieee80211_txq", "sta", STA)
    field(TXQ, "ieee80211_txq", "vif", VIF)
    field(KEY, "ieee80211_key_conf", "flags", 8, 2)
    field(KEY, "ieee80211_key_conf", "keyidx", 1, 1)
    field(KEY, "ieee80211_key_conf", "link_id", 255, 1)
    wcid = []
    for i, n in enumerate(IDS):
        phy = PHYS[i]
        put(M + o("mt76_dev", "phys") + 8 * i, phy)
        field(phy, "mt76_phy", "band_idx", i, 1)
        field(phy, "mt76_phy", "state", 7)
        field(phy, "mt76_phy", "dev", M)
        group = int(i != 0)
        q = Q + group * 0x1000
        put(phy + o("mt76_phy", "q_tx") + 2 * 8, q)
        field(q, "mt76_queue", "flags", 0x200 | group, 2)
        field(q, "mt76_queue", "ndesc", 1024, 4)
        field(q, "mt76_queue", "hw_idx", 18 if not group else 21, 1)
        field(q, "mt76_queue", "dev", M)
        field(q, "mt76_queue", "wed_regs", TX_BASE + group * 16, 4)
        field(q, "mt76_queue", "desc", DESC + group * STRIDE)
        field(q, "mt76_queue", "entry", ENTRY + group * STRIDE)
        vl = mv + i * 0x2000
        field(vl, "mt76_vif_link", "band_idx", i, 1)
        field(vl, "mt76_vif_link", "idx", 12 + i, 1)
        field(vl, "mt76_vif_link", "omac_idx", 4 + i, 1)
        field(vl, "mt76_vif_link", "wmm_idx", i, 1)
        put(mv + o("mt7996_vif", "mt76") + 8 * n, vl)
        conf = M + 0x90000 + i * 0x2000
        field(conf, "ieee80211_bss_conf", "enable_beacon", 1, 1)
        field(conf, "ieee80211_bss_conf", "link_id", n, 1)
        put(VIF + o("ieee80211_vif", "link_conf") + 8 * n, conf)
        sl = ms + i * 0x2000
        wcid.append(sl)
        field(sl, "mt7996_sta_link", "sta", ms)
        field(sl, "mt7996_sta_link", "connected", 1, 1)
        for name, val in [("sta", 1), ("link_id", n), ("phy_idx", i)]:
            bf(sl, "mt76_wcid", name, val)
        field(sl, "mt76_wcid", "link_valid", 1, 1)
        field(sl, "mt76_wcid", "idx", 100 + i, 2)
        field(sl, "mt76_wcid", "hw_key_idx", 1, 1)
        field(sl, "mt76_wcid", "def_wcid", ms)
        put(M + o("mt76_dev", "wcid") + 8 * (100 + i), sl)
        put(ms + o("mt7996_sta", "link") + 8 * n, sl)
        pl = M + 0x50000 + i * 0x1000
        put(STA + o("ieee80211_sta", "link") + 8 * n, pl)
        field(pl, "ieee80211_link_sta", "sta", STA)
        field(pl, "ieee80211_link_sta", "link_id", n, 1)
        field(pl, "ieee80211_link_sta", "w1700k_peer_cap", 2, 2)
    assert get(sym["tx8_third_tids"], 1) == 0

    class Cleanup:
        def cleanup(self, g, i, ctrl):
            # Expose each actual RV32 progress signal through regmap, then run
            # the entire ARM64 completion walk, including queue accounting.
            q = Q + g * 0x1000
            address = DESC + g * STRIDE + i * SIZE
            assert get(address, 4) == ctrl
            assert get(q + o("mt76_queue", "tail"), 2) == i
            credits[g] = (i + 1) % 1024
            call("mt76_dma_tx_cleanup", M, q, 0)
            assert get(q + o("mt76_queue", "tail"), 2) == credits[g] and not pending
            return get(address, 4)

    pins = json.loads((ROOT / "firmware/tx8-r6.json").read_bytes())["checked_npu_pair"]
    rv = Session(Cleanup(), pair, [1024, 1024], pins)

    def frame(p, s, tid, mask):
        third = 3 - p - s
        field(ms, "mt7996_sta", "deflink_id", IDS[p], 1)
        field(ms, "mt7996_sta", "seclink_id", IDS[s], 1)
        field(ms, "mt7996_sta", "tx8_pair", (100 + p) | ((100 + s) << 16), 4)
        put(sym["tx8_third_tids"], mask, 1)
        field(TXQ, "ieee80211_txq", "tid", tid, 1)
        skb = SKB + len(status) * 0x400
        cache = CACHE + len(status) * 0x400
        u.mem_write(skb, bytes(512))
        field(skb, "sk_buff", "data", DATA)
        field(skb, "sk_buff", "head", DATA)
        field(skb, "sk_buff", "end", 2048, 4)
        field(skb, "sk_buff", "tail", 1200, 4)
        field(skb, "sk_buff", "len", 1200, 4)
        field(skb, "sk_buff", "protocol", 8, 2)
        field(skb, "sk_buff", "priority", tid, 4)
        cb = skb + o("sk_buff", "cb")
        put(cb, 1 << 14, 4)
        put(cb + 24, VIF)
        put(cb + 32, KEY)
        bf(cb, "ieee80211_tx_info", "tx_time_est", 16)
        head = M + o("mt76_dev", "txwi_cache")
        put(head, cache)
        put(head + 8, cache)
        put(cache, head)
        put(cache + 8, head)
        field(cache, "mt76_txwi_cache", "dma_addr", 0x81800000 + len(status) * 4096)
        u.mem_write(cache - 76, bytes(76))
        u.mem_write(TI, bytes(128))
        anchor = s if tid & 1 else p
        chosen = call("mt7996_tx8_txq_select", M, TXQ, wcid[p])
        assert chosen == wcid[anchor], (hex(chosen), anchor)
        bf(cb, "ieee80211_tx_info", "hw_queue", anchor << 2)
        result = call(
            "mt76_txq_submit",
            PHYS[anchor],
            Q + int(anchor != 0) * 0x1000,
            2,
            TXQ,
            wcid[anchor],
            skb,
            TI,
            TI + 8,
        )
        assert not pending
        fixed = bool(mask & (1 << tid))
        radio = third if fixed else anchor
        group = int(radio != 0)
        slot = (rv.moves[group] + len(rv.pending[group])) % 1024
        assert result == slot, (result, slot)
        row = bytes(u.mem_read(DESC + group * STRIDE + slot * SIZE, SIZE))
        assert struct.unpack_from("<I", row)[0] == (1 | (76 << 1) | (1200 << 18)), (
            p,
            s,
            tid,
            mask,
        )
        tx = row[16:92]
        d1, d5 = struct.unpack_from("<I", tx, 4)[0], struct.unpack_from("<I", tx, 20)[0]
        flags, token, bss, idx = struct.unpack_from("<HHBH", tx, 32)
        assert (idx, bss, status[-1]) == (100 + anchor, 12 + anchor, wcid[anchor])
        assert token == 8192 + len(status)
        if fixed or pid:
            assert flags & 1 and d1 & 4095 == idx
            assert ((d1 >> 12) & 3, (d1 >> 25) & 63, (d5 >> 15) & 1) == (
                radio,
                4 + radio,
                int(fixed),
            )
        else:
            # Unclassified 802.3 data may let the firmware build the MAC
            # descriptor. Fixed-air frames must override this optimization.
            assert not flags & 1 and not any(tx[:32])
        assert (
            get(
                ENTRY
                + group * STRIDE
                + slot * o("mt76_queue_entry", "size")
                + o("mt76_queue_entry", "wcid"),
                2,
            )
            == idx
        )
        assert get(cache + o("mt76_txwi_cache", "phy_idx"), 1) == radio
        assert get(TI + 8) == (Q + group * 0x1000 if (not radio) != (not anchor) else 0)
        # Transfer the same 208 bytes with no field correction. Queue all TIDs
        # before letting either serialized firmware worker consume a group.
        rv.u.mem_write(RINGS[group] + slot * SIZE, row)
        rv.pending[group].append(
            (slot, radio, tx, struct.unpack_from("<I", row, 4)[0], 1200, token)
        )
        return radio

    def queued(g):
        return get(Q + g * 0x1000 + o("mt76_queue", "queued"), 4)

    counts = Counter()
    coexisting = 0
    for p, s in permutations(range(3), 2):
        for mask, pid in ((0, 64), (0x24, 64), (0, 0), (0x24, 0)):
            radios = set()
            for tid in range(8):
                radio = frame(p, s, tid, mask)
                counts[radio] += 1
                radios.add(radio)
            assert len(radios) == (3 if mask else 2)
            # Leave all eight frames outstanding on the same station and
            # both physical rings until the doorbells have been checked.
            assert sum(map(queued, (0, 1))) == 8
            for g in (0, 1):
                assert queued(g) == len(rv.pending[g])
                if queued(g):
                    call("mt76_dma_kick_queue", M, Q + g * 0x1000)
                    assert kicks[g] == (credits[g] + queued(g)) % 1024
            if len(radios) == 3:
                coexisting += 1
            if coexisting == 1 and mask:
                # A stale, out-of-window or failed register read is not
                # permission to clear the submitted descriptors.
                for value in (0xFFFFFFFF, 1023, 0):
                    old = credits[1]
                    credits[1] = value
                    index_error = value == 0
                    call("mt76_dma_tx_cleanup", M, Q + 0x1000, 0)
                    assert queued(1) == len(rv.pending[1]), (value, queued(1), len(rv.pending[1]))
                    credits[1] = old
                    index_error = False
            while any(rv.pending):
                for g in (0, 1):
                    if rv.pending[g]:
                        rv.service(g)
            assert not queued(0) and not queued(1)
    assert len(rv.completed) == 192 and rv.served == counts and rv.copies == 384
    assert coexisting == 12 and get(M + o("mt7996_dev", "tx8_third_prepared")) == 24
    # A successful zero index after wrap means something different from
    # a failed read. Test both with five outstanding descriptors on each ring.
    for g in (0, 1):
        q = Q + g * 0x1000
        field(q, "mt76_queue", "head", 2, 2)
        field(q, "mt76_queue", "tail", 1021, 2)
        field(q, "mt76_queue", "queued", 5, 4)
        for i in (1021, 1022, 1023, 0, 1):
            put(DESC + g * STRIDE + i * SIZE, 1, 4)
            for name in ("skip_buf0", "skip_buf1"):
                bf(
                    ENTRY + g * STRIDE + i * o("mt76_queue_entry", "size"),
                    "mt76_queue_entry",
                    name,
                    1,
                )
        for index_error, credit, remaining in (
            (True, 0, 5),
            (False, 3, 5),
            (False, 0, 2),
            (False, 2, 0),
        ):
            credits[g] = credit
            call("mt76_dma_tx_cleanup", M, q, 0)
            assert queued(g) == remaining and not pending
            assert (
                sum(get(DESC + g * STRIDE + i * SIZE, 4) for i in (1021, 1022, 1023, 0, 1))
                == remaining
            )
    return {
        "physical": False,
        "rv32_handoffs": len(rv.completed),
        "three_radio_bursts": coexisting,
        "outstanding_per_burst": 8,
        "stale_progress_controls": 3,
        "wrap_progress_checks": 8,
        "without_status_request": 96,
        "gdma_copies": rv.copies,
        "cases": sum(counts.values()),
        "physical_band_requests": dict(counts),
        "forced": get(M + o("mt7996_dev", "tx8_third_prepared")),
        "calls": dict(calls),
    }


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mt76", type=Path, required=True)
    p.add_argument("--pair", type=Path, required=True)
    p.add_argument("--report", type=Path, required=True)
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        link(folder, args.mt76)
        layout(folder)
        result = run(folder, args.pair)
        result["objects"] = {
            obj.stem: sha256(obj.read_bytes()).hexdigest()
            for obj in (args.mt76 / "mt76.o", args.mt76 / "mt7996/mt7996e.o")
        }
        args.report.write_text(json.dumps(result, indent=2) + "\n")
        print(result["rv32_handoffs"], "MLO handoffs passed")
