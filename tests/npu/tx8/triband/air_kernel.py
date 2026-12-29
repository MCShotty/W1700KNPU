"""Optional ARM64 Kbuild and checked RV32 handoff replay for the r6 radio.

Uses prepared mt76.o and mt7996e.o with DWARF. The radio TXQ selector, queue
submission, NPU DMA wrapper, descriptor builder and cleanup run as ARM64.
Status allocation and lookup run as ARM64. Locks, DMA, kernel IDR primitives,
radio credit, TXFREE records and returned TX status reports are modeled.
This records requested band and station identity, never RF.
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
            assert b"w1700k_latency=v1\0" in elf.get_section_by_name(".modinfo").data()
            if obj.name == "mt7996e.o":
                assert b"w1700k_roles=v1\0" in elf.get_section_by_name(".modinfo").data()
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
                            if name == "mt76_dev" and key == "tx8_band":
                                band = field.get_DIE_from_attribute(
                                    "DW_AT_type"
                                ).get_DIE_from_attribute("DW_AT_type")
                                b = {"size": band.attributes["DW_AT_byte_size"].value}
                                walk(band, 0, b)
                                fields["tx8_band"] = b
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
TXQ, SKB, TI, KEY, DATA = M + 0x40000, M + 0x240000, M + 0x42000, M + 0x43000, M + 0x44000
DESC, ENTRY, CACHE = M + 0x100000, M + 0x180000, M + 0x200000
STRIDE = 0x40000
REGMAP, TX_BASE = M + 0xD0000, 0x30D0A0
STACK, TASK = M + 0xEE000, M + 0xEF000
IDS = (7, 2, 12)


def run(A, pair, *, ppe_callback=None):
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
    dma_lengths = {}
    dequeued = []
    credits = [0, 0]
    index_error = False
    kicks = [0, 0]
    reply = 0
    mcu_buffer = M + 0x60000
    mcu_skb = mcu_buffer + 0x800
    tlv_len = 0
    status = []
    notifications = []
    idr = {}
    reports = {}
    frees = {}
    radio_for_skb = {}
    completed = set()
    unmapped = set()
    token_tree = M + o("mt76_dev", "token")
    tokens = 0
    deny_pid = False
    calls = Counter()

    def service(cpu, pc, size, data):
        nonlocal tokens, tlv_len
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
        elif name == "airoha_ppe_check_skb":
            notifications.append((a, b, c, d))
        elif name in ("__mt76_mcu_msg_alloc", "__mt76_connac_mcu_alloc_sta_req"):
            tlv_len = 0
            u.mem_write(mcu_buffer, bytes(2048))
            field(mcu_skb, "sk_buff", "data", mcu_buffer)
            ret = mcu_skb
        elif name in ("skb_put", "mt76_connac_mcu_add_nested_tlv"):
            assert a == mcu_skb
            ret = mcu_buffer + tlv_len
            if name == "skb_put":
                tlv_len += b
            else:
                assert d == mcu_buffer
                u.mem_write(ret, struct.pack("<HH", b, c))
                tlv_len += c
            assert tlv_len < 2048
        elif name == "mt76_mcu_skb_send_and_get_msg":
            assert b == mcu_skb and d == 1 and tlv_len > 0
            ret = reply
        elif name == "skb_pull":
            assert a == mcu_skb
            prior = get(a + o("sk_buff", "len"), 4)
            assert b <= prior
            ret = get(a + o("sk_buff", "data")) + b
            field(a, "sk_buff", "len", prior - b, 4)
            field(a, "sk_buff", "data", ret)
        elif name in (
            "consume_skb",
            "__dev_kfree_skb_any",
            "kfree_skb_reason",
            "sk_skb_reason_drop",
        ):
            assert mcu_skb in (a, b)
        elif name == "ieee80211_tx_dequeue":
            assert b == TXQ
            ret = dequeued.pop(0) if dequeued else 0
        elif name == "dma_map_page_attrs":
            assert d in (128, 144, 218, 1200)
            ret = 0x86000000 + 4096 * calls[name]
            dma_lengths[ret] = d
        elif name == "memset":
            assert c < 2048
            u.mem_write(a, bytes([b]) * c)
            ret = a
        elif name in ("memmove", "memcpy"):
            assert c < 2048
            u.mem_write(a, bytes(u.mem_read(b, c)))
            ret = a
        elif name == "dma_unmap_page_attrs":
            assert a == BUS + 0x800 and b not in unmapped and c == dma_lengths.pop(b)
            unmapped.add(b)
        elif name == "ieee80211_tx_status_ext":
            skb = get(b + o("ieee80211_tx_status", "skb"))
            assert skb not in completed and a == M + 0xD1000 + radio_for_skb[skb] * 0x100
            assert get(b + o("ieee80211_tx_status", "sta")) == STA
            completed.add(skb)
        elif name == "idr_alloc" and a == token_tree:
            assert M + o("mt76_dev", "token_lock") in pending and (c, d) == (8192, 24576)
            tokens += 1
            ret = 8192 + tokens
            idr[a, ret] = b
        elif name == "idr_alloc":
            assert M + o("mt76_dev", "status_lock") in pending
            assert (c, d) == (3, 127) and b == SKB + (len(status) - 1) * 0x400
            if deny_pid:
                ret = -28
            else:
                ret = next(n for n in range(c, d) if (a, n) not in idr)
                idr[a, ret] = b
        elif name == "idr_get_next":
            assert M + o("mt76_dev", "status_lock") in pending
            n = min((n for tree, n in idr if tree == a and n >= get(b, 4)), default=None)
            if n is not None:
                put(b, n, 4)
                ret = idr[a, n]
        elif name == "radix_tree_tagged":
            assert b == 0
            ret = int(not any(key[0] == a for key in idr))
        elif name == "idr_remove":
            lock = "token_lock" if a == token_tree else "status_lock"
            assert M + o("mt76_dev", lock) in pending
            ret = idr.pop((a, b), 0)
        elif name == "ieee80211_refresh_tx_agg_session_timer":
            assert a == STA and b < 8
        else:
            raise AssertionError(name)
        u.reg_write(X[0], ret)
        u.reg_write(arm.UC_ARM64_REG_PC, u.reg_read(arm.UC_ARM64_REG_LR))

    u.hook_add(UC_HOOK_CODE, service, begin=IMPORTS, end=STOP - 1)

    for name in ("__mt76_mcu_msg_alloc", "mt76_mcu_skb_send_and_get_msg"):
        svc[sym[name]] = name
        u.hook_add(UC_HOOK_CODE, service, begin=sym[name], end=sym[name])

    def track(cpu, pc, size, data):
        a, b, c = [u.reg_read(x) for x in X[:3]]
        assert a == M and c == SKB + len(status) * 0x400
        if len(status) >= 224 and not deny_pid:
            # Confirm that dequeue cleared the old PHY bits before the
            # packet was registered with this WCID for TX status.
            bit, width = o("ieee80211_tx_info", "hw_queue@")
            cb = c + o("sk_buff", "cb")
            hwq = (get(cb + bit // 8, 2) >> (bit % 8)) & ((1 << width) - 1)
            assert hwq >> 2 == wcid.index(b)
        status.append(b)

    add = sym["mt76_tx_status_skb_add"]
    u.hook_add(UC_HOOK_CODE, track, begin=add, end=add)

    def md(f, v, n=8):
        field(M, "mt76_dev", f, v, n)

    md("rev", 0x79900000, 4)
    md("bus", BUS)
    md("dma_dev", BUS + 0x800)
    md("tx8_dual", 1, 1)
    md("drv", DRV)
    md("token_start", 8192, 2)
    md("token_size", 16384, 2)
    md("queue_ops", OPS)
    field(M + o("mt76_dev", "npu_dma"), "mt76_npu_dma_lifetime", "hold", 1, 1)
    mm = M + o("mt76_dev", "mmio")
    field(mm, "mt76_mmio", "npu", TASK)
    field(TASK, "airoha_npu", "regmap", REGMAP)
    field(mm + o("mt76_mmio", "npu_irq"), "mt76_npu_irq", "running", 1, 1)
    field(DRV, "mt76_driver_ops", "txwi_size", 76, 2)
    field(DRV, "mt76_driver_ops", "txq_air_phy", sym["mt7996_tx8_air_phy"])
    field(DRV, "mt76_driver_ops", "tx_prepare_skb", sym["mt7996_tx_prepare_skb"])
    field(OPS, "mt76_queue_ops", "kick", sym["mt76_dma_kick_queue"])
    field(OPS, "mt76_queue_ops", "tx_queue_skb", sym["mt76_dma_tx_queue_skb"])
    field(OPS, "mt76_queue_ops", "tx_cleanup", sym["mt76_dma_tx_cleanup"])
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
    field(ms, "mt7996_sta", "tx8_setup_links", links, 2)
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

    def init_list(ptr):
        put(ptr, ptr)
        put(ptr + 8, ptr)

    init_list(M + o("mt76_dev", "wcid_list"))
    wcid = []
    for i, n in enumerate(IDS):
        phy = PHYS[i]
        put(M + o("mt76_dev", "phys") + 8 * i, phy)
        field(phy, "mt76_phy", "band_idx", i, 1)
        field(phy, "mt76_phy", "state", 7)
        field(phy, "mt76_phy", "dev", M)
        field(M + 0xD1000 + i * 0x100, "ieee80211_hw", "priv", phy)
        group = int(i != 0)
        q = Q + group * 0x1000
        field(phy, "mt76_phy", "hw", M + 0xD1000 + i * 0x100)
        for queue in range(5):
            put(phy + o("mt76_phy", "q_tx") + queue * 8, q)
        field(q, "mt76_queue", "flags", 0x200 | group, 2)
        field(q, "mt76_queue", "ndesc", 1024, 4)
        field(q, "mt76_queue", "hw_idx", 18 if not group else 21, 1)
        field(q, "mt76_queue", "dev", M)
        field(q, "mt76_queue", "regs", M + 0x500000 + (0xD8450 if group else 0xD4420))
        field(q, "mt76_queue", "wed_regs", TX_BASE + group * 16, 4)
        field(q, "mt76_queue", "desc", DESC + group * STRIDE)
        field(q, "mt76_queue", "entry", ENTRY + group * STRIDE)
        vl = mv + i * 0x2000
        field(vl, "mt76_vif_link", "mvif", mv + o("mt7996_vif", "mt76"))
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
        init_list(sl + o("mt76_wcid", "list"))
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

    if ppe_callback:
        # A second guest runs the Ethernet driver. Pass the exact path
        # context, queue metadata, skb and callback registers between them.
        ppe, pkt = ppe_callback
        ctx, out = TI, TI + 128
        svc[IMPORTS + 0xF000] = "airoha_ppe_check_skb"
        u.mem_map(ppe, 4096)
        u.mem_map(pkt, 4096)
        put(ppe + o("airoha_ppe_dev", "ops") + 8, IMPORTS + 0xF000)
        field(mm, "mt76_mmio", "ppe_dev", ppe)
        field(mm, "mt76_mmio", "regs", M + 0x500000)

        class Paths:
            skb_size = o("sk_buff", "size")
            mac_header = o("sk_buff", "mac_header")
            counts = Counter()

            def forward(self, context, band, mld=False, reject=None):
                assert len(context) == o("net_device_path_ctx", "size")
                u.mem_write(ctx, context)
                u.mem_write(out, bytes(32))
                dest = context[8:14]
                # For the explicit MLO case, a different peer setup makes
                # this address the secondary. Never pin a third station ID.
                primary = (band + 1) % 3 if mld else band
                secondary = (band + 2) % 3 if reject == "third" else band
                field(ms, "mt7996_sta", "deflink_id", IDS[primary], 1)
                field(ms, "mt7996_sta", "seclink_id", IDS[secondary], 1)
                field(ms, "mt7996_sta", "tx8_pair", (100 + primary) | ((100 + secondary) << 16), 4)
                field(STA, "ieee80211_sta", "mlo", int(mld), 1)
                field(STA, "ieee80211_sta", "valid_links", links if mld else 0, 2)
                u.mem_write(
                    STA + o("ieee80211_sta", "addr"),
                    dest if not mld or reject == "ambiguous" else bytes.fromhex("020304050688"),
                )
                for i in range(3):
                    partner = M + 0x50000 + i * 0x1000
                    address = dest if i == band else bytes.fromhex("0203040506") + bytes([0xA0 + i])
                    u.mem_write(partner + o("ieee80211_link_sta", "addr"), address)
                rc = call("mt7996_net_fill_forward_path", M + 0xD1000, VIF, STA, ctx, out)
                if reject:
                    assert rc & 0xFFFFFFFF == 0xFFFFFFED and get(ctx) == int.from_bytes(
                        context[:8], "little"
                    )
                    self.counts[reject] += 1
                    return
                assert not rc and not get(ctx) and get(out, 4) == 5, (hex(rc), band, mld)
                self.counts["explicit_mld" if mld else "single"] += 1
                return bytes(u.mem_read(out, o("net_device_path", "size")))

            def receive(self, header, word):
                assert len(header) == o("sk_buff", "size")
                u.mem_write(pkt, header)
                notifications.clear()
                call("mt76_npu_check_ppe", M, pkt, word)
                if (word >> 16) & 31 != 15:
                    assert not notifications
                    self.counts["other_reason"] += 1
                    return
                # The ARM64 ABI leaves upper bits of the u16 argument
                # unspecified. Deliver the unmodified register to Linux.
                assert len(notifications) == 1
                dev, buf, index, wlan = notifications[0]
                assert (dev, buf, index & 0xFFFF, wlan) == (ppe, pkt, word & 0xFFFF, 1)
                assert get(pkt + o("sk_buff", "hash"), 4) == word & 0xFFFF
                self.counts["wifi_ingress"] += 1
                return bytes(u.mem_read(pkt, len(header))), notifications[0]

        return Paths()

    # Exercise the real PEER_MLD and STA_REC_UPDATE command builders and
    # return paths. The modeled transport archives each TLV and supplies
    # the MCU status only. No firmware success is inferred from encoding.
    setup_runs = Counter()
    for primary, secondary in permutations(range(3), 2):
        spare = 3 - primary - secondary
        p, s = 100 + primary, 100 + secondary
        expected = p | (s << 16)

        def local(deflink, sec):
            field(ms, "mt7996_sta", "deflink_id", IDS[deflink], 1)
            field(ms, "mt7996_sta", "seclink_id", IDS[sec], 1)

        def active(bitmap):
            field(STA, "ieee80211_sta", "valid_links", bitmap, 2)
            for n, sl in zip(IDS, wcid):
                field(sl, "mt76_wcid", "link_valid", int(bool(bitmap & (1 << n))), 1)
            assert call("mt7996_mac_sta_links", M, VIF, STA) == bitmap

        def current_pair():
            return get(ms + o("mt7996_sta", "tx8_pair"), 4)

        def select():
            out = []
            for tid in (0, 1):
                field(TXQ, "ieee80211_txq", "tid", tid, 1)
                selected = call("mt7996_tx8_txq_select", M, TXQ, wcid[secondary])
                out.append(wcid.index(selected) if selected else None)
            return out

        def associate(bitmap):
            active(bitmap)
            local(primary, secondary)
            assert not call("mt7996_mcu_set_peer_mld", M, VIF, STA)
            assert get(mcu_buffer + 8, 2) == p and get(mcu_buffer + 17, 1) == bitmap.bit_count()
            assert struct.unpack("<3H", u.mem_read(mcu_buffer + 20, 6)) == (p, s, p)
            assert current_pair() == expected

        def rejoin(fail=False, partner_band=secondary, members=links):
            nonlocal reply
            reply = -110 if fail else 0
            rc = call(
                "mt7996_mcu_update_mld_sta",
                M,
                VIF,
                STA,
                mv + partner_band * 0x2000,
                wcid[partner_band],
            )
            assert rc & 0xFFFFFFFF == reply & 0xFFFFFFFF
            reply = 0
            fields = struct.unpack("<3HBB", u.mem_read(mcu_buffer + 10, 8))
            assert fields[:4] == (p, 100 + partner_band, p, members.bit_count()), fields
            listed = [
                struct.unpack("<HB", u.mem_read(mcu_buffer + 20 + 4 * i, 3))
                for i in range(fields[3])
            ]
            assert listed == [
                (100 + b, 12 + b)
                for b in sorted(range(3), key=IDS.__getitem__)
                if members & (1 << IDS[b])
            ]
            return bool(fields[4] & 4)

        associate(links)
        # Linux promoted S when P left. P returns with the original WCID.
        local(secondary, secondary)
        active(links & ~(1 << IDS[primary]))
        assert select() == [secondary, secondary]
        assert call("mt7996_tx8_partner", M, ms, links & ~(1 << IDS[primary]), 0) == IDS[secondary]
        active(links)
        assert rejoin()  # the acknowledged complete record really is identical
        partner = call("mt7996_tx8_partner", M, ms, links, 0)
        assert partner == IDS[primary]
        field(ms, "mt7996_sta", "seclink_id", partner, 1)
        assert select() == [primary, secondary]
        setup_runs["primary_return"] += 1
        local(primary, primary)
        active(links & ~(1 << IDS[secondary]))
        assert select() == [primary, primary]
        active(links)
        assert rejoin()
        partner = call("mt7996_tx8_partner", M, ms, links, 0)
        assert partner == IDS[secondary]
        field(ms, "mt7996_sta", "seclink_id", partner, 1)
        assert select() == [primary, secondary]
        setup_runs["secondary_return"] += 1

        # Same membership but an uncertain setup. Never skip the retry.
        field(ms, "mt7996_sta", "tx8_setup_links", 0, 2)
        assert not rejoin(True) and current_pair() == p
        assert select() == [primary, primary]
        assert not rejoin() and current_pair() == expected
        assert select() == [primary, secondary]
        assert rejoin()
        setup_runs["lost_reply"] += 1

        # Incremental activation must name all three before the trial.
        two = links & ~(1 << IDS[spare])
        associate(two)
        active(links)
        assert get(ms + o("mt7996_sta", "tx8_setup_links"), 2) == two
        assert not rejoin()
        assert get(ms + o("mt7996_sta", "tx8_setup_links"), 2) == links
        assert get(ms + o("mt7996_sta", "peer_mld_links"), 2) == two
        assert current_pair() == expected
        setup_runs["two_to_three"] += 1

        # A simultaneous add/remove may promote the previously unnamed
        # station, but only through the regular acknowledged setup path.
        # Returning to the original bitmap after that must not skip.
        associate(two)
        replacement = links & ~(1 << IDS[secondary])
        local(primary, primary)
        active(replacement)
        assert select() == [primary, primary]
        assert not rejoin(True, spare, replacement)
        assert current_pair() == p and select() == [primary, primary]
        assert not rejoin(False, spare, replacement)
        assert current_pair() == p | ((100 + spare) << 16)
        assert call("mt7996_tx8_partner", M, ms, replacement, 0) == IDS[spare]
        local(primary, spare)
        assert select() == [primary, spare]
        active(two)
        local(primary, primary)
        assert not rejoin(False, secondary, two)
        assert current_pair() == expected
        assert call("mt7996_tx8_partner", M, ms, two, 0) == IDS[secondary]
        local(primary, secondary)
        assert select() == [primary, secondary] and rejoin(False, secondary, two)
        setup_runs["replace_and_restore"] += 1
        active(links)
        assert not rejoin()
        assert get(ms + o("mt7996_sta", "tx8_setup_links"), 2) == links
    field(TXQ, "ieee80211_txq", "tid", 0, 1)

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

    # Cycle eight real txwi cache entries repeatedly through both paths.
    head = M + o("mt76_dev", "txwi_cache")
    pool = [CACHE + i * 0x400 for i in range(8)]
    for i, ptr in enumerate([head] + pool):
        put(ptr, ([head] + pool)[(i + 1) % 9])
        put(ptr + 8, ([head] + pool)[i - 1])
    for i, ptr in enumerate(pool):
        field(ptr, "mt76_txwi_cache", "dma_addr", 0x81800000 + i * 4096)
    gate = ms + o("mt7996_sta", "tx8_air_gate")

    def probe(band, name):
        return get(
            M
            + o("mt7996_dev", "tx8_probe")
            + band * o("mt7996_tx8_probe", "size")
            + o("mt7996_tx8_probe", name)
        )

    def frame(p, s, tid, mask, request=False, fallback=False, *, expected=None, length=1200):
        third = 3 - p - s
        field(ms, "mt7996_sta", "deflink_id", IDS[p], 1)
        field(ms, "mt7996_sta", "seclink_id", IDS[s], 1)
        field(ms, "mt7996_sta", "tx8_pair", (100 + p) | ((100 + s) << 16), 4)
        put(sym["tx8_third_tids"], mask, 1)
        field(TXQ, "ieee80211_txq", "tid", tid, 1)
        skb = SKB + len(status) * 0x400
        cache = get(head)
        assert cache in pool
        u.mem_write(skb, bytes(512))
        field(skb, "sk_buff", "data", DATA)
        field(skb, "sk_buff", "head", DATA)
        field(skb, "sk_buff", "end", 2048, 4)
        field(skb, "sk_buff", "tail", length, 4)
        field(skb, "sk_buff", "len", length, 4)
        field(skb, "sk_buff", "protocol", 8, 2)
        field(skb, "sk_buff", "priority", tid, 4)
        cb = skb + o("sk_buff", "cb")
        put(cb, (1 << 14) | int(request), 4)
        put(cb + 24, VIF)
        put(cb + 32, KEY)
        bf(cb, "ieee80211_tx_info", "tx_time_est", 16)
        u.mem_write(TI, bytes(128))
        anchor = s if tid & 1 else p
        chosen = call("mt7996_tx8_txq_select", M, TXQ, wcid[p])
        if expected is not None:
            anchor = expected
        assert chosen == wcid[anchor], (hex(chosen), anchor, p, s, tid)
        if expected is not None:
            # Requeued frames can carry old PHY bits. Route one through
            # the real dequeue, queue lock, descriptor builder and kick.
            bf(cb, "ieee80211_tx_info", "hw_queue", (3 << 2) | interactive.CLASSES[tid])
            field(chosen, "mt76_wcid", "tx_info", 1 << 31, 4)
            dequeued.append(skb)
            sent = call(
                "mt76_txq_send_burst",
                PHYS[anchor],
                Q + int(anchor != 0) * 0x1000,
                TXQ + o("ieee80211_txq", "drv_priv"),
                chosen,
            )
            assert sent == 1 and not dequeued
            assert get(cache + o("mt76_txwi_cache", "qid"), 1) == interactive.CLASSES[tid]
            result = credits[int(anchor != 0)]
        else:
            bf(cb, "ieee80211_tx_info", "hw_queue", anchor << 2)
            if deny_pid:
                radio_for_skb[skb] = third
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
        if deny_pid:
            assert result & (1 << 31) and get(gate, 4) & (1 << 10)
            assert not idr and not queued(0) and not queued(1)
            assert get(M + o("mt76_dev", "token_count"), 2) == 0 and skb in completed
            return
        fixed = bool(mask & (1 << tid)) and not fallback
        radio = third if fixed else anchor
        group = int(radio != 0)
        slot = (rv.moves[group] + len(rv.pending[group])) % 1024
        assert result == slot, (result, slot)
        row = bytes(u.mem_read(DESC + group * STRIDE + slot * SIZE, SIZE))
        assert struct.unpack_from("<I", row)[0] == (1 | (76 << 1) | (length << 18)), (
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
        assert idr[token_tree, token] == cache
        assert get(cache + o("mt76_txwi_cache", "skb")) == skb
        frees[token] = idx, skb
        radio_for_skb[skb] = radio
        tracked = (wcid[anchor] + o("mt76_wcid", "pktid"), d5 & 255) in idr
        if tracked:
            assert idr[wcid[anchor] + o("mt76_wcid", "pktid"), d5 & 255] == skb
            assert d5 & (1 << 10)
            reports[token] = (tid, radio, idx, d5 & 255)
        else:
            assert not d5 & (1 << 10) and not request
        if fixed or request:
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
            (slot, radio, tx, struct.unpack_from("<I", row, 4)[0], length, token)
        )
        return radio

    def queued(g):
        return get(Q + g * 0x1000 + o("mt76_queue", "queued"), 4)

    def kick():
        for g in (0, 1):
            assert queued(g) == len(rv.pending[g])
            if queued(g):
                call("mt76_dma_kick_queue", M, Q + g * 0x1000)
                assert kicks[g] == (credits[g] + queued(g)) % 1024

    order = Counter()

    def txfree(token):
        idx, skb = frees.pop(token)
        assert token in rv.completed
        before = get(gate, 4)
        payload = [6 << 27 | 1 << 16 | 16, 5 << 16, 1 << 31 | idx << 12, token | (0x7FFF << 15)]
        u.mem_write(TI, struct.pack("<4I", *payload))
        assert not call("mt7996_rx_check", M, TI, 16)
        assert get(gate, 4) == before and (token_tree, token) not in idr
        if token not in reports:
            assert skb in completed

    def power_event(radio, asleep, bitmap):
        # Inject a real UNI_PS event into mt7996_mcu_rx_event. Firmware
        # event production is modeled. The driver walks the actual TLV.
        entry = 100 + radio
        if bitmap:
            bits = bytearray(13)
            if asleep:
                bits[entry // 8] = 1 << (entry % 8)
            tlv = struct.pack("<HH", 2, 4 + len(bits)) + bits
        else:
            tlv = struct.pack("<4H", 1, 8, 1, entry | (int(asleep) << 15))
        event = bytearray(48)
        event[o("mt7996_mcu_rxd", "eid")] = 13
        event[o("mt7996_mcu_rxd", "option")] = 4
        event.extend(tlv)
        u.mem_write(mcu_buffer, bytes(event))
        field(mcu_skb, "sk_buff", "data", mcu_buffer)
        field(mcu_skb, "sk_buff", "len", len(event), 4)
        call("mt7996_mcu_rx_event", M, mcu_skb)
        assert bool(get(wcid[radio] + o("mt76_wcid", "flags")) & 2) == asleep
        setup_runs["ps_bitmap" if bitmap else "ps_list"] += 1

    def drain(fault=None):
        while any(rv.pending):
            for g in (0, 1):
                if rv.pending[g]:
                    rv.service(g)
        assert not queued(0) and not queued(1)
        # Feed an MPDU status only after the producer has handed off the
        # very same descriptor. No success is assumed from the DMA alone.
        for token in list(frees):
            if token not in reports:
                txfree(token)
        for token, (tid, radio, idx, pktid) in list(reports.items()):
            if fault == "timeout":
                before = get(gate, 4)
                assert before & (1 << 9)
                txfree(token)
                # An incomplete TXS must be ignored. Software can retire the
                # stale packet ID without reporting a successful air link.
                u.mem_write(TI, struct.pack("<16I", 64, 0, 0, 0, *([0] * 12)))
                assert not call("mt7996_rx_check", M, TI, 60)
                put(sym["jiffies"], get(sym["jiffies"]) + 1000000)
                call("mt76_tx_status_check", M, 0)
                assert get(gate, 4) == before
                del reports[token]
                continue
            early = bool(token % 2)
            order["txfree_first" if early else "txs_first"] += 1
            if early:
                txfree(token)
            assert token in rv.completed
            actual = (radio + 1) % 3 if fault == "wrong_band" else radio
            if fault == "stale":
                power_event(radio, True, True)
                power_event(radio, False, True)
                assert get(gate, 4) & (1 << 10)
            payload = [0] * 12
            payload[0] = (tid << 26) | (1 << 15) | (13 << 6) | 5
            if fault == "failed":
                payload[0] |= 1 << 16
            payload[2] = (actual << 28) | (idx << 16)
            payload[3] = pktid << 24
            payload[5] = 1 << 25
            u.mem_write(TI, struct.pack("<16I", 64, 0, 0, 0, *payload))
            assert not call("mt7996_rx_check", M, TI, 64)
            del reports[token]
            if not early:
                txfree(token)
        assert not idr and not pending and not frees and not reports
        assert get(M + o("mt76_dev", "token_count"), 2) == 0
        assert len(completed) == len(unmapped) == len(status)
        ptr = get(head)
        seen = set()
        while ptr != head:
            assert ptr in pool and ptr not in seen
            seen.add(ptr)
            ptr = get(ptr)
        assert seen == set(pool)

    counts = Counter()
    coexisting = 0
    for epoch, (p, s) in enumerate(permutations(range(3), 2), 1):
        put(gate, epoch << 11, 4)
        third = 3 - p - s
        for tid, anchor in ((2, p), (5, s)):
            before = probe(third, "confirmed")
            assert frame(p, s, tid, 0x24) == third
            assert get(gate, 4) & (1 << 9) and len(reports) == 1
            assert frame(p, s, tid, 0x24, fallback=True) == anchor
            kick()
            drain()
            assert not get(gate, 4) & (1 << 9)
            assert probe(third, "confirmed") == before + 1
        for mask, request in ((0, True), (0x24, True), (0, False), (0x24, False)):
            radios = set()
            for tid in range(8):
                radio = frame(p, s, tid, mask, request)
                counts[radio] += 1
                radios.add(radio)
            assert len(radios) == (3 if mask else 2)
            assert sum(map(queued, (0, 1))) == 8
            kick()
            if len(radios) == 3:
                coexisting += 1
            if coexisting == 1 and mask:
                for value in (0xFFFFFFFF, 1023, 0):
                    old = credits[1]
                    credits[1] = value
                    index_error = value == 0
                    call("mt76_dma_tx_cleanup", M, Q + 0x1000, 0)
                    assert queued(1) == len(rv.pending[1]), (value, queued(1), len(rv.pending[1]))
                    credits[1] = old
                    index_error = False
            drain()
        assert get(gate, 4) & 511
        power_event(third, True, bool(epoch % 2))
        power_event(third, False, bool(epoch % 2))
        assert not get(gate, 4) & 2047
    assert coexisting == 12
    assert sum(probe(i, "confirmed") for i in range(3)) == 12
    assert sum(probe(i, "matched") for i in range(3)) == 24
    for epoch, fault in enumerate(("failed", "wrong_band", "stale"), 7):
        put(gate, epoch << 11, 4)
        assert frame(0, 1, 2, 0x24) == 2
        kick()
        drain(fault)
        assert probe(2, fault) == 1
        assert get(gate, 4) & (1 << 10)
        assert frame(0, 1, 2, 0x24, fallback=True) == 0
        kick()
        drain()
    put(gate, 11 << 11, 4)
    assert frame(0, 1, 2, 0x24) == 2
    kick()
    drain("timeout")
    assert frame(0, 1, 2, 0x24, fallback=True) == 0
    kick()
    drain()
    assert len(rv.completed) == 224 and rv.copies == 448
    assert sum(counts.values()) == 192 and get(M + o("mt7996_dev", "tx8_third_prepared")) == 40
    assert len(completed) == len(unmapped) == len(rv.completed)
    # Exercise the regular MCU per-station RSSI decoder. Only the
    # transport reply and channel contexts are supplied by this fixture.
    import interactive

    assert get(sym["tx8_latency_tids"], 1) == interactive.MASK
    assert o("mt7996_mcu_per_sta_info_event", "sta_num") == 10
    hw = M + o("mt7996_dev", "phy")
    field(hw, "mt7996_phy", "dev", M)
    field(hw, "mt7996_phy", "mt76", PHYS[0])
    field(M, "mt7996_dev", "wtbl_size_group", 1, 1)
    for i in range(3):
        channel = M + 0xA0000 + i * 0x1000
        field(mv + i * 0x2000, "mt76_vif_link", "ctx", channel)
        field(channel + o("ieee80211_chanctx_conf", "drv_priv"), "mt76_chanctx", "phy", PHYS[i])
        field(PHYS[i], "mt76_phy", "antenna_mask", 1, 1)

    def rssi_reply(cpu, pc, size, data):
        a, _, req, n, wait, output = (cpu.reg_read(x) for x in X[:6])
        assert a == M and n == 192 and wait and output
        assert get(req + 4, 2) == 0 and get(req + 8, 2) == 3
        assert struct.unpack("<3H", u.mem_read(req + 12, 6)) == (100, 101, 102)
        msg = bytearray(16)
        struct.pack_into("<HH", msg, 4, 0, 36)
        struct.pack_into("<H", msg, 10, 3)
        for i, attenuation in enumerate(rssi):
            msg.extend(struct.pack("<H2x4B", 100 + i, *([220 - 2 * attenuation] * 4)))
        u.mem_write(mcu_buffer, bytes(msg))
        field(mcu_skb, "sk_buff", "data", mcu_buffer)
        field(mcu_skb, "sk_buff", "len", len(msg), 4)
        put(output, mcu_skb)
        cpu.reg_write(X[0], 0)
        cpu.reg_write(arm.UC_ARM64_REG_PC, cpu.reg_read(arm.UC_ARM64_REG_LR))

    transport = sym["mt76_mcu_send_and_get_msg"]
    handle = u.hook_add(UC_HOOK_CODE, rssi_reply, begin=transport, end=transport)
    for at, rssi in [(900, (52, 63, 83)), (1000, (55, 55, 55))]:
        put(sym["jiffies"], at)
        assert not call("mt7996_mcu_get_per_sta_info", hw, 0)
        for b, magnitude in enumerate(rssi):
            assert get(wcid[b] + o("mt7996_sta_link", "tx8_signal")) == (at << 8) | magnitude
    u.hook_del(handle)

    def init_latency(p, s, mask):
        field(ms, "mt7996_sta", "deflink_id", IDS[p], 1)
        field(ms, "mt7996_sta", "seclink_id", IDS[s], 1)
        field(ms, "mt7996_sta", "tx8_pair", (100 + p) | ((100 + s) << 16), 4)
        field(ms, "mt7996_sta", "tx8_setup_links", links, 2)
        u.mem_write(ms + o("mt7996_sta", "tx8_burst"), bytes(64))
        put(sym["tx8_third_tids"], 0, 1)
        put(sym["tx8_latency_tids"], mask, 1)

    def background(at, tid, loads, *, populate_signal=True):
        put(sym["jiffies"], at)
        field(TXQ, "ieee80211_txq", "tid", tid, 1)
        field(TXQ, "ieee80211_txq", "ac", interactive.CLASSES[tid], 1)
        for band, n in enumerate(loads):
            ptr = M + o("mt76_dev", "tx8_band") + band * o("tx8_band", "size")
            done = ptr + o("tx8_band", "txfree")
            sub = ptr + o("tx8_band", "submitted")
            base = max(get(done), get(sub))
            put(done, base)
            put(sub, base + n)
            if populate_signal:
                field(wcid[band], "mt7996_sta_link", "tx8_signal", (at << 8) | 55)

    # An otherwise quiet audio stream. Exercise the signal poller,
    # burst decision and full handoff with the same WCIDs. A duplicate
    # watchdog poll cannot turn a transient drop into a sustained fade.
    init_latency(1, 2, interactive.MASK)
    path = []
    handle = u.hook_add(UC_HOOK_CODE, rssi_reply, begin=transport, end=transport)
    for at, rssi, expected in (
        (1200, (60, 83, 55), 1),
        (1200, (60, 83, 55), 1),
        (1320, (60, 83, 55), 1),
        (1325, (60, 83, 55), 2),
        (1330, (60, 58, 83), 2),
        (1400, (60, 58, 83), 1),
    ):
        background(at, 6, [0, 0, 0], populate_signal=False)
        assert not call("mt7996_mcu_get_per_sta_info", hw, 0)
        assert frame(1, 2, 6, 0, True, expected=expected, length=218) == expected
        path.append(expected)
        drain()
    u.hook_del(handle)
    assert get(M + o("mt7996_dev", "tx8_latency_fade")) == 1
    assert get(M + o("mt7996_dev", "tx8_latency_restore")) == 1

    # Meter only the on-CPU TXQ decision and its linked helpers. Keep
    # this cost separate from packet forwarding on the RV32 workers.
    decision_cost = Counter()
    decision_count = Counter()
    measured = 0

    def instruction(*_args):
        nonlocal measured
        measured += 1

    def selection(at, tid, *loads):
        background(at, tid, loads)
        mode = "adaptive" if get(sym["tx8_latency_tids"], 1) else "static"
        start = measured
        result = wcid.index(call("mt7996_tx8_txq_select", M, TXQ, wcid[1]))
        decision_cost[mode] += measured - start
        decision_count[mode] += 1
        return result

    handle = u.hook_add(UC_HOOK_CODE, instruction, begin=TEXT, end=TEXT + 0xFFFFF)
    try:
        decisions = interactive.verify(init_latency, selection)
    finally:
        u.hook_del(handle)
    assert decision_count["static"] == decision_count["adaptive"] > 0
    decisions["arm64_per_burst"] = {
        k: round(n / decision_count[k], 3) for k, n in decision_cost.items()
    }
    decisions["decisions_per_mode"] = decision_count["static"]
    moved = Counter()
    for p, s in permutations(range(3), 2):
        init_latency(p, s, interactive.MASK)
        for tid, length in ((0, 128), (4, 144), (5, 1200), (6, 218)):
            preferred = s if tid & 1 else p
            target = p if tid & 1 else s
            backlog = [0, 0, 0]
            backlog[preferred] = 140
            background(3000 + tid, tid, backlog)
            assert frame(p, s, tid, 0, True, expected=target, length=length) == target
            assert queued(int(target != 0)) == 1
            assert kicks[int(target != 0)] == (credits[int(target != 0)] + 1) % 1024
            drain()
            moved[tid] += 1
    assert len(rv.completed) == 254 and rv.copies == 508
    assert not any(dma_lengths) and not dequeued
    assert len(completed) == len(unmapped) == len(rv.completed)

    init_latency(0, 1, interactive.MASK)
    put(gate, 12 << 11, 4)
    deny_pid = True
    frame(0, 1, 2, 0x24)
    deny_pid = False
    assert len(completed) == len(unmapped) == 255 and not idr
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
        "station_setups": dict(setup_runs),
        "interactive": dict(
            **decisions,
            frame_tids=dict(moved),
            mcu_rssi_reports=2 + len(path),
            fade_bands=path,
            full_bursts=sum(moved.values()) + len(path),
            matched_dequeue_phy=True,
        ),
        "rv32_handoffs": len(rv.completed),
        "three_radio_bursts": coexisting,
        "outstanding_per_burst": 8,
        "stale_progress_controls": 3,
        "wrap_progress_checks": 8,
        "without_status_request": 96,
        "gdma_copies": rv.copies,
        "cases": sum(counts.values()),
        "physical_band_requests": dict(counts),
        "qualification_packets": 24,
        "negative_packets": 8,
        "timeout_kept_blocked": True,
        "pid_failure_unwound": True,
        "completion_order": dict(order),
        "txfree": len(rv.completed),
        "unmapped": len(unmapped),
        "status": {
            name: sum(probe(i, name) for i in range(3))
            for name in ("trials", "matched", "confirmed", "failed", "wrong_band", "stale")
        },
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
