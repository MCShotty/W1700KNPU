"""Check r6 MLO decisions and compare radio records to stock ARM64 code."""

import ctypes as C
import subprocess
from pathlib import Path

import factory
import interactive
import tx8_candidate
from test_host_queue_publication import function
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn import arm64_const as arm

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
IDS = (7, 2, 12)


def stock_records(elf):
    """Execute Gemtek's complete EHT MLD builder including its link-to-band helper.

    Supply the driver's already parsed STR rows, MLD lookup and band service.
    The result is a station record in RAM, without an MCU or any live radio.
    """
    start, length = factory.sym(elf, "UniCmdStaRecEhtMld")
    assert (start, length) == (0xB11C0, 0x2FC)
    helper = 0xAFAE4
    text = factory.section(elf, ".text")
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(0xA0000, 0x20000)
    cpu.mem_write(start, text[start : start + length])
    cpu.mem_write(helper, text[helper:0xAFB84])
    cpu.mem_map(0x100000, 0x60000)
    ctx, mld, out, zero, stop = 0x100000, 0x102000, 0x104000, 0x106000, 0x108000
    peers = [0x110000 + band * 0x8000 for band in range(3)]

    def put(addr, n, size=8):
        cpu.mem_write(addr, n.to_bytes(size, "little"))

    put(ctx + 0xD0, peers[0])
    for band, idx in enumerate(IDS):
        peer = peers[band]
        put(mld + 0x48 + 8 * idx, peer)
        put(peer + 0x4099, 1, 1)
        put(peer + 8, peer)
    put(mld + 0x1E, 0x181B, 2)
    # Only these three external calls are reached, besides a debug data load.
    services = {}
    syms = elf.get_section_by_name(".symtab")
    for r in elf.get_section_by_name(".rela.text").iter_relocations():
        off = r["r_offset"]
        if not (start <= off < start + length or helper <= off < 0xAFB84):
            continue
        target = syms.get_symbol(r["r_info_sym"]).name
        if r["r_info_type"] == 283:  # R_AARCH64_CALL26
            services[off] = target

    def event(u, pc, size, arg):
        if pc == 0xB12D8:
            u.reg_write(arm.UC_ARM64_REG_X0, zero)
            return
        name = services[pc]
        if name == "HcGetBandByWdev":
            result = peers.index(u.reg_read(arm.UC_ARM64_REG_X0))
        elif name == "get_mld_entry_by_mac":
            result = mld
        else:
            assert name == "wlan_config_get_nsep_priority_access", name
            result = 0
        u.reg_write(arm.UC_ARM64_REG_X0, result)
        u.reg_write(arm.UC_ARM64_REG_LR, pc + 4)
        u.reg_write(arm.UC_ARM64_REG_PC, pc + 4)

    for pc in [*services, 0xB12D8]:
        cpu.hook_add(UC_HOOK_CODE, event, begin=pc, end=pc)
    records = []
    for pairs in range(8):
        rows = [0xFFFF] * 3
        for band in range(3):
            if pairs & (1 << band):
                partner = (band + 1) % 3
                rows[band] &= ~(1 << IDS[partner])
                rows[partner] &= ~(1 << IDS[band])
        for idx, mask in zip(IDS, rows):
            put(mld + 0x20 + 2 * idx, mask, 2)
        cpu.mem_write(out, bytes(16))
        cpu.reg_write(arm.UC_ARM64_REG_X1, ctx)
        cpu.reg_write(arm.UC_ARM64_REG_X3, out)
        cpu.reg_write(arm.UC_ARM64_REG_LR, stop)
        cpu.reg_write(arm.UC_ARM64_REG_SP, 0x15F000)
        cpu.emu_start(start, stop, count=30000)
        assert cpu.reg_read(arm.UC_ARM64_REG_PC) == stop
        assert cpu.reg_read(arm.UC_ARM64_REG_X0) == 0
        assert cpu.mem_read(out, 4) == bytes.fromhex("21001000")
        records.append(bytes(cpu.mem_read(out + 7, 5)))
    return records


def compile_selector(tree, folder):
    """Extract the same driver bodies for native and cross-compiled controls."""
    driver = tree / "mt7996"
    mac = (driver / "mac.c").read_text()
    main = (driver / "main.c").read_text()
    mcu = (driver / "mcu.c").read_text()
    tx = (tree / "tx.c").read_text()
    init = (driver / "init.c").read_text()
    assert ".eml_capabilities = IEEE80211_EML_CAP_EMLSR_SUPP," in init
    assert "IEEE80211_EML_CAP_EMLMR_SUPPORT" not in init
    assert "NL80211_EXT_FEATURE_AP_NEG_TTLM" in init
    assert "NL80211_EXT_FEATURE_AP_ADV_TTLM" in init
    assert "NL80211_EXT_FEATURE_W1700K_NSTR" in init
    # The scheduler must resolve the station before choosing a queue.
    schedule = function(tx, "mt76_txq_schedule_list")
    assert (
        schedule.index("txq_select_wcid")
        < schedule.index("phy = mt76_dev_phy")
        < schedule.index("q = phy->q_tx")
    )
    assert "mt7996_get_tx_wcid(wcid) != wcid" in function(mac, "mt7996_tx_prepare_skb")
    host = (ROOT / "firmware/tx8" / tx8_candidate.HOSTAPD).read_text()
    tag = "+static inline u16 w1700k_nstr_mask"
    decoder = host[host.index(tag) : host.index("\n+}", host.index(tag)) + 3]
    header = (driver / "mt7996.h").read_text()
    status_header = (tree / "mt76_connac3_mac.h").read_text()
    bounds = header[
        header.index("#define MT7996_AIR_PATHS") : header.index(
            "static inline void mt7996_tx8_air_reset"
        )
    ]
    (folder / "txs.inc").write_text(
        bounds
        + "\n".join(row for row in status_header.splitlines() if row.startswith("#define MT_TXS"))
    )
    bodies = [
        function(header, "mt7996_tx8_named"),
        function(header, "mt7996_tx8_air_reset"),
        function(mcu, "mt7996_tx8_pair_result"),
        function(mcu, "mt7996_tx8_rssi_sample"),
        "\n".join(line[1:] for line in decoder.splitlines()),
        mac[mac.index("static u8\nmt7996_tx8_choose") : mac.index("/* The WLAN_IDX in the TXD")],
        function(mcu, "mt7996_tx8_emlsr_bands"),
        function(mcu, "mt7996_tx8_mld_caps"),
        function(main, "mt7996_set_eml_op_mode"),
    ]
    (folder / "mlo.inc").write_text("\n".join(bodies))
    lib = folder / "mlo.so"
    subprocess.run(
        [
            "gcc",
            "-O2",
            "-std=gnu11",
            "-shared",
            "-fPIC",
            "-Wall",
            "-Werror",
            "-fsanitize=undefined",
            "-fno-sanitize-recover=all",
            "-I",
            folder,
            HERE / "mlo.c",
            "-o",
            lib,
        ],
        check=True,
    )
    dll = C.CDLL(str(lib))
    dll.latency_pair.argtypes = [C.c_int, C.c_int, C.c_uint]
    dll.latency_pair.restype = None
    dll.latency_select.argtypes = [C.c_uint32, C.c_uint8, C.c_uint, C.c_uint, C.c_uint]
    return dll


def verify(tree, folder, elf):
    dll = compile_selector(tree, folder)
    dll.record.argtypes = [C.c_uint, C.POINTER(C.c_ubyte)]
    dll.record.restype = None
    records = stock_records(elf)
    for pairs, expected in enumerate(records):
        out = (C.c_ubyte * 5)()
        dll.record(pairs, out)
        assert bytes(out) == expected, (pairs, bytes(out), expected)
    assert records[0][:3] == bytes([7] * 3) and records[7][:3] == bytes([1, 2, 4])
    assert dll.exercise() == 8192
    assert dll.exercise_air() == 12288
    assert dll.exercise_trials() == 816
    assert dll.exercise_latency() == 169
    assert dll.exercise_fade() == 15
    return {
        "latency_guards": 169,
        "signal_guards": 15,
        "interactive": interactive.verify(dll.latency_pair, dll.latency_select),
        "sensitivity": interactive.sensitivity(dll.latency_pair, dll.latency_select),
        "stock_eht_mld_records": [r.hex() for r in records],
        "link_ids": IDS,
        "tid_and_power_cases": 8192,
        "air_preference_cases": 12288,
        "trial_status_cases": 816,
        "mcu_pair_changes": 6,
        "emlsr_bitmaps": 65536,
        "failed_ack_rollback": True,
        "emlmr_advertised": False,
        "radio_hardware": False,
    }
