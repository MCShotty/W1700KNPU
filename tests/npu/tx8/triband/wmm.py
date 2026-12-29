"""Compile and run the selected radio's WMM and TXFREE bodies with modeled kernel services."""

import json
from pathlib import Path
import subprocess
from test_host_queue_publication import function, declaration


def verify(tree, folder):
    driver = tree / "mt7996"
    header = (driver / "mt7996.h").read_text()
    mcu = (driver / "mcu.c").read_text()
    main = (driver / "main.c").read_text()
    mac = (driver / "mac.c").read_text()
    types = [declaration((tree / "mt76.h").read_text(), "struct", "mt76_cntdwn")]
    types += [
        declaration(header, "struct", k)
        for k in (
            "mt7996_tx8_edca",
            "mt7996_tx8_counters",
            "mt7996_tx8_wmm",
            "mt7996_vif_link_info",
        )
    ]
    types.append(declaration((driver / "mcu.h").read_text(), "struct", "edca"))
    types.extend(
        declaration((driver / "mcu.h").read_text(), "struct", k)
        for k in ("mt7996_mcu_rxd", "all_sta_trx_rate", "all_sta_adm_stat",
                  "all_sta_adm_stat_ext", "mt7996_mcu_all_sta_info_event")
    )
    types.append(declaration((tree / "mt76.h").read_text(), "struct", "mt76_mib_stats"))
    types.append(next(line for line in header.splitlines() if line.startswith("#define MT7996_TX_AGG_CNT_NUM")))
    debug = (driver / "debugfs.c").read_text()
    tags = (tree / "mt76_connac_mcu.h").read_text()
    pos = tags.index("UNI_ALL_STA_TXRX_RATE,")
    types.append(tags[tags.rindex("enum UNI_ALL_STA_INFO_TAG {", 0, pos) : tags.index("};", pos) + 2])
    mapping = (tree / "mt76_connac.h").read_text()
    start = mapping.index("static inline u8 mt76_connac_lmac_mapping(")
    counters = [
        mapping[start : mapping.index("\n}", start) + 2],
        function(header, "mt7996_ac_to_tid"),
        function(header, "mt7996_tx8_named"),
        mcu[
            mcu.index("static struct mt7996_tx8_counters *\nmt7996_tx8_counter_owner") : mcu.index(
                "static void\nmt7996_mcu_rx_all_sta_info_event"
            )
        ],
        function(mcu, "mt7996_mcu_rx_all_sta_info_event"),
        function(mac, "mt7996_mac_update_stats"),
        function(debug, "mt7996_tx8_per"),
        function(debug, "mt7996_band_bytes_show"),
        function(mac, "mt7996_tx8_poll_owner"),
        function(mac, "mt7996_tx8_poll_counters"),
    ]
    assert "mt7996_tx8_poll_counters(phy);" in function(mac, "mt7996_mac_work")
    (folder / "counters.inc").write_text("\n".join(counters))
    (folder / "wmm-types.inc").write_text("\n".join(types))
    funcs = [
        main[main.index("static const u8 mq_to_aci[]") : main.index("static int\nmt7996_conf_tx")],
        function(main, "mt7996_conf_tx"),
        function(mac, "mt7996_tx8_non_be"),
        function(mac, "mt7996_tx8_clean_queues"),
        function(mcu, "mt7996_tx8_send_edca"),
        declaration(mcu, "struct", "mt7996_tx8_batch"),
    ]
    funcs.extend(
        function(mcu, k) for k in ("mt7996_tx8_collect", "mt7996_tx8_wmm_poll", "mt7996_mcu_set_tx")
    )
    (folder / "wmm-functions.inc").write_text("\n".join(funcs))
    assert "mt7996_tx8_wmm_poll(phy);" in function(mac, "mt7996_mac_work")
    assert "mt7996_tx8_clean_queues(dev);" in function(mac, "mt7996_mac_tx_free")
    assert "bool tx8_wmm_guard;" in (driver / "mmio.c").read_text()
    exe = folder / "wmm"
    subprocess.run(
        [
            "gcc",
            "-std=gnu11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unused-parameter",
            "-Wno-sign-compare",
            "-fsanitize=undefined,address",
            "-fno-sanitize-recover=all",
            "-no-pie",
            "-I",
            folder,
            Path(__file__).with_suffix(".c"),
            "-o",
            exe,
        ],
        check=True,
    )
    return json.loads(subprocess.check_output([exe], cwd=folder))
