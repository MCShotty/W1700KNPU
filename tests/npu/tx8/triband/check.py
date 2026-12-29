"""Compare recovered Gemtek routes and the two actual mt76 forward paths."""

import argparse
import ctypes as C
import errno
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path[:0] = [str(ROOT / "tests/npu"), str(ROOT / "tools"), str(HERE.parent)]
import admission
import factory
import mld_factory
import cdm4
import flowsense
import mlo as mlo_check
import qdma
import source
import tx8_candidate
import wmm
from test_host_queue_publication import function


def compile_driver(folder, tree, before):
    main = (tree / "mt7996/main.c").read_text()
    dma = (tree / "dma.c").read_text()
    radio = (tree / "mt7996/npu.c").read_text()
    npu = (tree / "npu.c").read_text()
    name = "mt7996_net_fill_forward_path"
    for state in ("true", "false"):
        assert main.count(f"mt7996_tx8_transition(dev, vif, {state});") == 2
        assert main.count(f"mt7996_tx8_peer_transition(dev, vif, sta, {state});") == 5
    patch = (ROOT / "firmware/tx8" / tx8_candidate.PPE_BIND).read_text()
    kernel = "\n".join(line[1:] for line in patch.splitlines() if line.startswith("+"))
    cleanup = kernel[kernel.index("struct nf_flow_peer {"):kernel.index("static void nf_flow_table_do_cleanup_peer")]
    for path, snippets in {
        "mt7996/pci.c": [
            'of_machine_is_compatible("gemtek,w1700k-ubi")',
            "is_mt7996(mdev) && hif2_dev && mt76_npu_device_active(mdev)",
        ],
        "mt7996/init.c": [
            "dev->mt76.tx8_dual && band == MT_BAND1",
            "size = MT7996_NPU_TX_RING_SIZE;",
            "mphy->q_tx[i] = dev->mt76.phys[band - 1]->q_tx[0];",
        ],
        "mt7996/dma.c": [
            "MT_NPU_Q_TX(phy->mt76->band_idx)",
            "(dev->mt76.tx8_dual ? 0 : hif1_ofs)",
        ],
    }.items():
        src = (tree / path).read_text()
        assert all(snippet in src for snippet in snippets)
    # Compile the real data TX configuration branches, including the slot
    # used only by the prefetch register loop. Queue IDs and IRQs must agree.
    config = function((tree / "mt7996/dma.c").read_text(), "mt7996_dma_config")
    selected = config.split("/* data tx queue */", 1)[1]
    body = selected[
        selected.index("if (dev->mt76.tx8_dual)") : selected.index("} else if (dev->hif2)")
    ]
    layout = "static void configure(struct mt7996_dev *dev, u32 *id, u32 *irq) {\n" + body + "}\n}"
    header = (tree / "mt7996/mt7996.h").read_text()
    limit = header[
        header.index("static inline u16 mt7996_dup_wtbl_base") : header.index(
            "void mt7996_dual_hif_set_irq_mask"
        )
    ]
    bodies = [
        layout,
        cleanup,
        limit,
        function(header, "mt7996_tx8_named"),
        function(before, name).replace(name, "baseline_forward"),
    ]
    bodies += [
        function(main, k)
        for k in ("mt7996_tx8_transition", "mt7996_tx8_peer_transition", "mt7996_tx8_link_id", "mt7996_tx8_forward", name)
    ]
    bodies += [
        function(dma, "mt76_dma_sync_idx"),
        function(dma, "mt76_dma_tx_cleanup_last"),
        function(dma, "mt76_dma_npu_tx_slot_ready"),
        function(radio, "mt7996_npu_txd_init"),
        function(npu, "mt76_npu_dma_add_buf"),
        function(npu, "mt76_npu_txdesc_cleanup"),
    ]
    (folder / "driver.inc").write_text("\n".join(bodies))
    lib = folder / "radio.so"
    subprocess.run(
        [
            "gcc",
            "-O2",
            "-std=gnu11",
            "-shared",
            "-fPIC",
            "-fsanitize=undefined",
            "-fno-sanitize-recover=all",
            "-Wall",
            "-Werror",
            "-I",
            folder,
            HERE / "radio.c",
            "-o",
            lib,
        ],
        check=True,
    )
    dll = C.CDLL(str(lib))
    dll.publish.argtypes = [C.c_uint] * 6 + [C.c_void_p, C.c_void_p]
    return dll


def routes(lib, ref):
    paths = {}
    negative = 0
    for rev in (5, 6):
        counts = (C.c_uint * 4)()
        assert lib.init_queues(rev, counts) == 0
        assert list(counts) == ([1024, 512, 1024, 512] if rev == 5 else [1024, 1024, 512, 1024])
        rows = {}
        for mask in range(1, 8):
            for mlo in [0, 1] if mask in (6, 7) else [0]:
                bands = {}
                output = (C.c_uint * 3)()
                for band in range(3):
                    if not mask & (1 << band):
                        continue
                    rc = lib.route(rev, mask, mlo, band, 0, output)
                    if rev == 5:
                        default = (mask & -mask).bit_length() - 1 if mlo else band
                        expected = -errno.ENODEV if mask & 6 == 6 and default == 1 else 0
                        assert rc == expected
                    else:
                        if mlo and mask == 7 and band == 0:
                            assert rc == -errno.ENODEV
                            bands[str(band)] = None
                            negative += 1
                            continue
                        assert rc == 0 and list(output) == [
                            ref[str(band)]["group"],
                            100 + band,
                            12 + band,
                        ]
                        for fault in ([1, 2, 12, 16, 17, 18, 19, 20, 21, 23, 24, 25] if mlo else []) + [
                            3,
                            4,
                            5,
                            6,
                            7,
                            9,
                            10,
                            11,
                            13,
                            14,
                            15,
                            22,
                        ]:
                            ctrl = (C.c_uint * 3)()
                            assert lib.route(6, mask, mlo, band, fault, ctrl) < 0, (
                                mask,
                                mlo,
                                band,
                                fault,
                            )
                            negative += 1
                    bands[str(band)] = list(output) if rc == 0 else None
                rows[("mlo-" if mlo else "ap-") + str(mask)] = bands
        paths[f"r{rev}"] = {
            "host_depth": list(counts)[:2],
            "radio_register_depth_by_host": list(counts)[2:],
            "lookups": rows,
        }
    assert lib.transition() == 1
    assert lib.peer_transition() == 1
    assert lib.route(6, 7, 0, 1, 8, (C.c_uint * 3)()) == -errno.ENODEV
    return {
        "paths": paths,
        "rejected": negative,
        "transition_flushes": 2,
        "peer_cleanup": {"walks": 4, "directions": 2, "addresses": 4, "global_flushes": 0},
        "legacy_guard_restorable": True,
    }


def main(args):
    spec = tx8_candidate.read_spec(ROOT, "r6")
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp)
        profiles = []
        modules = factory.inputs(folder, profiles)
        stock = factory.probe(modules)
        tree, before = source.build(folder, args.carrier_git, args.mt76_git, spec)
        lib = compile_driver(folder, tree, before)
        result = routes(lib, stock["bands"])
        result.update(
            factory=stock,
            progress_windows=lib.progress_windows(),
            flowsense=flowsense.verify(folder, args.carrier_git, spec),
            mld_station_ids=mld_factory.verify(modules),
            radio_images=mld_factory.radio_images(tree, modules["mt7990"]),
            mlo=mlo_check.verify(tree, folder, modules["mt_wifi"]),
            wmm_factory=admission.verify(modules["mt_wifi"], profiles),
            wmm_radio=wmm.verify(tree, folder),
            accounting=qdma.verify(modules, folder, spec, args.pair),
            physical=False,
            compiled_driver_extracts=True,
            kernel_services_modeled=True,
        )
        if args.pair:
            import streams

            result["traffic"] = streams.run(lib, args.pair.resolve(), result["paths"], spec, 6)
            if args.compare_pair:
                result["cdm4"] = cdm4.verify(args.pair.resolve(), args.compare_pair.resolve())
                result["baseline"] = streams.run(
                    lib,
                    args.compare_pair.resolve(),
                    result["paths"],
                    tx8_candidate.read_spec(ROOT, "r5"),
                    5,
                )
        args.report.write_text(json.dumps(result, indent=2) + "\n")
        print("Radio checks passed", result["rejected"])


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    p = argparse.ArgumentParser()
    p.add_argument("--carrier-git", type=Path, default=ROOT / ".build/audit-openwrt")
    p.add_argument("--mt76-git", type=Path, default=ROOT / ".build/audit-mt76")
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--pair", type=Path)
    p.add_argument("--compare-pair", type=Path)
    main(p.parse_args())
