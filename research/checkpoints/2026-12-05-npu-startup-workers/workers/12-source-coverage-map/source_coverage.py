#!/usr/bin/env python3
"""Audit the pinned W17/W19 startup receipts, not a firmware image.

Run: python -B source_coverage.py --root /path/to/project [--require-full]
All intervals are half-open. Reset observations are not instruction/branch
coverage. Only disjoint linked replacement and patch spans earn owned bytes.
"""

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import sys


PATHS = {
    "s3": "research/checkpoints/2026-12-05-cold-init-leaves/PAIR.json",
    "s4": "research/checkpoints/2026-12-05-cold-init-leaves/BOOT.json",
    "s5": "research/checkpoints/2026-12-05-cold-init-leaves/LEAVES.json",
    "s6": "research/checkpoints/2026-12-04-npu-cold-admission/RAW.json",
    "s7": "research/checkpoints/2026-12-04-npu-cold-admission/COLD_BOOT.json",
    "s8": "firmware/npu/cold-prefix/prefix.c",
}

CODE_BASE, CODE_BYTES = 0x84000000, 1099244
DATA_BASE, DATA_BYTES = 0x3E900000, 25728
PUBLIC, PUBLIC_END = 0x8400E330, 0x8400E3F4  # s7 checked envelope, not inferred function end
DETOUR, GATE_CALL, GATE = 0x8400E336, 0x8400E37A, 2214883328
BRIDGE, PREFIX, ISLAND_END = 0x84055600, 0x84055610, 0x840556C2
CEILING = 0x84056000
CLEAR, REGISTRATION, CONFIG_LOOKUP = 2214658986, 2214605396, 2214613504
CLEAR_BASE, CLEAR_BYTES = 1049100288, 262144
INGRESS = "e94493934094fb8fd7299f89cab5212c99bac9e625c5d6b8bf748bc45de2f70f"
NATIVE_EVENTS = "632537db6d9a9530274626b4f69efdc7593fa16a04cb5cc8c4f72d9598dcba43"
PREFIX_PAIR = "4d9762441e594aa7d3c132d756f918c76ff25eddc0db38567c95eb5e92105bda"
LEAF_PAIR = "e2f3f9a36d2329b7d907d366920a648b57908ee8e7b4dfe66fda4f2106298d9c"
PREFIX_CODE = "5dcbef257985527494e65fee8f727839fdb00af6018dbaa597d71259e82cedf2"
PREFIX_DATA = "bf3c48860d8f68c1f035a231bade0c02e5106b8f110be5267ea339b0ccf23d0d"
PREFIX_RUNTIME = "720f2d4df0e529b3274370e761ccbb1186edb80789525b509c144c78e2bb0b6b"
PREFIX_SECTION = "9c1a7a421570cbc0aad22843a6ad07daea343e1a4d3927ac368181188148a2d0"
LEAF_CODE = "27be42175bf845f0580f2897176a6b0712eed65ff91200ee1f42e5ec44ee701c"
LEAF_DATA = "3ce199e557fa135875b30ac5b0ad180ca5313b06dfbb0b09d3aa6f02e66cc6f2"
LEAF_RUNTIME = "ed315171418a8772860cd7d8008d70d8ed8dad32a707b2e8c710da14e0aa67cd"
HEADER = "6119dc9e942a343b8accb7e30e6a847d3fecd8b12cc7b376228066c1e39b2baa"
INHERITED = (
    (2214936636, 2214936944), (2214937088, 2214937446),
    (2214937600, 2214939254), (2214939392, 2214940288),
    (2214941184, 2214941644),
)


@dataclass(frozen=True)
class Leaf:
    symbol: str
    original: tuple
    linked: tuple
    isolated: tuple
    jalr: int
    source_sha: str
    stock_sha: str


# Independent pins: receipt names and lengths cannot choose these identities.
LEAVES = {
    "l2": Leaf("w17_first", (2214646176, 2214646228), (0x84055800, 0x84055838),
               (0x85000000, 0x85000038), 2214942242,
               "5d5d843c02fccaf45b0aed5a6d18d9e1bb629835d203e95de25569f6b8ecf733",
               "89cb3a1b929dd6b369c9fafdb331b435b3b839395dc814f085147b9d9ec0b89b"),
    "tables": Leaf("w17_second", (2214646228, 2214646484), (0x84055838, 0x8405591E),
                   (0x85000038, 0x85000122), 2214942258,
                   "b9eba3d0d4d7ec0da28a668d559772aa0b14783623e2719ca78e3d0f408ea4dc",
                   "2985c1d4b2942d0df642e0ed98d8610ca8129a1c51ee7816e786331a24bc9682"),
    "aux": Leaf("w17_aux_init", (2214631452, 2214631694), (0x8405591E, 0x84055A18),
                (0x85000122, 0x8500021C), 2214942378,
                "adb87e4eff76e3c03ff2668fe6deb763101334df4a2cb9abee7deb8f56557fb6",
                "9d94856f370d548b0bc9f194f914969817c5ab672f6649a3c5d0a41b09dfead7"),
}
PREFIX_NATIVE = {"w17_diag": 2214611188, "w17_lookup": 2214656690,
                 "w17_primary_init": 2214634428, "w17_rx_init": 2214633416}
SITES = {"w17_diag": [2214942310, 2214942362], "w17_lookup": [2214942274, 2214942326],
         "w17_primary_init": [2214942370], "w17_rx_init": [2214942386]}
LEAF_CALLS = {
    "l2": [[2214611188, [2214709060, 2214707004]], [CLEAR, [CLEAR_BASE, 0, CLEAR_BYTES]]],
    "tables": [[2214639912, []], [2214634340, [2]], [2214640302, []], [CONFIG_LOOKUP, [265]]],
    "aux": [[CONFIG_LOOKUP, [385]], [REGISTRATION, [95, 2214629230, 1]]],
}
COUNTS = {"l2": {"call": 2, "w": 1}, "tables": {"call": 4, "w": 170},
          "aux": {"call": 2, "r": 2052, "w": 4110}}
SEEDS = (1, 2, 7)
EVENT_DIGESTS = {
    "l2": ("b2549b60d92be0d5e3e061f9b5f43b006410734cd377480657a23214a275a2dc",) * 3,
    "tables": ("7c53059893d288c6e04831d3db3babfda4ab8fa75fe080b5730fa8c15f8b823e",
               "69a11c904126d3abee8c300ee7e926fb8dd57d0a650f39de5f459d2cd3a87ee9",
               "c7e946bf8bbb7514b973e9ec718109b03831743ce8472ed3bf07b768f9d78d8d"),
    "aux": ("fb9343d0c9b258a86e30e3a15596c9695c36ce0497f6e13e7d87e458d1575c39",
            "e38dcf9c56b598de4de34f084b8889de8220a6cd3aabdd6f76f2b0af86a9b161",
            "a954733d569b157332080cb768a1a7b6a49843a72dd6d6ab1cc0761c3176becf"),
}

# Pin the inspected listing as text (not a guessed interpretation of s3.build.prefix).
PREFIX_LISTING = '''#include "prefix.h"

#ifndef W17_HOSTED
#if !defined(__riscv) || __riscv_xlen != 32 || !defined(W17_FIXED_S0)
#error "Build prefix.c for RV32 with -ffixed-x8 -fomit-frame-pointer -DW17_FIXED_S0"
#endif
#endif

#define TX0_DESC_WORD 0x3e9021ecu
#define TX1_DESC_WORD 0x3e90459cu
#define TX0_DIAG_FMT  0x8401cd1cu
#define TX1_DIAG_FMT  0x8401cd4cu
#define DIAG_FUNCTION 0x8401c370u

#ifndef W17_HOSTED
__attribute__((section(".cold_prefix.text")))
#endif
uint32_t w17_setup_prefix(void)
{
    uint32_t desc, last;
#ifndef W17_HOSTED
    uint32_t saved_s0;

    /* x8 is reserved for this entire TU. Keep our own C return ABI. */
    __asm__ volatile ("mv %0, s0" : "=r"(saved_s0) :: "memory");
#endif
    (void)w17_first();
#ifndef W17_HOSTED
    /* Native e33a/e33e: only after first returns, before second enters. */
    __asm__ volatile ("li s0, %0" :: "i"(W17_RING_PTR_WORD) : "memory");
#endif
    (void)w17_second();

    desc = w17_lookup(w17_read32(W17_RING_PTR_WORD), 1u, 3u);
    w17_write32(TX0_DESC_WORD, desc);
    if (desc == 0)
        w17_diag(TX0_DIAG_FMT, DIAG_FUNCTION, 0);

    /* Both native paths load the pointer again, after any ring0 diagnostic. */
    desc = w17_lookup(w17_read32(W17_RING_PTR_WORD), 1u, 4u);
    w17_write32(TX1_DESC_WORD, desc);
    if (desc == 0)
        w17_diag(TX1_DIAG_FMT, DIAG_FUNCTION, 0);

    (void)w17_primary_init();
    (void)w17_aux_init();
    last = w17_rx_init();
#ifndef W17_HOSTED
    /* w17_enter reinstates the native live value before rejoin. */
    __asm__ volatile ("mv s0, %0" :: "r"(saved_s0) : "memory");
#endif
    return last;
}'''


class InvalidEvidence(ValueError):
    pass


class IncompleteClaim(ValueError):
    pass


def need(condition, at):
    if not condition:
        raise InvalidEvidence(at)


def pin(got, want, at):
    # JSON comparison distinguishes true from 1, including inside nested evidence.
    need(json.dumps(got, sort_keys=True) == json.dumps(want, sort_keys=True),
         f"{at}: expected {want!r}, got {got!r}")


def fields(obj, expected, at):
    for key, value in expected.items():
        pin(obj[key], value, f"{at}.{key}")


def interval(lo, hi, at):
    need(type(lo) is int and type(hi) is int and 0 <= lo < hi <= 2**32
         and not ((lo | hi) & 1), f"{at}: invalid half-open RV32 text interval")
    return lo, hi


def span(row, at):
    start, length = row["pc"], row["bytes"]
    need(type(start) is int and type(length) is int, f"{at}: non-integer pc/bytes")
    return interval(start, start + length, at)


def bounds(row, at):
    need(isinstance(row, list) and len(row) == 2, f"{at}: expected a two-element range")
    return interval(*row, at)


def width(r):
    return r[1] - r[0]


def exclusive(ranges, at, within=(0, 2**32)):
    """Measure disjoint ranges in ONE address space; adjacency is allowed."""
    ordered = sorted((*interval(*r, name), name) for name, r in ranges.items())
    prev_end, prev_name = within[0], "lower bound"
    for lo, hi, name in ordered:
        need(within[0] <= lo and hi <= within[1], f"{at}: {name} outside {within!r}")
        need(prev_end <= lo, f"{at}: overlap/double count: {prev_name} and {name}")
        prev_end, prev_name = hi, name
    return sum(hi - lo for lo, hi, _ in ordered)


def _layout(raw, pair, leaves):
    fields(raw, {"installed": False, "physical": False, "pair": PREFIX_PAIR}, "s6")
    ev, build = raw["evidence"], pair["build"]
    fields(ev, {"code": PREFIX_CODE, "code_bytes": CODE_BYTES, "data": PREFIX_DATA,
                "data_bytes": DATA_BYTES, "ceiling": CEILING, "elf_pinned": True,
                "detour": "6f70a42c", "displaced": "efe0bfe6", "section": ".cold_prefix",
                "section_bytes": 194, "section_sha256": PREFIX_SECTION}, "s6.evidence")
    fields(ev["preserved"], {"prologue": [PUBLIC, DETOUR], "selected_gate_jal": GATE_CALL,
                            "selected_gate_target": GATE, "post_gate_branch": GATE_CALL + 4,
                            "start_write_pc": 2214650762, "start_word": 1049642760,
                            "stock_target_not_allowlisted": 2214656050}, "s6.evidence.preserved")
    fields(ev["text"], {"setup_call_sites": [BRIDGE], "terminal_jal": BRIDGE + 12,
                        "helper_call_sites": {**SITES, **{p.symbol: [p.jalr] for p in LEAVES.values()}}},
           "s6.evidence.text")
    pin(ev["absolute_symbols"], {**PREFIX_NATIVE, "w17_rejoin": GATE_CALL,
                                 **{p.symbol: p.original[0] for p in LEAVES.values()}},
        "s6.evidence.absolute_symbols")
    changes = {f"raw-edit[{i}]": bounds(r, "s6.code_ranges") for i, r in enumerate(ev["code_ranges"])}
    reserved = {f"inherited[{i}]": bounds(r, "s6.inherited_overlays")
                for i, r in enumerate(ev["inherited_overlays"])}
    pin(sorted(build["symbols"]), sorted(LEAVES), "s3.build.symbol names")
    pin(sorted(leaves["leaves"]), sorted(LEAVES), "s5.leaf names")
    linked = {n: span(row, f"s3.build.symbols.{n}") for n, row in build["symbols"].items()}
    original = {n: bounds(leaves["leaves"][n]["original"], f"s5.{n}.original") for n in LEAVES}
    isolated = {n: span(leaves["leaves"][n]["isolated"], f"s5.{n}.isolated") for n in LEAVES}
    # The island parent span, not its bridge/prefix subspans, participates here.
    exclusive({**changes, **reserved, **linked}, "linked layout", (CODE_BASE, CEILING))
    exclusive(original, "original leaf windows", (CODE_BASE, CODE_BASE + CODE_BYTES))
    isolated_bytes = exclusive(isolated, "isolated layout", (0x85000000, 0x8500021C))
    pin(tuple(changes.values()), ((DETOUR, DETOUR + 4), (BRIDGE, ISLAND_END)), "s6.code_ranges")
    pin(tuple(reserved.values()), INHERITED, "s6.inherited_overlays")
    fields(ev, {"bridge": [BRIDGE, PREFIX], "prefix": [PREFIX, ISLAND_END]}, "s6.evidence")
    fields(build, {"code": LEAF_CODE, "raw_data": LEAF_DATA, "parent_code": PREFIX_CODE,
                   "parent_data": PREFIX_DATA, "header": HEADER,
                   "elf": "afd260e8960bd2658d98737f66ceb1fde1d8c67996dc305bd17c46576c6b729b",
                   "leaf": "7a9bdb2a9357d237e769688c475a81fa7e1ab5538962a3f481eebdfea050974a",
                   "prefix": "434bf743069212b2499030b4cd9d9ef8473f6d18dd9e8f2fcdea6cfa7690e4c2",
                   "production_lock": "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105",
                   "leaf_bytes": sum(map(width, linked.values())),
                   "source": {n: p.source_sha for n, p in LEAVES.items()},
                   "redirected": {p.symbol: {"old": p.original[0], "new": p.linked[0], "jalr": p.jalr}
                                  for p in LEAVES.values()}}, "s3.build")
    for name, p in LEAVES.items():
        pin(original[name], p.original, f"s5.{name}.original lineage")
        pin(isolated[name], p.isolated, f"s5.{name}.isolated lineage")
        pin(linked[name], p.linked, f"s3.{name}.linked lineage")
        pin(leaves["leaves"][name]["stock_sha256"], p.stock_sha, f"s5.{name}.stock_sha256")
        need(PREFIX <= p.jalr < p.jalr + 4 < ISLAND_END, f"{name}: redirect/return outside C prefix")
    pin(leaves["section_bytes"], isolated_bytes, "s5.section_bytes")


def _loader(pair):
    fields(pair, {"physical": False, "production_selected": False}, "s3")
    pin(pair["loader"]["production_selected"], False, "s3.loader.production_selected")
    rows = pair["loader"]["rows"]
    success = dict(checked_pair=True, published=True, exposed=True, copies=2, requests=2,
                   result=0, module_pins=1, random_calls=1, io_reads=19, io_writes=14)
    for name in ("candidate", "repeated"):
        fields(rows[name], {**success, "code": LEAF_CODE, "copied": LEAF_CODE,
                            "data": LEAF_DATA, "runtime_data": LEAF_RUNTIME}, f"s3.loader.{name}")
    # The loader's parent transport row is NOT the unmodified s6 RAW tuple.
    parent_code = "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"
    fields(rows["parent"], {**success, "code": parent_code, "copied": parent_code,
                           "data": "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf"},
           "s3.loader.parent")
    rejected = dict(checked_pair=False, published=False, exposed=False, copies=0, requests=2,
                    result=-22, module_pins=0, random_calls=0, io_reads=0, io_writes=0)
    for n in ("mixed-code", "mixed-data", "corrupt-data-payload"):
        fields(rows[n], rejected, f"s3.loader.{n}")
    for n in ("leaf-code-prefix-data", "prefix-code-leaf-data"):
        fields(pair["adjacent_negative"][n], rejected, f"s3.adjacent_negative.{n}")


def _ram(code, runtime):
    return {"code": {"base": CODE_BASE, "bytes": CODE_BYTES, "sha256": code},
            "runtime_data": {"base": DATA_BASE, "bytes": DATA_BYTES, "sha256": runtime}}


def _named(node, name):
    # Read named evidence in an already scoped subtree, never eval/execute it.
    if isinstance(node, dict):
        for key, value in node.items():
            if key == name:
                yield value
            else:
                yield from _named(value, name)
    elif isinstance(node, list):
        for value in node:
            yield from _named(value, name)


def _prefix_reset(cold):
    fields(cold, {"schema": "w17-cold-wrapper-observer/v1", "candidate_availability": "bound",
                  "scope": "checked-loader-publications/reader-stage-native-reset/passive-offline",
                  "physical": False, "post_load_elf": False, "pre_load_symbol_observers_only": True}, "s7")
    fields(cold["references"], {"ingress": INGRESS, "native_events": NATIVE_EVENTS}, "s7.references")
    c = cold["cases"]["candidate"]
    pin(c["initial_raw_copy"], _ram(PREFIX_CODE, PREFIX_RUNTIME), "s7.candidate.initial_raw_copy")
    checked = {i: span(r, "s7.checked_code_spans") for i, r in enumerate(c["checked_code_spans"])}
    # The witnesses are not added to the owned ledger. Still reject ambiguous pins.
    exclusive(checked, "s7 checked witnesses", (CODE_BASE, CODE_BASE + CODE_BYTES))
    by_pc = {r["pc"]: r for r in c["checked_code_spans"]}
    for pc, count, sha in (
        (PUBLIC, 196, "721d3d77c372ef025145191e1c8119604ebe1dfe5e5e9da0a08446712123bbcc"),
        (BRIDGE, 194, PREFIX_SECTION),
        (GATE, 12, "5ef228f1a34971ef48ee6f3d166cdc7da0925cf38d9625b9a8daf72a822f40d6"),
    ):
        fields(by_pc[pc], {"bytes": count, "sha256": sha}, f"s7.checked {pc:#x}")
    for pc, rd, target, insn in (
        (DETOUR, 0, BRIDGE, "6f70a42c"), (GATE_CALL, 1, GATE, "ef807348"),
        (0x8400E3B6, 1, PREFIX_NATIVE["w17_diag"], "ef60efd3"),
        (0x8400E3C0, 1, PREFIX_NATIVE["w17_lookup"], "ef10206f"),
        (0x8400E3E0, 1, PREFIX_NATIVE["w17_diag"], "ef604fd1"),
        (0x8400E3EE, 1, PREFIX_NATIVE["w17_diag"], "ef606fd0"),
    ):
        pin(c["bound_jals"][hex(pc)], {"rd": rd, "target": target, "instruction": insn}, f"s7.JAL {pc:#x}")
    first = c["first_reset_proof_boundary"]
    fields(first, {"status": "proved", "expected_return_pc": 2214609418, "returned_pc": 2214609418,
                   "call": {"method": "reset", "phase_ordinal": 1, "returned": True}}, "s7.first reset")
    witnesses = [r for r in _named(c, "c_call") if r is not None]
    need(witnesses, "s7.candidate: missing C prefix reset witness")
    for w in witnesses:
        fields(w, {"edge": {"expected_ra": BRIDGE + 4, "source": BRIDGE, "target": PREFIX,
                            "rd": 1, "instruction": "ef000001"}, "link_matches_ra": True,
                   "resume_pc": BRIDGE + 4}, "s7.c_call")
        fields(w["entry"], {"pc": PREFIX, "ra": BRIDGE + 4}, "s7.c_call.entry")
        fields(w["return"], {"bytes": 4}, "s7.c_call.return")
    # Optional older-image entry hooks are annotations, not child execution evidence.
    hook_maps = list(_named(c["native_reset_proof"], "pc_hits_all_contexts"))
    return {name for name in PREFIX_NATIVE
            if any(type(h.get("helper_" + name[4:])) is int and h["helper_" + name[4:]] > 0
                   for h in hook_maps)}


def _leaf_reset(boot):
    fields(boot, {"schema": "cold-init-leaf-reset/v1", "pair": LEAF_PAIR,
                  "scope": "checked-loader-published/raw-reset/observed-no-release",
                  "physical": False, "hardware_release": False, "physical_data_irq_proven": False,
                  "earlier_ingress": INGRESS, "native_event_digest": NATIVE_EVENTS,
                  "after_gate_hits": 0, "clear_words": CLEAR_BYTES // 4,
                  "pre": _ram(LEAF_CODE, LEAF_RUNTIME)}, "s4")
    fields(boot["coordinator"], {"discovered": True, "queried": True, "hart": 0,
                                  "reset_pc": "0x8400420a"}, "s4.coordinator")
    pin(boot["closed_samples"], [{"admission": 0, "parked": [1] * 8}] * 5, "s4.closed_samples")
    l2, tables, aux = (LEAVES[n] for n in ("l2", "tables", "aux"))
    lret, tret, aret = l2.jalr + 4, tables.jalr + 4, aux.jalr + 4
    sequence = [
        ("public", PUBLIC, 2214592884), ("bridge", BRIDGE, 2214592884),
        ("l2.entry", l2.linked[0], lret), ("clear", CLEAR, lret), ("l2.return", lret, lret),
        ("tables.entry", tables.linked[0], tret), ("tables.return", tret, tret),
        ("aux.entry", aux.linked[0], aret), ("registration", REGISTRATION, 2214943196),
        ("aux.return", aret, aret), ("gate_call", GATE_CALL, BRIDGE + 4), ("gate", GATE, GATE_CALL + 4),
    ]
    pin([(r["label"], r["pc"], r["ra"]) for r in boot["sequence"]], sequence, "s4.reset label/pc/ra order")
    by_label = {r["label"]: r for r in boot["sequence"]}
    pin(by_label["clear"]["a"], LEAF_CALLS["l2"][1][1], "s4.clear arguments")
    pin(by_label["l2.return"]["a"][0], CLEAR_BASE, "s4.clear returned a0")
    pin(by_label["registration"]["a"], LEAF_CALLS["aux"][1][1], "s4.registration arguments")
    pin(boot["post_clear_observer_boundary"], {"stopped": tables.linked[0], "resumed": tables.linked[0]},
        "s4.post_clear_observer_boundary")
    pin(boot["bus"], [["aux", "r", "0x1fb50a04", 4, 3], ["aux", "r", "0x1fb50fe8", 4, 1],
                      ["aux", "w", "0x1fb50a04", 4, 3], ["aux", "w", "0x1fb50fe8", 4, 1],
                      ["l2", "w", "0x1ec0f200", 4, 1], ["tables", "w", "0x3e9021f0", 2, 1]], "s4.bus")


def _equivalence(pair, isolated):
    fields(isolated, {"loader_report": PREFIX_PAIR, "header": HEADER, "oracle_checked_both": True,
                      "linked_into_firmware": False, "hardware": False, "interrupt_delivered": False,
                      "hosted_tests": 3, "external_helpers": "controlled except actual aligned RV32 clear in L2 seed 7",
                      "elf": "14930d93eb92effc4e2a56cee2baf37e4f392108a10796d9728935cb9f7b1d00",
                      "section": "e75e3d654eb984d01a1b3e57c751b7ebc5c7295983eaf7846e22f9eedeea3b58",
                      "stock_code": "e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643"}, "s5")
    pin(sorted(pair["selected_native"]), sorted(LEAVES), "s3.selected_native names")
    for n in LEAVES:
        cases = isolated["leaves"][n]["cases"]
        projection = [dict(seed=s, event_digest=d, events=sum(COUNTS[n].values()),
                           clear_words=CLEAR_BYTES // 4 if n == "l2" and s == 7 else 0)
                      for s, d in zip(SEEDS, EVENT_DIGESTS[n])]
        pin(pair["selected_native"][n], projection, f"s3.selected_native.{n}")
        pin(len(cases), len(projection), f"s5.{n}.case count")
        for case, expected in zip(cases, projection):
            seed = expected["seed"]
            native_clear = n == "l2" and seed == 7
            clear_return = CLEAR_BASE if native_clear else 2035233296 + seed
            # Return a0 is observable even where a native decompiler used void.
            returned = {"l2": clear_return, "tables": 1602330912 + seed * 4, "aux": 0}[n]
            fields(case, {**expected, "abi_preserved": True, "calls": LEAF_CALLS[n],
                          "counts": COUNTS[n], "native_clear": native_clear,
                          "returned": returned}, f"s5.{n}.seed{seed}")


def _fmt(r):
    return [hex(x) for x in r]


def _dependencies(prefix_hooks):
    # Keyed by destination, not by callsite, so shared helpers are not counted twice.
    deps = {}

    def edge(name, target, caller, evidence, **detail):
        dep = deps.setdefault(target, {"pc": hex(target), "name": name, "owned_bytes": 0,
                                       "body": "not reconstructed; extent not credited", "edges": []})
        dep["edges"].append(dict(caller=caller, evidence=evidence, **detail))

    for n, pc in PREFIX_NATIVE.items():
        evidence = ["s6 static binding", "s8 source call"]
        if n in prefix_hooks:
            evidence.append("s7 prefix-only image entry hook (all contexts; not a child callsite trace)")
        edge(n, pc, "island.c_prefix", evidence, sites=list(map(hex, SITES[n])), conditional=n == "w17_diag")
    for n, sites in (("w17_diag", [0x8400E3B6, 0x8400E3E0, 0x8400E3EE]),
                     ("w17_lookup", [0x8400E3C0])):
        edge(n, PREFIX_NATIVE[n], "public.continuation", ["s7 static JAL; after gate not seen in s4"],
             sites=list(map(hex, sites)))
    names = {CLEAR: "aligned native clear", REGISTRATION: "native registration",
             CONFIG_LOOKUP: "leaf lookup", 2214639912: "tables helper 1",
             2214634340: "tables helper 2", 2214640302: "tables helper 3",
             PREFIX_NATIVE["w17_diag"]: "w17_diag"}
    for n, calls in LEAF_CALLS.items():
        for pc, args in calls:
            evidence = ["s5 isolated helper call (controlled except actual L2 seed-7 clear)"]
            if pc in (CLEAR, REGISTRATION):
                evidence.append("s4 combined reset: observed native delegation")
            edge(names[pc], pc, "leaf." + n, evidence, isolated_args=args)
    edge("selected gate", GATE, "public.gate_call", ["s6/s7 selected binding", "s4 combined reset: observed selected entry; no continuation"],
         sites=[hex(GATE_CALL)])
    return [deps[pc] for pc in sorted(deps)]


def _report(prefix_hooks):
    regions = {}
    ranges = {}

    def row(name, r, kind, reset, refs, owned=False, **extra):
        ranges[name] = r
        regions[name] = dict(interval=_fmt(r), bytes=width(r), owned_bytes=width(r) if owned else 0,
                             implementation=kind, reset=reset, refs=refs, **extra)

    row("public.prologue", (PUBLIC, DETOUR), "retained native", "public/bridge ingress observed; prologue preserved", ["s4", "s6", "s7"])
    row("public.detour", (DETOUR, DETOUR + 4), "patched JAL", "public to bridge observed", ["s4", "s6", "s7"], True)
    row("public.bypassed", (DETOUR + 4, GATE_CALL), "bypassed original prefix remainder", "not on pinned detour path", ["s6", "s7"])
    row("public.gate_call", (GATE_CALL, GATE_CALL + 4), "retained selected JAL (w17_rejoin)", "gate call and selected entry observed", ["s4", "s6", "s7"])
    row("public.continuation", (GATE_CALL + 4, PUBLIC_END), "retained native", "not observed after gate", ["s4", "s6", "s7"],
        start_store_pc=hex(2214650762))
    row("island.bridge", (BRIDGE, PREFIX), "linked bridge glue", "bridge entry observed", ["s4", "s6", "s7"], True)
    row("island.c_prefix", (PREFIX, ISLAND_END), "linked C prefix (w17_setup_prefix)",
        "s7 older prefix entry/return; s4 combined path through redirected calls and rejoin", ["s3", "s4", "s6", "s7", "s8"], True)
    for n, p in LEAVES.items():
        row("leaf." + n, p.linked, "linked leaf replacement", "s4 combined raw reset: entry and return observed",
            ["s3", "s4", "s5"], True, redirect=dict(symbol=p.symbol, old=hex(p.original[0]), jalr=hex(p.jalr), new=hex(p.linked[0])),
            source_sha256=p.source_sha, original_window=_fmt(p.original), original_sha256=p.stock_sha,
            isolated_equivalence={"address_space": "test-only", "interval": _fmt(p.isolated), "seeds": list(SEEDS),
                                  "evidence": "s5 controlled oracle; event/clear projection matches s3 selected_native",
                                  "native_clear_seeds": [7] if n == "l2" else []})
    reservations = {f"inherited[{i}]": r for i, r in enumerate(INHERITED)}
    exclusive({**ranges, **reservations}, "installed inventory", (CODE_BASE, CEILING))
    owned = {n: r for n, r in ranges.items() if regions[n]["owned_bytes"]}
    wrapper_owned = {n: r for n, r in owned.items() if not n.startswith("leaf.")}
    leaf_owned = {n: r for n, r in owned.items() if n.startswith("leaf.")}
    deps = _dependencies(prefix_hooks)
    blockers = [n for n in regions if n not in owned and n != "public.bypassed"]
    blockers += [f"{d['name']} @ {d['pc']}" for d in deps]
    return {
        "schema": "cold-startup-source-inventory/v1",
        "scope": "pinned offline experimental wrapper envelope and three leaves; not production, hardware parity, or dynamic byte coverage",
        "image_lineage": {"prefix_only_raw": PREFIX_CODE, "combined_raw": LEAF_CODE, "combined_runtime_data": LEAF_RUNTIME,
                          "combined_pair_report_id": LEAF_PAIR},
        "loader_reset": {"s3": "combined checked/copy/publish/expose observed, including repeat; negative tuples rejected",
                         "s4": "raw reset on the matching copied image; stopped without gate continuation/release",
                         "s7": "previous prefix-only raw reset observer; no post-load ELF"},
        "regions": regions,
        "unresolved_native_selected": deps,
        "excluded": {"inherited_reservations": [_fmt(r) for r in INHERITED],
                     "disallowed_retail_gate_target": hex(2214656050),
                     "registration_callback": "address passed, not evidence of delivery or callback execution",
                     "scope": "no credit for padding, native body size guesses, data writes, repeated executions, or transitive startup"},
        "exclusive_bytes": {
            "linked_wrapper_overlay_including_patch": exclusive(wrapper_owned, "wrapper owned"),
            "linked_leaves": exclusive(leaf_owned, "leaves owned"),
            "linked_owned_union": exclusive(owned, "owned union"),
            "public_checked_envelope": PUBLIC_END - PUBLIC,
            "public_retained_native": sum(width(ranges[n]) for n in ("public.prologue", "public.gate_call", "public.continuation")),
            "public_bypassed_native": width(ranges["public.bypassed"]),
            "original_leaf_windows_not_added": exclusive({n: p.original for n, p in LEAVES.items()}, "original"),
            "isolated_leaf_text_not_added": exclusive({n: p.isolated for n, p in LEAVES.items()}, "isolated"),
        },
        "fully_reconstructed": not blockers,
        "full_claim_blockers": blockers,
    }


def audit(sources, *, require_full=False):
    """Accept decoded s3--s7 objects and s8 listing text; return JSON-ready facts.

    Pins cover consumed receipt fields, not signatures or a replay of the tests.
    A receipt mismatch fails closed rather than yielding a partial positive audit.
    """
    try:
        pair, boot, leaves, raw, cold, listing = (sources[n] for n in PATHS)
        normalize = lambda text: [line.rstrip() for line in text.splitlines()]
        need(normalize(listing) == normalize(PREFIX_LISTING), "s8 prefix.c listing mismatch")
        _layout(raw, pair, leaves)
        _loader(pair)
        hooks = _prefix_reset(cold)
        _leaf_reset(boot)
        _equivalence(pair, leaves)
        report = _report(hooks)
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        raise InvalidEvidence(f"missing or malformed receipt field: {exc}") from exc
    if require_full and not report["fully_reconstructed"]:
        raise IncompleteClaim("fully reconstructed claim rejected: " + "; ".join(report["full_claim_blockers"]))
    return report


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, f"duplicate JSON member {key!r}")
        result[key] = value
    return result


def load(root):
    result = {}
    for name, relpath in PATHS.items():
        try:
            text = (Path(root) / relpath).read_text(encoding="utf-8")
            result[name] = text if name == "s8" else json.loads(text, object_pairs_hook=_unique_object)
        except (OSError, ValueError) as exc:
            raise InvalidEvidence(f"{name}: {exc}") from exc
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="read-only project root")
    parser.add_argument("--require-full", action="store_true", help="fail (exit 1) if a full reconstruction claim is unsupported")
    opts = parser.parse_args(argv)
    try:
        report = audit(load(opts.root), require_full=opts.require_full)
    except IncompleteClaim as exc:
        print(exc, file=sys.stderr)
        return 1
    except InvalidEvidence as exc:
        print(exc, file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
