#!/usr/bin/env python3
"""Offline, read-only interval/route verifier for the pinned core-2 service slice."""

import argparse
from collections import Counter
from dataclasses import dataclass
from io import BytesIO
import json
import os
from pathlib import Path

import service_evidence as e
from service_evidence import Refusal, require, sha

RAW = "original_raw"
DETOUR = "selected_detour"
LINKED = "linked_replacement"
SYMBOLIC = "stationary_symbolic"
DATA = "read_only_data"
KINDS = (RAW, DETOUR, LINKED, SYMBOLIC, DATA)
BASE = e.BASE
END = BASE + e.CODE_SIZE


@dataclass(frozen=True)
class Span:
    label: str
    start: int
    end: int
    kind: str
    evidence: str = ""

    @property
    def size(self):
        return self.end - self.start


def ordered(spans):
    """One VMA space for instructions AND data. Adjacent half-open ranges are legal."""
    spans = sorted(spans, key=lambda s: (s.start, s.end, s.label))
    for i, s in enumerate(spans):
        require(type(s.start) is int and type(s.end) is int and BASE <= s.start < s.end <= END,
                f"{s.label}: invalid extent")
        require(s.kind in KINDS and (s.kind == DATA or (s.start | s.end) & 1 == 0),
                f"{s.label}: invalid kind or instruction alignment")
        if i and spans[i-1].end > s.start:
            raise Refusal(f"overlap: {spans[i-1].label} / {s.label} at {s.start:#x}")
    return spans


def partition(spans, overlays):
    """Reclassify an existing subrange, never add it alongside its old owner.

    overlays are (new_span, old_owner_label, old_kind). Unowned placements are
    added separately via ordered(), which rejects all overlaps.
    """
    spans = ordered(spans)
    for new, label, kind in overlays:
        owners = [s for s in spans if s.start <= new.start < new.end <= s.end]
        require(len(owners) == 1 and owners[0].label == label and owners[0].kind == kind,
                f"{new.label}: overlap or wrong preimage owner")
        old = owners[0]
        spans.remove(old)
        if old.start < new.start:
            spans.append(Span(old.label, old.start, new.start, old.kind, old.evidence))
        if new.end < old.end:
            spans.append(Span(old.label, new.end, old.end, old.kind, old.evidence))
        spans = ordered([*spans, new])
    return spans


def blob_slice(raw, lo, hi):
    require(BASE <= lo < hi <= BASE + len(raw), f"out of raw image: [{lo:#x}, {hi:#x})")
    return raw[lo-BASE:hi-BASE]


def pin(data, digest, label):
    require(type(data) is bytes and sha(data) == digest, f"{label}: whole-file SHA-256 mismatch")


def verify_delta(parent, child, allowed):
    """Exact diff of all raw bytes. Allowed instruction widths aren't diff counts."""
    require(len(parent) == len(child), "raw length changed")
    changes = []
    cursor = BASE
    for span in ordered(allowed):
        gap = slice(cursor-BASE, span.start-BASE)
        require(parent[gap] == child[gap], f"change outside allowed regions before {span.label}")
        a = blob_slice(parent, span.start, span.end)
        b = blob_slice(child, span.start, span.end)
        changes.append({"section": span.label, "start": hex(span.start), "end_exclusive": hex(span.end),
                        "class": span.kind, "extent_bytes": span.size,
                        "different_raw_bytes": sum(x != y for x, y in zip(a, b))})
        cursor = span.end
    require(parent[cursor-BASE:] == child[cursor-BASE:], "change outside allowed regions after last section")
    return changes


def sx(value, bits):
    return (value ^ (1 << (bits-1))) - (1 << (bits-1))


def half(raw, pc):
    return int.from_bytes(blob_slice(raw, pc, pc+2), "little")


def word(raw, pc):
    return int.from_bytes(blob_slice(raw, pc, pc+4), "little")


def direct(raw, pc):
    """Decode RISC-V JAL, RV32 C.JAL, or C.J. Return target, width, rd."""
    q = half(raw, pc)
    if q & 3 == 3:
        w = word(raw, pc)
        require(w & 0x7F == 0x6F, f"{pc:#x}: expected JAL")
        n = ((w >> 31) << 20) | (((w >> 21) & 0x3FF) << 1) | (((w >> 20) & 1) << 11) | (w & 0xFF000)
        return (pc + sx(n, 21)) & 0xFFFFFFFF, 4, (w >> 7) & 31
    tag = q & 0xE003
    require(tag in (0x2001, 0xA001), f"{pc:#x}: expected compressed jump/link")
    n = (((q >> 12) & 1) << 11) | (((q >> 11) & 1) << 4) | (((q >> 9) & 3) << 8)
    n |= (((q >> 8) & 1) << 10) | (((q >> 7) & 1) << 6) | (((q >> 6) & 1) << 7)
    n |= (((q >> 3) & 7) << 1) | (((q >> 2) & 1) << 5)
    return (pc + sx(n, 12)) & 0xFFFFFFFF, 2, int(tag == 0x2001)


def expect_direct(raw, pc, target, size, rd=1):
    got, width, dest = direct(raw, pc)
    require((got, width) == (target, size) and (rd is None or dest == rd),
            f"{pc:#x}: incorrect route, width, or link register (got {got:#x}/{width}/x{dest})")
    return dest


def starts(raw, lo, hi):
    """Check RV32 I/C boundaries, not a claim that all instructions are reachable."""
    pcs = set()
    pc = lo
    while pc < hi:
        pcs.add(pc)
        q = half(raw, pc)
        require(q & 0x1F != 0x1F, f"{pc:#x}: instruction length outside RV32 I/C scope")
        pc += 4 if q & 3 == 3 else 2
    require(pc == hi, f"{lo:#x}..{hi:#x}: split instruction")
    return pcs


NATIVE = (
    Span("id_pop", e.POP, e.POP_END, RAW, "s8/s9"),
    Span("rx_service", e.SERVICE, e.SERVICE_END, RAW, "s5/s9"),
    Span("special_service", 0x8400E87A, 0x8400EC48, RAW, "s4:216–533"),
    Span("worker", 0x8400EC48, 0x8400EE0A, RAW, "s3/s15"),
    Span("hart2_entry", 0x8400EE0A, 0x8400EE10, RAW, "s2:13–15"),
    Span("native_publisher", e.PUBLISH_NATIVE, e.WRITER, RAW, "s7:27–44"),
    Span("native_writer", e.WRITER, 0x8400F528, RAW, "s6:184–455"),
)
RETURNS = {
    "special_service": (0x8400E8E8,), "rx_service": (0x84009F12,),
    "native_writer": (0x8400F45E,), "native_publisher": (0x8400F1CA, 0x8400F1D2, 0x8400F1E8),
}
# Edge widths and sites are not byte ownership. In particular, f1b4 has two incoming calls.
CALLS = (
    ("hart2_to_worker", 0x8400EE0E, 0x8400EC48, 2, "s2/s15"),
    ("worker_start_message", 0x8400ECA4, 0x840048F4, 4, "s3:127"),
    ("band1_special", 0x8400ED20, 0x8400E87A, 2, "s3:166"),
    ("band0_special", 0x8400ED68, 0x8400E87A, 2, "s3:192"),
    ("band1_ordinary", 0x8400ED8E, e.SERVICE, 4, "s3:206"),
    ("band0_ordinary", 0x8400EDD8, e.SERVICE, 4, "s3:231"),
    ("special_band0_diagnostic", 0x8400EA3E, 0x840048F4, 4, "s4:366"),
    ("special_band1_diagnostic", 0x8400EA72, 0x840048F4, 4, "s4:382"),
    ("special_copy_helper", 0x8400EB32, 0x840053A6, 4, "s4:443"),
    ("runtime_id_pop", e.RUNTIME_POP, e.POP, 4, "s5:178/s9/s16"),
    ("ordinary_writer", e.FORWARD_CALL, e.WRITER, 4, "s5:199/s9/s14/s16"),
    ("batch_publish", e.PUBLISH_CALLS[0], e.PUBLISH_NATIVE, 4, "s5:259/s13/s16"),
    ("partial_publish", e.PUBLISH_CALLS[1], e.PUBLISH_NATIVE, 4, "s5:282/s13/s16"),
    ("return_old_id", 0x84009F6C, 0x84004B96, 4, "s5:267"),
    ("ordinary_diagnostic_or_delay", 0x84009FB8, 0x8400BAD6, 4, "s5:290/s9"),
    ("native_writer_band0_diagnostic", 0x8400F476, 0x840048F4, 4, "s6:398/s17"),
    ("native_writer_band1_diagnostic", 0x8400F48A, 0x840048F4, 4, "s6:404/s17"),
)


def edge(label, pc, target, size, rd, state, refs):
    return {"label": label, "site": hex(pc), "target": hex(target), "instruction_bytes": size,
            "link_register": f"x{rd}", "link_pc": hex(pc+size) if rd else None,
            "state": state, "evidence": refs}


def route_table(raw, tier):
    bounds = {s.label: starts(raw, s.start, s.end) for s in NATIVE}
    decoded = []
    for label, pc, orig, size, refs in CALLS:
        target = orig
        state = "static_only_outside_reset_frontier"
        if label == "hart2_to_worker":
            state = "observed_hart2_entry_no_worker_return"
        elif label == "runtime_id_pop":
            state = "isolated_original_pop_link_and_return_observed"
        elif label == "ordinary_writer":
            if tier == "forward":
                target = e.FORWARD
            state = "isolated_nested_call_s16; s9_stops_at_native_entry_in_w22"
        elif label in ("batch_publish", "partial_publish"):
            if tier != "w22":
                target = e.PUBLISHER
            state = "isolated_s16; no_boot_publication"
        elif label == "ordinary_diagnostic_or_delay":
            state = "isolated_s9_helper_entry_only"
        elif label.startswith("native_writer_band"):
            state = ("retained_original_writer_not_selected_by_ordinary_call" if tier == "forward"
                     else "native_diagnostic_edge; isolated_wait_projection_s17")
        require(any(pc in pcs for pcs in bounds.values()), f"{label}: mid-instruction site")
        rd = expect_direct(raw, pc, target, size)
        row = edge(label, pc, target, size, rd, state, refs)
        if label == "hart2_to_worker":
            row["return_observed"] = False
        decoded.append(row)
    for hook, (pc, target) in e.HOOKS.items():
        require(pc in bounds["worker"] and pc+4 in bounds["worker"], f"{hook}: split hook instruction")
        rd = expect_direct(raw, pc, target, 4, rd=None)
        state = "boot_seen_entry_then_poll_gate_closed" if hook == "startup" else "selected_in_raw_not_observed_at_reset"
        decoded.append(edge(f"worker_{hook}_hook", pc, target, 4, rd, state, "s15:680–694"))
    returns = {}
    for label, sites in RETURNS.items():
        for pc in sites:
            require(pc in bounds[label] and half(raw, pc) == 0x8082, f"{label}: expected compressed ret at {pc:#x}")
        returns[label] = list(map(hex, sites))
    returns["id_pop"] = [hex(pc) for pc in sorted(bounds["id_pop"])
                         if half(raw, pc) == 0x8082 or
                         (half(raw, pc) & 3 == 3 and word(raw, pc) == 0x00008067)]
    return decoded, returns


def startup_binding(raw, *, child):
    site, call, link, new = e.STARTUP
    w, q = word(raw, site), half(raw, call)
    require(q & 0xF07F == 0x9002 and (q >> 7) & 31 and call+2 == link, "startup: wrong C.JALR or link")
    if child:
        require(w & 0x7F == 0x37 and w & 0xFFFFF000 == new and (w >> 7) & 31,
                "startup: wrong W22 LUI materializer")
    else:
        require(w & 0x707F == 0x13, "startup: wrong W20 ADDI materializer")
    info = edge("cold_startup_pop", call, new if child else e.POP, 2, 1,
                "cold_owner_call_and_return_observed_s12", "s8/s9/s12")
    info.update(materializer=hex(site), opcode="lui" if child else "addi",
                call_target_register=f"x{(q >> 7) & 31}", binding="receipt-observed indirect target; raw opcode/link checked")
    return info


def w20_lineage_routes(raw, receipts):
    result = []
    for c in receipts["s10"]["build"]["calls"]:
        a, j = c["auipc"], c["jalr"]
        x, y = word(raw, a), word(raw, j)
        rd = (y >> 7) & 31
        tmp = (x >> 7) & 31
        require(a+4 == j and x & 0x7F == 0x17 and y & 0x707F == 0x67 and tmp != 0
                and tmp == (y >> 15) & 31, f"W20 {j:#x}: invalid AUIPC/JALR")
        target = ((a + (x & 0xFFFFF000) + sx(y >> 20, 12)) & 0xFFFFFFFF) & ~1
        require((target, rd) == (c["new"], c["link"]), f"W20 {j:#x}: incorrect binding")
        row = edge(c["symbol"], j, target, 4, rd, "inherited_checked_cold_binding", "s10/s12")
        row["auipc"] = hex(a)
        result.append(row)
    detour = expect_direct(raw, 0x8400E336, 0x84055600, 4, rd=None)
    expect_direct(raw, 0x8400E37A, 0x84047000, 4)
    result.append(edge("public_cold_detour", 0x8400E336, 0x84055600, 4, detour,
                       "inherited_checked_detour", "s11/s12"))
    result.append(edge("public_selected_gate", 0x8400E37A, 0x84047000, 4, 1,
                       "entry_observed; link_is_not_release", "s11/s12/s15"))
    return result


def s8_body(receipts):
    w = receipts["s8"]["build"]
    return Span("w22.startup_id_pop", w["target"], w["target"]+w["bytes"], LINKED, "s8/s12")


def verify_w22(raw, receipts):
    for name, (lo, hi, digest) in receipts["s9"]["runtime"]["layout"]["equal_windows"].items():
        require(sha(blob_slice(raw, lo, hi)) == digest, f"s9 W22 {name}: byte witness mismatch")
    w = s8_body(receipts)
    require(sha(blob_slice(raw, w.start, w.end)) == receipts["s8"]["build"]["body_sha256"], "s8 W22 pop body")
    build = receipts["s10"]["build"]
    for name, (lo, _, _) in e.W20_SECTIONS.items():
        if name != ".rx_startup":  # W22 intentionally overlays one instruction inside this section.
            s = build["sections"][name]
            require(sha(blob_slice(raw, lo, lo+s["bytes"])) == s["sha256"], f"inherited W20 {name} changed")
    startup = startup_binding(raw, child=True)
    return startup, w20_lineage_routes(raw, receipts)


def verify_w20(w20, w22, receipts):
    for name, (lo, _, _) in e.W20_SECTIONS.items():
        s = receipts["s10"]["build"]["sections"][name]
        require(sha(blob_slice(w20, lo, lo+s["bytes"])) == s["sha256"], f"W20 {name} changed")
    route = startup_binding(w20, child=False)
    allowed = [Span("startup.materializer", e.STARTUP[0], e.STARTUP[0]+4, DETOUR, "s8/s9"), s8_body(receipts)]
    return {"pop_route": route, "exact_raw_changes": verify_delta(w20, w22, allowed)}


SECTION_KINDS = {
    ".band_batch_call": DETOUR, ".band_partial_call": DETOUR,
    ".band_publish": LINKED, ".band_record": SYMBOLIC, ".band_special": SYMBOLIC,
    ".forward_call": DETOUR, ".forward_text": LINKED, ".forward_constants": DATA,
}
ISLANDS = {"publisher": (e.PUBLISHER, e.FORWARD), "forward": (e.FORWARD, 0x84058000)}


def receipt_spans(build, refs):
    return ordered(Span(name, row["pc"], row["pc"]+row["bytes"], SECTION_KINDS[name], refs)
                   for name, row in build["sections"].items() if name in SECTION_KINDS)


def check_island(spans, island, occupied):
    # No "close enough" alignment or borrowing bytes from the adjacent grant.
    for span in spans:
        require(island[0] <= span.start < span.end <= island[1], f"{span.label}: outside assigned island")
    ordered([*occupied, *spans])


def check_blank(raw, island, label):
    b = blob_slice(raw, *island)
    require(b == bytes(len(b)) or b == b"\xff" * len(b), f"{label}: assigned island not empty")


def check_section_flags(name, flags):
    # SHF_WRITE=1, SHF_ALLOC=2, SHF_EXECINSTR=4; section classification, not MMU policy.
    if SECTION_KINDS[name] == DATA:
        require(flags & 7 == 2, f"{name}: table is not read-only non-executable data")
    elif SECTION_KINDS[name] == LINKED:
        require(flags & 7 == 6, f"{name}: not executable read-only text")
    else:
        require(flags & 3 == 2, f"{name}: overlay is not allocatable/read-only")


def check_elf(blob, raw, build, spans):
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as exc:
        raise Refusal("pyelftools is required to verify the optional image ELF") from exc
    elf = ELFFile(BytesIO(blob))
    require(elf.elfclass == 32 and elf.little_endian and elf.header["e_machine"] == "EM_RISCV",
            "expected RV32 little-endian ELF")
    by_name = {}
    for section in elf.iter_sections():
        if section.name in build["sections"]:
            require(section.name not in by_name, f"duplicate ELF section {section.name}")
            by_name[section.name] = section
    for span in spans:
        s = by_name.get(span.label)
        require(s is not None and s["sh_type"] == "SHT_PROGBITS" and s["sh_addr"] == span.start
                and s["sh_size"] == span.size, f"{span.label}: wrong/missing ELF extent")
        check_section_flags(span.label, s["sh_flags"])
        b = s.data()
        require(sha(b) == build["sections"][span.label]["sha256"]
                and b == blob_slice(raw, span.start, span.end), f"{span.label}: ELF/receipt/raw mismatch")


def counts(spans):
    per_kind = Counter({kind: 0 for kind in KINDS})
    for s in ordered(spans):
        per_kind[s.kind] += s.size
    return dict(per_kind, executable_union=sum(per_kind[k] for k in KINDS if k != DATA),
                address_union=sum(per_kind.values()))


def verify_child(parent, raw, elf, tier, receipts, occupied):
    refs = "s13" if tier == "publisher" else "s14"
    build = receipts[refs]["build"]
    spans = receipt_spans(build, refs)
    new = [s for s in spans if s.kind in (LINKED, DATA)]
    check_island(new, ISLANDS[tier], occupied)
    check_blank(parent, ISLANDS[tier], tier + " immediate parent")
    check_elf(elf, raw, build, spans)
    changed = verify_delta(parent, raw, [s for s in spans if s.kind != SYMBOLIC])
    for s in spans:
        if s.kind == SYMBOLIC:
            require(blob_slice(parent, s.start, s.end) == blob_slice(raw, s.start, s.end),
                    f"{s.label}: non-stationary")
    redirects = build["calls"] if tier == "publisher" else [build]
    for r in redirects:
        expect_direct(parent, r["site"], r["original"], 4)
        expect_direct(raw, r["site"], r["target"], 4)
        require(r["link"] == r["site"]+4, "incorrect recorded return link")
    c = counts(spans)
    return spans, {
        "parent_image_sha256": sha(parent), "child_image_sha256": sha(raw), "source": refs,
        "rebound_call_instructions": len(redirects), "overlaid_call_bytes": c[DETOUR],
        "new_c_text_bytes": c[LINKED], "existing_stationary_symbolic_bytes": c[SYMBOLIC],
        "new_read_only_table_bytes": c[DATA], "new_code_extent_not_including_stationary": c[DETOUR]+c[LINKED],
        "additional_classified_code_in_project_receipt_union": c["executable_union"],
        "changed_span_envelope_including_data": c["address_union"]-c[SYMBOLIC],
        "different_raw_bytes": sum(d["different_raw_bytes"] for d in changed),
        "different_raw_exec_bytes": sum(d["different_raw_bytes"] for d in changed if d["class"] != DATA),
        "different_raw_data_bytes": sum(d["different_raw_bytes"] for d in changed if d["class"] == DATA),
        "diff_by_nonstationary_section": changed,
    }


def local_spans(layers):
    spans = partition(NATIVE, [
        (Span(f"worker.{name}_hook", pc, pc+4, DETOUR, "s15"), "worker", RAW)
        for name, (pc, _) in e.HOOKS.items()
    ])
    for layer in layers:
        overlays = [(s, "rx_service" if s.kind == DETOUR else "native_writer", RAW)
                    for s in layer if s.kind in (DETOUR, SYMBOLIC)]
        spans = ordered([*partition(spans, overlays), *[s for s in layer if s.kind in (LINKED, DATA)]])
    return spans


def project_spans(receipts):
    # A receipt-bounded *project lineage* union, not all text of the project/firmware.
    old = receipts["s11"]["report"]["regions"]
    w17 = [Span(name, *(int(a, 16) for a in old[name]["interval"]),
                DETOUR if name == "public.detour" else LINKED, "s11") for name in e.W17_REGIONS]
    for s in ordered(w17):
        require(s.size == old[s.label]["owned_bytes"], "inconsistent s11 bound")
    w20 = [s for s in w17 if s.label in ("public.detour", "island.bridge", "island.c_prefix")]
    b = receipts["s10"]["build"]
    # W20's prefix/leaves update existing windows. Do not add entire W17 union again.
    for name in (".checked_base", ".checked_slots", ".cold_leaf"):
        lo = e.W20_SECTIONS[name][0]
        kind = LINKED if name == ".cold_leaf" else SYMBOLIC
        w20.append(Span(name, lo, lo+b["sections"][name]["bytes"], kind, "s10"))
    rx = []
    for name, v in b["symbols"].items():
        if name not in ("w19_b928", "w19_baae"):
            rx.append(Span(name, v["pc"], v["pc"]+v["bytes"], LINKED, "s10"))
    lo = e.W20_SECTIONS[".rx_startup"][0]
    require(sum(s.size for s in ordered(rx)) == b["sections"][".rx_startup"]["bytes"] and
            all(lo <= s.start < s.end <= lo+b["sections"][".rx_startup"]["bytes"] for s in rx), "W20 RX section bounds")
    w20 = ordered([*w20, *rx])
    p = e.STARTUP[0]
    w22 = partition(w20, [(Span("startup.materializer", p, p+4, DETOUR, "s8/s9"), "w19_rx_setup_9fc8", LINKED)])
    return {"w17_receipt": ordered(w17), "w20": w20, "w22": ordered([*w22, s8_body(receipts)])}


def reservations(receipts):
    hdr = receipts["s8"]["build"]["rejected_header_page"]
    out = [Span("w22.rejected_header_range", hdr["at"], hdr["end"], DATA, "s8")]
    out.extend(Span(f"inherited.reservation.{i}", int(a, 16), int(b, 16), DATA, "s11")
               for i, (a, b) in enumerate(receipts["s11"]["report"]["excluded"]["inherited_reservations"]))
    return out


def span_rows(spans, raw=None):
    rows = []
    for s in ordered(spans):
        row = dict(label=s.label, start=hex(s.start), end_exclusive=hex(s.end), bytes=s.size,
                   classification=s.kind, evidence=s.evidence)
        if raw is not None:
            row["sha256"] = sha(blob_slice(raw, s.start, s.end))
        rows.append(row)
    return rows


def reset_evidence(receipts):
    out = {}
    boot = receipts["s15"]
    for tier, row in boot["cohorts"].items():
        out[tier] = {
            "raw_code_sha256_in_receipt": row["pre"]["code"]["sha256"],
            "hart2_first_sites": [{"hart": h, "label": tag, "pc": hex(pc)} for h, tag, pc in row["first_site_per_hart"]],
            "hart2_terminal_pc": hex(row["terminal_pcs"]["2"]),
            "parked_samples": row["parked_samples"], "observed_sites": row["observed_sites"],
            "gate_state": "closed_at_observed_poll", "service_entered": False,
        }
    return out


def isolated_evidence(receipts, raw, tier):
    waits = receipts["s17"]["cases"]
    out = {}
    rng = (e.FORWARD, e.FORWARD+receipts["s14"]["build"]["function_bytes"]) if tier == "forward" else (e.WRITER, 0x8400F528)
    pcs = starts(raw, *rng)
    for name in ("0:current-pending", "0:next-pending", "1:readback-pending"):
        pc = waits[name]["pcs"]["full" if tier == "forward" else "w22"]["pending_pc"]
        require(pc in pcs, f"{name}: pending PC not an instruction in selected writer")
        out[name] = dict(pc=hex(pc), state="unresolved CPU access; not retired at stop")
    return {
        "w22_runtime_boundaries_s9": {key: {k: v for k, v in row.items() if k in ("pc", "stop", "pop_a0", "pop_link", "pop_abi")}
                                      for key, row in receipts["s9"]["runtime"]["cases"].items() if key in e.runtime_cases()},
        "w22_startup_pop_counts_s12": {key: receipts["s12"]["pops"][key]["counts"] for key in ("parent", "child")},
        "ordinary_service_s16": "isolated rx_service entry on legally available fixtures; no worker admission",
        "ordinary_cases_s16": sorted(e.projection()["s16"]["cases"]),
        "pending_waits_s17": out,
        "readback_pending_s17": dict(source_slot_rearmed=True, source_cursor_advanced=False, publisher_indices=[]),
        "read_model_scope": "modeled offers/posting and CPU retirement only; no engine completion or live delivery",
    }


def audit(tier, images, elfs, receipts, receipt_origins=None):
    """Return a JSON-serializable ledger. Never builds, applies or runs a patch."""
    require(tier in ("w22", "publisher", "forward"), "unrecognized inventory tier")
    path = {"w22": (), "publisher": ("publisher",), "forward": ("publisher", "forward")}[tier]
    required = {"w22", *path}
    require(required <= set(images) <= required | {"tx7", "retail", "w20"}, "missing ancestral raw or unexpected image for tier")
    require(set(elfs) == set(path), "missing ancestral ELF or unexpected ELF for tier")
    for label, blob in images.items():
        pin(blob, e.CODE[label], label)
        if label not in ("retail", "tx7"):
            require(len(blob) == e.CODE_SIZE, f"{label}: wrong raw length/base")
    for label, blob in elfs.items():
        pin(blob, e.ELF[label], label + " ELF")
    e.validate_receipts(receipts)
    base = images["w22"]
    startup, cold_routes = verify_w22(base, receipts)
    w20 = verify_w20(images["w20"], base, receipts) if "w20" in images else None
    reserved = reservations(receipts)
    project = project_spans(receipts)
    local = {"w22": local_spans([])}
    deltas = {}
    layers = []
    parent = "w22"
    decoded = {}
    decoded[parent] = route_table(base, parent)
    for label in path:
        if "tx7" in images:
            check_blank(images["tx7"], ISLANDS[label], "production baseline")
        # Inherited native/service spans, already-qualified W23 windows and s8/s11 reservations.
        # Local and project both contain W23, so use the W22 project base here, not both unions.
        occupied = [*reserved, *project["w22"], *local[parent]]
        spans, deltas[label] = verify_child(images[parent], images[label], elfs[label], label, receipts, occupied)
        layers.append(spans)
        project[label] = ordered([*project[parent], *spans])
        local[label] = local_spans(layers)
        require(counts(NATIVE)["executable_union"] + sum(d["new_c_text_bytes"] for d in deltas.values()) ==
                counts(local[label])["executable_union"], "local executable union counted a replacement twice")
        require(counts(project[label])["executable_union"]-counts(project[parent])["executable_union"] ==
                deltas[label]["additional_classified_code_in_project_receipt_union"], "project incremental union mismatch")
        decoded[label] = route_table(images[label], label)
        parent = label
    baselines = {}
    for name in ("tx7", "retail"):
        if name in images:
            baselines[name] = {"status": "pinned_comparator_not_parent_or_selection_authority",
                               "image_bytes": len(images[name]),
                               "matches_W22_native_windows": {
                                   s.label: (blob_slice(base, s.start, s.end) == blob_slice(images[name], s.start, s.end))
                                   if s.end <= BASE+len(images[name]) else None for s in NATIVE}}
    candidates = [{"label": "W20 anchor C reference and W17 isolated leaves", "classification": "isolated_candidate",
                   "credited_bytes": 0, "evidence": "s10/s11"}]
    for label in ("publisher", "forward"):
        if label not in path:
            candidates.append({"label": label, "classification": "isolated_candidate_relative_to_selected_inventory",
                               "credited_bytes": 0, "evidence": "s1/s13–s17; must opt in with pinned raw and ELF"})
    return {
        "schema": "core2-service-ledger/v2", "tier": tier,
        "fully_reconstructed": False, "production_selected": False, "physical": False,
        "verified_local_inputs": {"raw": {name: sha(blob) for name, blob in images.items()},
                                  "elf": {name: sha(blob) for name, blob in elfs.items()}},
        "receipt_inputs": receipt_origins if receipt_origins is not None else "in-memory/checked-fields",
        "baselines": baselines,
        "local_slice": {
            "scope": "bounded original entry/worker/special/ordinary/pop/writer/publisher plus selected local overlays; entry-only helpers have no extent",
            "rows": span_rows(local[tier], images[tier]), "totals_by_image": {k: counts(v) for k, v in local.items()},
            "routes_by_image": {k: value[0] for k, value in decoded.items()},
            "original_ret_instructions": decoded[tier][1],
            "entry_only": [{"label": label, "pc": hex(pc), "extent": None, "credited_bytes": 0, "evidence": refs}
                           for label, pc, refs in (
                               ("return_id", 0x84004B96, "s5"), ("diagnostic", 0x840048F4, "s3/s4/s6/s17"),
                               ("diagnostic_delay", 0x8400BAD6, "s5/s9 (helper entry)"),
                               ("special_copy_helper", 0x840053A6, "s4"),
                               *((name+"_hook_target", target, "s15") for name, (_, target) in e.HOOKS.items()),
                               ("park_poll", e.POLL, "s15 (terminal PC)"))],
            "zero_credit_candidates": candidates,
        },
        "project_lineage_not_local_slice": {
            "scope": "receipt-bounded checked/linked union only; no global completeness estimate; don't add to local totals",
            "totals_by_image": {k: counts(v) for k, v in project.items()}, "rows": span_rows(project[tier]),
            "w22_startup_pop_not_runtime_pop": startup, "inherited_w20_routes": cold_routes,
            "w20_raw_comparison_if_supplied": w20, "reservations_not_credited": span_rows(reserved),
            "prior_cold_gate_selection_is_not_admission": True,
        },
        "w23_pinned_deltas": deltas,
        "w23_cumulative_delta_over_w22": {
            field: sum(d[field] for d in deltas.values()) for field in (
                "rebound_call_instructions", "overlaid_call_bytes", "new_c_text_bytes",
                "existing_stationary_symbolic_bytes", "new_read_only_table_bytes",
                "new_code_extent_not_including_stationary", "additional_classified_code_in_project_receipt_union",
                "changed_span_envelope_including_data", "different_raw_bytes",
                "different_raw_exec_bytes", "different_raw_data_bytes")},
        "three_reset_receipt_s15": reset_evidence(receipts),
        "isolated_cpu_proof": isolated_evidence(receipts, images[tier], tier),
        "unsupported": ["production selection", "live admission", "physical DMA", "device IRQ or READY",
                        "engine retirement", "outstanding TX owner release", "Linux RX delivery"],
    }


ENV = {
    "w22": "W23_PARENT", "tx7": "W23_TX7", "retail": "W23_RETAIL", "w20": "W20_CODE",
    "publisher": "W23_CHILD", "publisher_elf": "W23_CHILD_ELF", "forward": "W23_FULL", "forward_elf": "W23_FULL_ELF",
}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--tier", choices=("w22", "publisher", "forward"), default="w22")
    p.add_argument("--repo", help="local checkout containing research/checkpoints")
    p.add_argument("--band-receipts", help="local directory containing PAIR.json, FULL_PAIR.json and BOOT.json")
    p.add_argument("--require-receipt-files", action="store_true", help="refuse any catalogue projection fallback")
    for key, env in ENV.items():
        p.add_argument("--"+key.replace("_", "-"), dest=key, help=f"local file (default: {env})")
    args = p.parse_args(argv)
    needed = {"w22"}
    if args.tier != "w22":
        needed |= {"publisher", "publisher_elf"}
    if args.tier == "forward":
        needed |= {"forward", "forward_elf"}
    images, elfs = {}, {}
    try:
        for key, env in ENV.items():
            explicit = getattr(args, key)
            if key not in needed | {"tx7", "retail", "w20"}:
                require(explicit is None, "W23 inputs require explicit matching --tier")
                continue
            path = explicit or os.environ.get(env)
            require(path or key not in needed, f"missing local {env}")
            if path:
                if key.endswith("_elf"):
                    elfs[key[:-4]] = Path(path).read_bytes()
                else:
                    images[key] = Path(path).read_bytes()
        receipts, provenance = e.read_receipts(args.repo, args.band_receipts, require_files=args.require_receipt_files)
        result = audit(args.tier, images, elfs, receipts, provenance)
    except (Refusal, OSError, json.JSONDecodeError) as exc:
        p.exit(2, f"refused: {exc}\n")
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
