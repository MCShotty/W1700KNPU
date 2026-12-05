"""Qualify the saved W28 parent/child hart-5 observations. Reads local inputs only."""
import json
import os
from hashlib import sha256
from pathlib import Path
from struct import pack

import hart5 as h

SIDES = ("parent", "child")
PARK_LINK = 0x8404500C
PARK_SITE = PARK_LINK - 4
PARK_FIELDS = frozenset(("park_call", "park_entry", "park_link_visits"))
SELECTED_SHA = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"


def _read_inputs():
    here = Path(os.environ["W28_HERE"])
    boot, pair = (json.loads((here / name).read_text(encoding="utf-8"))
                  for name in ("BOOT.json", "PAIR.json"))
    images = {side: Path(os.environ[f"W28_{side.upper()}_CODE"]).read_bytes() for side in SIDES}
    return boot, pair, images


def _at(obj, *keys):
    for key in keys:
        h._need(type(obj) is dict and key in obj, "missing receipt field: " + ".".join(keys))
        obj = obj[key]
    return obj


def _code_digest(boot, pair, side, image):
    spec = _at(boot, "cohorts", side, "pre", "code")
    base = h._uint(_at(spec, "base"), "CODE base", h.U32)
    size = h._uint(_at(spec, "bytes"), "CODE extent")
    h._need(base == h.BASE and size == len(image), "CODE base/extent does not match BOOT")
    digest = sha256(image).hexdigest()
    build_key = "parent_code" if side == "parent" else "code"
    h._need(_at(spec, "sha256") == digest == _at(pair, "build", build_key),
            "CODE SHA-256 does not match BOOT and PAIR")
    if side == "child":
        h._need(digest == SELECTED_SHA, "child is not the documented selected CODE")
    return digest


def _owner_stream(record, image):
    # The supplied path has a single contiguous span of single-hit PCs. Use
    # widths from CODE to build a candidate order; the digest checks the order
    # and words, not just the histogram. This is not a general trace replay.
    digest, next_pc, pcs = sha256(), h.OWNER, []
    for pc, hits in record["pc_counts"]:
        h._need(hits == 1 and pc == next_pc, "owner fetches are not a single contiguous span")
        word, width = h._word(image, pc)
        digest.update(pack("<IIB", pc, word, width))
        pcs.append(pc)
        next_pc = pc + width
    prefix = record["first_pcs"]
    h._need(next_pc <= h.END and pcs[:len(prefix)] == prefix and pcs[-1] == record["last_owner_pc"],
            "owner fetch order contradicts prefix, last PC or extent")
    stream = digest.hexdigest()
    h._need(stream == record["owner_stream"], "owner_stream digest disagrees with ordered CODE words")
    return stream


def _parking(record, image):
    present = PARK_FIELDS.intersection(record)
    if not present:
        return {"capture": "not-supplied"}
    h._need(present == PARK_FIELDS, "partial parking observation fields")
    calls = h._list(record["park_call"], "park_call")
    arrivals = h._list(record["park_entry"], "park_entry")
    visits = h._list(record["park_link_visits"], "park_link_visits")
    h._need(0 < len(calls) <= 2048, "park_call sample bound")
    h._need(arrivals and record["first_park"], "extended receipt lacks a parking arrival or first park")

    word, width = h._word(image, PARK_SITE)
    checked_targets = 0
    for raw in calls:
        pc, w, target, link, sp = (h._uint(v, "park_call value", h.U32)
                                   for v in h._list(raw, "park_call row", 5))
        h._need(width == 4 and (pc, w, link) == (PARK_SITE, word, PARK_LINK),
                "park_call site, word, width or link")
        # An indirect target that uses an unsampled register cannot be
        # recomputed from the bytes. The arrival row, if any, is distinct.
        checked_targets += h._edge(pc, word, width, sp, target, 1, link, "park_call")

    previous, contexts = -1, set()
    for raw in arrivals:
        target, ra, sp, index = (h._uint(v, "park_entry value", h.U32)
                                 for v in h._list(raw, "park_entry row", 4))
        h._need(previous < index < len(calls), "park_entry issue_index is out of range or not increasing")
        h._need(h.BASE <= target < h.BASE + len(image), "park_entry target is outside the block hook image")
        h._need((target, ra, sp) == tuple(calls[index][2:]),
                "park_entry PC, RA or SP disagrees with the indexed call")
        contexts.add((ra, sp))
        previous = index
    h._need(record["first_park"][0][1] == arrivals[-1][1], "first_park RA disagrees with parking arrival RA")

    matching_contexts = 0
    for raw in visits:
        pc, ra, sp = h._triple(raw, "park_link_visits row")
        h._need(pc == PARK_LINK, "park_link_visits PC is not the parking call's source link")
        matching_contexts += (ra, sp) in contexts
    # These PC visits are independently sampled. Matching RA/SP is not a
    # temporal pairing or a per-call return count. Unmatched fetches may have
    # been superseded by later samples of the very same callsite.
    return dict(capture="supplied", call_pc=PARK_SITE, source_link_pc=PARK_LINK,
                call_fetches=len(calls), decoded_targets_checked=checked_targets,
                arrivals=len(arrivals), first_arrival_pc=arrivals[0][0],
                unmatched_fetches=len(calls) - len(arrivals), link_visits=len(visits),
                source_link_visit="observed" if visits else "no-observation",
                link_context_matches=matching_contexts)


def _verify_side(record, image):
    h._need(type(record) is dict, "hart-5 Worker.result")
    # Only the documented extension is excluded from the baseline schema.
    # Unknown fields still fail the baseline check.
    summary = h.verify({k: v for k, v in record.items() if k not in PARK_FIELDS}, image)
    caller_pc, call_word, _ = record["caller"][0]
    entry_pc, ra, sp = record["entry"][0]
    h._need(call_word & 0x7F == 0x6F and summary["caller_target_basis"] == "image/recorded operands",
            "public caller is not the copied JAL x1")
    tail, = h._list(record["outgoing"], "one outgoing owner transfer", 1)
    h._need(tail["rd"] == 0 and tail["word"] & 0x7F == 0x6F, "outgoing instruction is not JAL x0")
    h._need(tail["pc"] == record["last_owner_pc"] and
            tail["first_ordinal"] == record["owner_instruction_visits"], "outgoing is not the last owner fetch")
    h._need(tail["issued"] == tail["arrivals"] == 1 and record["pending"] is None,
            "confirmed outgoing arrival required; a decoded fetch is not sufficient")
    summary.update(caller_pc=caller_pc, entry_pc=entry_pc, entry_ra=ra, entry_sp=sp,
                   owner_stream_sha256=_owner_stream(record, image),
                   tail=dict(pc=tail["pc"], target=tail["target"], rd=tail["rd"],
                             fallthrough_pc=tail["link"], sp=tail["sp"], ordinal=tail["first_ordinal"]),
                   parking_calls=_parking(record, image))
    return summary


def _qualify(boot, pair, images):
    h._need(_at(boot, "schema") == "w28-pool-setup/v1", "W28 BOOT schema")
    reports, records = {}, {}
    for side in SIDES:
        try:
            record = _at(boot, "workers", side, "5")
            digest = _code_digest(boot, pair, side, images[side])
            reports[side] = dict(_verify_side(record, images[side]), code_sha256=digest)
            records[side] = record
        except h.Contradiction as exc:
            raise h.Contradiction(f"{side} hart 5: {exc}") from exc
    # Compare the witnessed owner window, not scheduling or unpaired samples
    # later in either capture. In particular, parking fetch counts may differ.
    keys = ("caller", "entry", "pc_counts", "owner_stream", "outgoing")
    h._need(all(records["parent"][k] == records["child"][k] for k in keys),
            "parent/child recorded owner windows differ")
    return dict(schema="w28-hart5-cold/v1", status="consistent", same_recorded_owner_window=True,
                sides=reports, registration="not-observed", external_delivery="not-observed",
                liveness="not-established")


def check():
    """Return the bounded consistency report for the supplied read-only pair."""
    return _qualify(*_read_inputs())
