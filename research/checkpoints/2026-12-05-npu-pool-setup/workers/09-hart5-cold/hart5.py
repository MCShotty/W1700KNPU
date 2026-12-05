"""Offline consistency verifier for the hart-5 work_trace.Worker.result."""
from bisect import bisect_right
from collections import Counter, defaultdict
import re

BASE = 0x84000000
OWNER, END, LINK = 0x8400CB0E, 0x8400CD1A, 0x8400E800
CALLER, PARK = LINK - 4, 0x840400B2
U32 = 0xFFFFFFFF
RESULT = set("""hart owner end caller entry owner_instruction_visits pc_counts
    first_pcs last_owner_pc owner_stream outgoing pending original_link_visits
    first_park park_visits terminal_pc before_first_park_blocks registration_observed""".split())
EDGE = set("pc word target rd link sp issued arrivals link_visits first_ordinal".split())


class Contradiction(ValueError):
    """A supplied record fails a schema, image, or observation check."""


def _need(ok, why):
    if not ok:
        raise Contradiction(why)


def _uint(x, label, maximum=None):
    _need(type(x) is int and x >= 0 and (maximum is None or x <= maximum), label)
    return x


def _list(x, label, length=None):
    _need(type(x) is list and (length is None or len(x) == length), label)
    return x


def _triple(x, label):
    return tuple(_uint(v, label, U32) for v in _list(x, label, 3))


def _word(image, pc):
    off = pc - BASE
    _need(0 <= off and off + 2 <= len(image), "instruction header outside image")
    low = int.from_bytes(image[off:off + 2], "little")
    size = 2 if low & 3 != 3 else 4
    _need(low & 31 != 31 and off + size <= len(image), "instruction width/image extent")
    return int.from_bytes(image[off:off + size], "little"), size


def _signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _decode(pc, w, size, sp):
    """Return (rd, possible targets); None targets mean an unrecorded base register."""
    def rel(imm, bits):
        return (pc + _signed(imm, bits)) & U32

    if size == 4:
        op, rd = w & 127, (w >> 7) & 31
        if op == 0x6F:  # JAL
            imm = ((w >> 31) << 20 | (w & 0xFF000) | ((w >> 20) & 1) << 11
                   | ((w >> 21) & 0x3FF) << 1)
            return rd, (rel(imm, 21),)
        if op == 0x63 and (w >> 12) & 7 in (0, 1, 4, 5, 6, 7):
            imm = ((w >> 31) << 12 | (w & 0x80) << 4 | (w >> 25 & 63) << 5
                   | (w >> 8 & 15) << 1)
            return 0, (rel(imm, 13), pc + size)
        if w & 0x707F != 0x67:  # JALR (funct3 == 0)
            return None
        rs, imm = (w >> 15) & 31, _signed(w >> 20, 12)
    else:
        op = w >> 13
        if w & 3 == 1 and op in (1, 5):  # RV32 C.JAL / C.J
            imm = ((w >> 12 & 1) << 11 | (w >> 11 & 1) << 4 | (w >> 9 & 3) << 8
                   | (w >> 8 & 1) << 10 | (w >> 7 & 1) << 6 | (w >> 6 & 1) << 7
                   | (w >> 3 & 7) << 1 | (w >> 2 & 1) << 5)
            return int(op == 1), (rel(imm, 12),)
        if w & 3 == 1 and op in (6, 7):  # C.BEQZ / C.BNEZ
            imm = ((w >> 12 & 1) << 8 | (w >> 10 & 3) << 3 | (w >> 5 & 3) << 6
                   | (w >> 3 & 3) << 1 | (w >> 2 & 1) << 5)
            return 0, (rel(imm, 9), pc + size)
        rs = (w >> 7) & 31
        if w & 0xF07F not in (0x8002, 0x9002) or not rs:  # C.JR / C.JALR
            return None
        rd, imm = (w >> 12) & 1, 0
    base = 0 if rs == 0 else sp if rs == 2 else None
    return rd, None if base is None else ((base + imm) & 0xFFFFFFFE,)


def _edge(pc, word, size, sp, target, rd, link, label):
    _need(link == pc + size, f"{label}: fallthrough/link")
    decoded = _decode(pc, word, size, sp)
    _need(decoded is not None and decoded[0] == rd, f"{label}: opcode/rd")
    targets = decoded[1]
    _need(target & 1 == 0 and (targets is None or target in targets), f"{label}: target")
    return targets is not None


def verify(result, image):
    """Check one native or JSON Worker.result against original bytes; None means absent.

    Return an in-window summary or raise Contradiction. This is not trace replay,
    image provenance verification, or independent attestation of hook execution.
    """
    if result is None:
        return {"status": "no-observation"}
    r = result
    _need(type(r) is dict and r.keys() == RESULT, "Worker.result fields")
    _need(type(image) in (bytes, bytearray) and 0 < len(image) <= U32 + 1 - BASE,
          "original image at BASE")
    for key, expected in (("hart", 5), ("owner", OWNER), ("end", END)):
        _need(_uint(r[key], key) == expected, key)
    _need(r["registration_observed"] is False, "registration_observed sentinel")
    pc, claimed_word, sp = _triple(_list(r["caller"], "one caller", 1)[0], "caller")
    _need(pc == CALLER, "caller is not at the original link minus four")
    word, size = _word(image, pc)
    _need(word == claimed_word and size == 4, "caller word/width disagrees with image")
    checked_target = _edge(pc, word, size, sp, OWNER, 1, LINK, "caller")
    entry = _triple(_list(r["entry"], "one entry", 1)[0], "entry")
    _need(entry == (OWNER, LINK, sp), "entry PC, RA or SP contradicts the caller")

    n = _uint(r["owner_instruction_visits"], "owner_instruction_visits")
    counts, words = {}, {}
    previous = OWNER - 1
    for pair in _list(r["pc_counts"], "pc_counts"):
        addr, hits = _list(pair, "pc_counts row", 2)
        addr = _uint(addr, "owner PC", U32)
        _need(previous < addr < END and addr & 1 == 0, "pc_counts order/range/alignment")
        hits = _uint(hits, "pc_counts count", n)
        _need(hits > 0, "zero-count owner PC")
        counts[addr], words[addr], previous = hits, _word(image, addr), addr
    _need(n > 0 and sum(counts.values()) == n and counts.get(OWNER) == 1,
          "owner histogram total/entry count")
    _need(isinstance(r["owner_stream"], str) and re.fullmatch(r"[0-9a-f]{64}", r["owner_stream"]),
          "owner_stream is not a SHA-256 hexdigest")
    marks = {}

    def pin(ordinal, addr, label):
        _need(type(addr) is int and addr in counts and marks.get(ordinal, addr) == addr, label)
        marks[ordinal] = addr

    for ordinal, addr in enumerate(_list(r["first_pcs"], "first_pcs length", min(12, n)), 1):
        pin(ordinal, addr, "first_pcs disagrees with histogram")
    pin(n, r["last_owner_pc"], "last_owner_pc disagrees with prefix/histogram")

    park_visits = _uint(r["park_visits"], "park_visits")
    parks = _list(r["first_park"], "first_park presence", int(park_visits > 0))
    park_at = None
    if parks:
        park_pc, ra, park_sp, park_at, last = _list(parks[0], "first_park row", 5)
        _need(_uint(park_pc, "park PC", U32) == PARK, "first_park PC")
        _uint(ra, "park RA", U32)
        _uint(park_sp, "park SP", U32)
        _need(_uint(park_at, "first_park owner ordinal", n) > 0, "first_park before entry")
        pin(park_at, last, "first_park last-owner sample contradicts other samples")
    blocks = _uint(r["before_first_park_blocks"], "before_first_park_blocks")
    terminal = _uint(r["terminal_pc"], "terminal_pc", U32)
    returns = _list(r["original_link_visits"], "original_link_visits")
    for sample in returns:
        _need(_triple(sample, "original link visit") == (LINK, LINK, sp),
              "original link visit does not restore the original PC, RA and SP")

    outgoing = _list(r["outgoing"], "outgoing")
    issued_at, edges = Counter(), {}
    arrivals, previous, deficit = 0, 0, None
    for row in outgoing:
        _need(type(row) is dict and row.keys() == EDGE, "outgoing row fields")
        pc, w, target, rd, link, edge_sp = (
            _uint(row[k], f"outgoing {k}", U32) for k in ("pc", "word", "target", "rd", "link", "sp")
        )
        _need(pc in words and not OWNER <= target < END, "outgoing source/target extent")
        word, size = words[pc]
        _need(w == word, "outgoing word disagrees with image")
        _edge(pc, word, size, edge_sp, target, rd, link, "outgoing")
        key = (pc, target, rd)
        _need(key not in edges, "duplicate outgoing key")
        edges[key] = row
        ordinal = _uint(row["first_ordinal"], "outgoing first_ordinal", n)
        _need(ordinal > previous, "outgoing first_ordinal is not strictly increasing")
        pin(ordinal, pc, "outgoing first_ordinal contradicts other samples")
        previous = ordinal
        issued = _uint(row["issued"], "outgoing issued", counts[pc])
        arrived = _uint(row["arrivals"], "outgoing arrivals", issued)
        _need(issued > 0 and (not arrived or BASE <= target < BASE + len(image)),
              "outgoing issue count or arrival outside the block hook")
        issued_at[pc] += issued
        arrivals += arrived
        _need(issued_at[pc] <= counts[pc], "outgoing issues exceed source fetches")
        if issued != arrived:
            _need(issued - arrived == 1 and deficit is None, "more than one unconfirmed issue")
            deficit = key

    # A fetched unconditional jump with a fixed external destination always issues.
    for pc, (word, size) in words.items():
        decoded = _decode(pc, word, size, None)
        if decoded and decoded[1] and len(decoded[1]) == 1 and not OWNER <= decoded[1][0] < END:
            _need(issued_at[pc] == counts[pc], "missing issues at an observed fixed outgoing jump")

    pending = r["pending"]
    if pending is not None:
        _need(type(pending) in (tuple, list) and len(pending) == 3, "pending key shape")
        pending = tuple(_uint(v, "pending key", U32) for v in pending)
    _need(pending == deficit, "pending key disagrees with issue/arrival counts")

    # Merge only sampled ordinals, without expanding the missing part of the stream.
    ordinals = sorted(marks)
    known = defaultdict(list)
    for ordinal in ordinals:
        known[marks[ordinal]].append(ordinal)
    _need(all(len(positions) <= counts[pc] for pc, positions in known.items()),
          "sampled owner fetches exceed the histogram")

    def possible_after(pc, cut):
        positions = known.get(pc, ())
        known_after = len(positions) - bisect_right(positions, cut)
        free_after = n - cut - (len(ordinals) - bisect_right(ordinals, cut))
        return known_after + min(counts.get(pc, 0) - len(positions), free_after)

    entry_ordinals = known.get(OWNER, ())
    if park_at is not None:
        _need(entry_ordinals[0] <= park_at if entry_ordinals else bisect_right(ordinals, park_at) < park_at,
              "first park leaves no room for the already observed entry")
    if entry_ordinals:
        # Arrivals outside the counted block window: before entry, or after park
        # (new issues after park plus at most one still pending at first park).
        outside = entry_ordinals[0] - 1 + (0 if park_at is None else n - park_at + 1)
        _need(arrivals <= blocks + outside, "arrivals exceed possible observed blocks")
    for row in outgoing:
        ordinal = row["first_ordinal"]
        _need(row["issued"] <= 1 + possible_after(row["pc"], ordinal), "issues precede first_ordinal")
        max_links = possible_after(row["link"], ordinal) if row["rd"] == 1 else 0
        _uint(row["link_visits"], "outgoing link_visits exceed eligible owner fetches", max_links)
    if pending is not None:
        row = edges[pending]
        _need(row["first_ordinal"] == previous or
              (row["issued"] > 1 and possible_after(row["pc"], previous) > 0),
              "pending issue cannot be last")

    return dict(status="consistent", public_call="confirmed",
                caller_target_basis="image/recorded operands" if checked_target else "paired entry",
                owner_instruction_visits=n, outgoing_issued=sum(issued_at.values()),
                outgoing_arrivals=arrivals, pending=list(pending) if pending is not None else None,
                original_resume="observed" if returns else "no-observation", original_link_visits=len(returns),
                park="observed" if parks else "no-observation", park_visits=park_visits, terminal_pc=terminal)


def main():
    import argparse
    import json
    from pathlib import Path

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("result", type=Path, help="local Worker.result JSON (null if not supplied)")
    ap.add_argument("image", type=Path, help="supplied local original CODE, mapped at 0x84000000")
    args = ap.parse_args()
    try:
        result = json.loads(args.result.read_text(encoding="utf-8"))
        report = verify(result, None if result is None else args.image.read_bytes())
        code = 0
    except Contradiction as exc:
        report, code = dict(status="contradiction", error=str(exc)), 1
    except (OSError, ValueError, RecursionError) as exc:
        report, code = dict(status="input-error", error=str(exc)), 2
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
