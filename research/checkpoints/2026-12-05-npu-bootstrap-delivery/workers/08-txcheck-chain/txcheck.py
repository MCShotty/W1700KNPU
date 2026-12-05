"""Check a trusted offline observation of the original, ordinary TXcheck path.

This verifies a trace projection, not a message, firmware image, or log output.
See README.md for the observation contract and the limits on tail-log evidence.
"""

import argparse
import json


class TraceError(ValueError):
    """The observation is incomplete or inconsistent with the selected profile."""


SCHEMA = "txcheck-native/v1"
WRAPPER, WRAPPER_RET = 0x8400FB84, 0x8400FBB2
DIAG, PRE_CALL, PRE_LINK = 0x840048F4, 0x8400FBA0, 0x8400FBA4
SETTER, SET_CALL, SET_LINK = 0x8400E30E, 0x8400FBA6, 0x8400FBAA
FORMAT_PC, NAME_PC, LINE = 0x8401D244, 0x8401D0B4, 0xBE
FORMAT, NAME = "%s:%d !!!!! \n", "wifi_mail_set_wait_tx_buf_check_addr"
STORE, STORE_INSN, CELL = 0x8400E320, 0x38F72023, 0x3E90469C
FIRST_READ, WAIT, RECHECK = 0x84004F0A, 0x8400420A, 0x84004F16

MASK = 0xFFFFFFFF
RA, SP, S0, A0, A1, A2, A4, A5 = 1, 2, 8, 10, 11, 12, 14, 15
PRESERVED = (SP, 3, 4, S0, 9, *range(18, 28))

# Fixed PCs where the catalogue establishes them, plus event-specific fields.
_LAYOUT = {
    "wrapper-entry": (WRAPPER, "x"),
    "prelog-call": (PRE_CALL, "x insn frame format name"),
    "prelog-entry": (DIAG, "x"),
    "prelog-return": (PRE_LINK, "x insn addr width value"),
    "setter-call": (SET_CALL, "x insn"),
    "setter-entry": (SETTER, "x"),
    "setter-store": (STORE, "x insn addr width before value"),
    "tail-jump": (None, "x insn"),
    "tail-entry": (DIAG, "x"),
    "setter-return": (SET_LINK, "x insn frame"),
    "wrapper-ret": (WRAPPER_RET, "x insn"),
    "caller-resume": (None, "x"),
    "builder-zero": (FIRST_READ, "addr width value"),
    "native-wait": (WAIT, "argument"),
    "builder-recheck": (RECHECK, "addr width value"),
}
_BASE = {"kind", "seq", "ctx", "step", "pc"}
_TAIL = ("tail-jump", "tail-entry")
_HEAD = ("wrapper-entry", "prelog-call", "prelog-entry", "prelog-return",
         "setter-call", "setter-entry", "setter-store")
_EXIT = ("setter-return", "wrapper-ret", "caller-resume")
_BUILDER = ("builder-zero", "native-wait", "builder-recheck")


def _require(condition, problem):
    if not condition:
        raise TraceError(problem)


def _uint(value, maximum=MASK):
    return type(value) is int and 0 <= value <= maximum


def _parse(trace):
    _require(type(trace) is dict and set(trace) == {"schema", "events"},
             "expected an object with schema and events")
    _require(trace["schema"] == SCHEMA and type(trace["events"]) is list,
             "not a txcheck-native/v1 event list")
    events, steps = {}, {}
    last_seq = -1
    for event in trace["events"]:
        _require(type(event) is dict, "each event must be an object")
        kind = event.get("kind")
        _require(type(kind) is str and kind in _LAYOUT, "unknown event kind")
        _require(kind not in events, f"{kind}: duplicate observation")
        pc, fields = _LAYOUT[kind]
        extra = set(fields.split())
        _require(set(event) == _BASE | extra, f"{kind}: incorrect fields")
        seq, ctx, step = (event[key] for key in ("seq", "ctx", "step"))
        _require(all(_uint(n, (1 << 64) - 1) for n in (seq, ctx, step)),
                 f"{kind}: invalid sequence, context, or step")
        _require(seq > last_seq, f"{kind}: sequence did not advance")
        _require(step > steps.get(ctx, -1), f"{kind}: context step did not advance")
        last_seq, steps[ctx] = seq, step
        site = event["pc"]
        _require(_uint(site) and site != 0 and site % 2 == 0 and (pc is None or site == pc),
                 f"{kind}: incorrect PC")
        for key in extra & {"insn", "addr", "width", "value", "before", "argument"}:
            _require(_uint(event[key]), f"{kind}: {key} is not a u32")
        if "width" in extra:
            _require(event["width"] == 4, f"{kind}: expected a word access")
        for key, size in (("x", 32), ("frame", 2)):
            if key in extra:
                words = event[key]
                _require(type(words) is list and len(words) == size and all(map(_uint, words)),
                         f"{kind}: invalid {key} sample")
        if "x" in extra:
            _require(event["x"][0] == 0, f"{kind}: x0 is not zero")
        events[kind] = event
    return events


def _changed(x, updates):
    result = x.copy()
    for index, value in updates.items():
        result[index] = value
    return result


def _preserved(before, after):
    return all(before[i] == after[i] for i in PRESERVED)


def _signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _no_link_target(event):
    """Check an observed unconditional no-link edge, not an assumed tail PC."""
    w, pc, x = (event[key] for key in ("insn", "pc", "x"))
    if (w & 0xFFF) == 0x06F:  # JAL x0
        imm = ((w >> 31) << 20) | (w & 0xFF000)
        imm |= ((w >> 20) & 1) << 11 | ((w >> 21) & 0x3FF) << 1
        return (pc + _signed(imm, 21)) & MASK
    if (w & 0x7FFF) == 0x0067:  # JALR x0, rs1, imm
        return (x[(w >> 15) & 31] + _signed(w >> 20, 12)) & (MASK - 1)
    if w <= 0xFFFF:
        rs1 = (w >> 7) & 31
        if (w & 0xF07F) == 0x8002 and rs1:  # C.JR
            return x[rs1] & (MASK - 1)
        if (w & 0xE003) == 0xA001:  # C.J
            imm = ((w & 0x1000) >> 1) | ((w & 0x0800) >> 7)
            imm |= ((w & 0x0600) >> 1) | ((w & 0x0100) << 2)
            imm |= ((w & 0x0080) >> 1) | ((w & 0x0040) << 1)
            imm |= ((w & 0x0038) >> 2) | ((w & 0x0004) << 3)
            return (pc + _signed(imm, 12)) & MASK
    raise TraceError("tail-jump: not an unconditional no-link jump")


def verify(trace, *, require_tail=True):
    """Check one nominal observation. Missing formatter evidence is not failure."""
    e = _parse(trace)
    missing = (set(_LAYOUT) - set(_TAIL)) - set(e)
    _require(not missing, "missing observations: " + ", ".join(sorted(missing)))
    tails = set(_TAIL) & set(e)
    _require(not tails or len(tails) == 2, "incomplete tail observation")
    _require(not require_tail or tails, "no observed diagnostic tail edge")
    wrapper = _HEAD + (_TAIL if tails else ()) + _EXIT
    for lane in (wrapper, _BUILDER):
        _require(len({e[k]["ctx"] for k in lane}) == 1, "mixed execution contexts")
    for chain in (wrapper, ("builder-zero", "setter-store", "native-wait", "builder-recheck")):
        for before, after in zip(chain, chain[1:]):
            _require(e[before]["seq"] < e[after]["seq"], f"{before} must precede {after}")

    def gap(before, after, count):
        _require(e[after]["step"] - e[before]["step"] == count,
                 f"{before} to {after}: incorrect instruction distance")

    def x(kind):
        return e[kind]["x"]

    entry = x("wrapper-entry")
    caller, snapshot, sp = entry[RA], entry[A0], entry[SP]
    _require(caller != 0 and caller % 2 == 0 and not WRAPPER <= caller < WRAPPER + 48,
             "wrapper-entry: invalid incoming caller link")
    _require(0 < snapshot <= MASK - 8 and snapshot % 4 == 0 and sp >= 16 and sp % 4 == 0,
             "wrapper-entry: invalid nominal snapshot or stack observation")
    frame = [entry[S0], caller]
    pre = e["prelog-call"]
    gap("wrapper-entry", "prelog-call", 9)
    _require(pre["insn"] == 0xD55F40EF, "prelog-call: not the original direct JAL")
    _require(pre["x"] == _changed(entry, {SP: sp - 16, S0: snapshot,
                                          A0: FORMAT_PC, A1: NAME_PC, A2: LINE}),
             "prelog-call: incorrect pre-JAL frame/register state")
    _require(pre["frame"] == frame, "prelog-call: incorrect saved s0/ra")
    _require((pre["format"], pre["name"]) == (FORMAT, NAME),
             "prelog-call: incorrect original diagnostic strings")
    gap("prelog-call", "prelog-entry", 1)
    _require(x("prelog-entry") == _changed(pre["x"], {RA: PRE_LINK}),
             "prelog-entry: incorrect direct-call register state")

    ret = e["prelog-return"]
    _require(ret["x"][RA] == PRE_LINK and _preserved(x("prelog-entry"), ret["x"]),
             "prelog-return: incorrect link or preserved registers")
    _require(ret["insn"] == 0x4408 and ret["addr"] == snapshot + 8,
             "prelog-return: not the original word load at snapshot+8")
    gap("prelog-return", "setter-call", 1)
    call = e["setter-call"]
    _require(call["insn"] == 0xF68FE0EF, "setter-call: not the original direct JAL")
    _require(call["x"] == _changed(ret["x"], {A0: ret["value"]}),
             "setter-call: pre-JAL state does not follow the word load")
    gap("setter-call", "setter-entry", 1)
    _require(x("setter-entry") == _changed(call["x"], {RA: SET_LINK}),
             "setter-entry: incorrect direct-call register state")

    store = e["setter-store"]
    _require(store["insn"] == STORE_INSN, "setter-store: not the linked SW instruction")
    # s3: 0x38f72023 decodes to sw a5,0x380(a4).
    _require(store["addr"] == CELL == ((store["x"][A4] + 0x380) & MASK),
             "setter-store: effective address does not match the watched cell")
    _require(store["before"] == 0 and store["value"] == store["x"][A5] != 0,
             "setter-store: expected observed zero-to-a5 word write")
    _require(e["builder-zero"]["addr"] == CELL and e["builder-zero"]["value"] == 0,
             "builder-zero: expected observed zero in the same cell")
    _require(e["native-wait"]["argument"] == 100, "native-wait: incorrect argument")
    _require(e["builder-recheck"]["addr"] == CELL and e["builder-recheck"]["value"] == store["value"],
             "builder-recheck: observed word does not match the setter store")

    if tails:
        tail = e["tail-jump"]
        site = tail["pc"]
        _require(not (WRAPPER <= site < WRAPPER + 48 or STORE <= site < STORE + 4 or site == DIAG),
                 "tail-jump: overlaps known wrapper, store, or diagnostic entry")
        _require(_no_link_target(tail) == DIAG, "tail-jump: not an edge to the known diagnostic")
        _require(tail["x"][RA] == SET_LINK and _preserved(x("setter-entry"), tail["x"]),
                 "tail-jump: did not carry the setter's original continuation/frame")
        gap("tail-jump", "tail-entry", 1)
        _require(x("tail-entry") == tail["x"], "tail-entry: no-link jump changed registers")

    ret = e["setter-return"]
    _require(ret["x"][RA] == SET_LINK and _preserved(x("setter-entry"), ret["x"]),
             "setter-return: incorrect link or preserved registers")
    _require(ret["insn"] == 0x40B2 and ret["frame"] == frame,
             "setter-return: incorrect restore instruction or saved frame")
    gap("setter-return", "wrapper-ret", 4)
    _require(e["wrapper-ret"]["insn"] == 0x8082 and
             x("wrapper-ret") == _changed(ret["x"], {RA: caller, S0: entry[S0], SP: sp, A0: 1}),
             "wrapper-ret: incorrect epilogue or return state")
    gap("wrapper-ret", "caller-resume", 1)
    _require(e["caller-resume"]["pc"] == caller and x("caller-resume") == x("wrapper-ret"),
             "caller-resume: did not arrive at the sampled incoming link with the return state")

    return {"pre_diagnostic_entry": "observed",
            "tail_diagnostic_entry": "observed-no-link" if tails else "not-established",
            "formatter_execution": "not-established",
            "builder_recheck": "matches-store", "caller_return": "observed"}


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        _require(key not in obj, "duplicate JSON key")
        obj[key] = value
    return obj


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", help="local observation JSON")
    parser.add_argument("--core-only", action="store_true",
                        help="permit absent tail evidence; verify it if supplied")
    args = parser.parse_args(argv)
    try:
        with open(args.trace, encoding="utf-8") as stream:
            result = verify(json.load(stream, object_pairs_hook=_unique_object),
                            require_tail=not args.core_only)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"txcheck: {exc}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
