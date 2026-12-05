"""Read-only oracle for the six W28 RV32 cuts (s1-s3). PCs are pre-instruction."""

import argparse
import json
from pathlib import Path
from string import hexdigits
import struct
import sys


MASK = 0xFFFFFFFF
MAX_INPUT = 64 * 1024
RA, SP, GP, TP, S0, A0, A1, A2, A3, A4, A5 = 1, 2, 3, 4, 8, 10, 11, 12, 13, 14, 15
ABI_HELD = (SP, GP, TP, S0, 9, *range(18, 28))
REGS = "zero ra sp gp tp t0 t1 t2 s0 s1 a0 a1 a2 a3 a4 a5 a6 a7 s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 t3 t4 t5 t6".split()
JOINS = {
    "stand": (0x84004CCC, 0x84004D0C),
    "boot": (0x84004E78, 0x84004EC6),
    "small_ptr": (0x84004ECA, 0x84004ECE),
    "small_clear": (0x84004EE4, 0x84004EEC),
    "regular_ptr": (0x84004EEE, 0x84004EF2),
    "finish": (0x84004F34, 0x84004F44),
}
GETTER = 0x84005200


def _pair(name):
    site, join = JOINS[name]
    return ((name + ".site", site), (name + ".join", join))


STAND_POINTS = _pair("stand")
COLD_POINTS = (
    ("entry", 0x84004E76), *_pair("boot"), ("getter_small", GETTER),
    *_pair("small_ptr"), *_pair("small_clear"), ("getter_regular", GETTER),
    *_pair("regular_ptr"), ("getter_finish", GETTER), ("last_result", 0x84004F2C),
    *_pair("finish"), ("ret", 0x84004F48),
)


class ContractError(ValueError):
    """Malformed observation or a native-contract mismatch."""


def _need(ok, message):
    if not ok:
        raise ContractError(message)


def _word(value):
    return type(value) is int and 0 <= value <= MASK


def _gprs(regs, label):
    _need(isinstance(regs, (tuple, list)) and len(regs) == 32 and all(map(_word, regs)),
          f"{label}: expected 32 unsigned RV32 GPRs in x0..x31 order")
    _need(regs[0] == 0, f"{label}: x0/zero is not zero")
    _need(regs[SP] % 16 == 0, f"{label}: x2/sp is not 16-byte aligned")
    return tuple(regs)


def _edit(regs, changes):
    out = list(regs)
    for i, value in changes.items():
        out[i] = value
    return tuple(out)


def _diff(expect, got, lanes=range(32)):
    return tuple(f"x{i}/{REGS[i]} expected 0x{expect[i]:08x}, got 0x{got[i]:08x}"
                 for i in lanes if got[i] != expect[i])


def _match(label, expect, got, lanes=range(32)):
    diffs = _diff(expect, got, lanes)
    _need(not diffs, f"{label}: " + "; ".join(diffs))


def _at(pc, lo=0, hi=0xBA8FD):
    # Sign-extending the shifted immediate is equivalent modulo 2**32.
    return (pc + (hi << 12) + lo) & MASK


_STAND_CELLS = tuple(_at(pc, lo) for pc, lo in (
    (0x84004CCC, -0x130), (0x84004CD6, -0x12E),
    (0x84004CE6, -0x12E), (0x84004CF6, -0x132),
))
_STAND_WRITES = tuple((addr + off, 4, value) for addr, count in
                      zip(_STAND_CELLS, (28, 29, 19, 20))
                      for off, value in ((0, count), (4, 0)))
_BOOT_WRITES = tuple((_at(pc, lo), 4, value) for pc, lo, value in (
    (0x84004E78, -0x2DC, 28), (0x84004E80, -0x2E0, 0),
    (0x84004E8A, -0x2E2, 29), (0x84004E92, -0x2E6, 0),
    (0x84004E9C, -0x2E4, 19), (0x84004EA4, -0x2E8, 0),
    (0x84004EB4, -0x2F0, 20), (0x84004EBE, -0x2F6, 0),
))
_SITE_FIXED = {
    "boot": {A5: 0x1C},                  # preceding c.li at 4e76
    "small_clear": {A0: 0x12, A5: _at(0x84004EE0)},
    "finish": {A5: _at(0x84004F30)},
}


def native_effect(name, gpr, slots=None):
    """Return (join GPRs, join slots, ordered data stores) for one native slice.

    Slots, if cold, are (word at frame_sp+8, word at frame_sp+12), even
    before allocation. Data stores are (address, width, value) predictions,
    not measurements; they exclude the native RA spill.
    """
    _need(isinstance(name, str) and name in JOINS, f"unknown join {name!r}")
    label = name + ".site"
    r = _gprs(gpr, label)
    if name == "stand":
        _need(slots is None, f"{label}: no native frame")
    else:
        _need(isinstance(slots, (tuple, list)) and len(slots) == 2 and all(map(_word, slots)),
              f"{label}: expected both cold frame slot words")
        slots = tuple(slots)
    fixed = _SITE_FIXED.get(name, {})
    _match(label, _edit(r, fixed), r, fixed)
    changes = {}
    if name == "stand":
        changes = {A1: 28, A2: 29, A3: 19, A4: 20, A5: _STAND_CELLS[-1]}
        writes = _STAND_WRITES
    elif name == "boot":
        _need(r[SP] >= 16, f"{label}: native frame would wrap")
        changes = {SP: r[SP] - 16, A0: 0x8A, A4: _at(0x84004EB4), A5: _at(0x84004EBE)}
        slots = (slots[0], r[RA])  # 4ebc saves ra; 4ec6 has not saved s0 yet
        writes = _BOOT_WRITES
    elif name in ("small_ptr", "regular_ptr"):
        off = 0x7E0 if name == "small_ptr" else 0x7DC
        writes = (((r[GP] + off) & MASK, 4, r[A0]),)
    elif name == "small_clear":
        writes = (((r[A5] - 0x33C) & MASK, 2, 0), ((r[GP] + 0x7D8) & MASK, 2, 0))
    else:  # finish: the original a5 at the site is still used by the first store
        changes = {A5: _at(0x84004F38)}
        writes = (((r[A5] - 0x370) & MASK, 4, r[A0]), (_at(0x84004F38, -0x384), 2, 0),
                  ((r[GP] + 0x7EC) & MASK, 2, 0))
    return _edit(r, changes), slots, writes


def pre_ret_abi_diffs(kind, entry_gpr, ret_gpr):
    """Weaker public contract at the native ret, not proof of caller resumption."""
    _need(kind in ("stand", "cold"), "public entry kind must be stand or cold")
    entry = _gprs(entry_gpr, kind + ".entry ABI")
    ret = _gprs(ret_gpr, kind + ".ret ABI")
    # ra is the required target link for this ret, NOT a callee-saved register.
    lanes = (RA, *ABI_HELD)
    return (_diff(_edit(entry, {A0: 0}), ret, (*lanes, A0)) if kind == "cold"
            else _diff(entry, ret, lanes))


def _fields(obj, fields, label):
    _need(isinstance(obj, dict) and obj.keys() == fields,
          f"{label}: expected fields {', '.join(sorted(fields))}")


def _sample(row, label, pc, slot_addr=None):
    fields = {"pc", "gpr"} if slot_addr is None else {"pc", "gpr", "frame"}
    _fields(row, fields, label)
    _need(_word(row["pc"]) and row["pc"] == pc, f"{label}: expected pre-PC 0x{pc:08x}")
    r = _gprs(row["gpr"], label)
    if slot_addr is None:
        return r, None
    frame = row["frame"]
    _fields(frame, {"addr", "le"}, label + ".frame")
    _need(_word(frame["addr"]) and frame["addr"] == slot_addr,
          f"{label}: frame bytes must start at 0x{slot_addr:08x} (native frame sp+8)")
    text = frame["le"]
    _need(type(text) is str and len(text) == 16 and all(c in hexdigits for c in text),
          f"{label}: expected eight contiguous frame bytes as hex")
    return r, struct.unpack("<II", bytes.fromhex(text))


def _frame_match(label, want, got):
    if want != got:
        raise ContractError(f"{label}: native slots (+8 s0, +12 ra) expected {want!r}, got {got!r}")


def _checked(doc):
    _fields(doc, {"stand", "cold"}, "trace")
    for kind, points in (("stand", STAND_POINTS), ("cold", COLD_POINTS)):
        _need(type(doc[kind]) is list and len(doc[kind]) == len(points),
              f"{kind}: expected exactly {len(points)} ordered snapshots")
    samples = {label: _sample(row, label, pc)
               for (label, pc), row in zip(STAND_POINTS, doc["stand"])}
    cold = doc["cold"]
    samples["entry"] = _sample(cold[0], *COLD_POINTS[0])
    caller = samples["entry"][0]
    _need(caller[SP] >= 16, "entry: native frame would wrap")
    frame_sp = caller[SP] - 16
    for (label, pc), row in zip(COLD_POINTS[1:], cold[1:]):
        samples[label] = _sample(row, label, pc, None if label == "ret" else frame_sp + 8)

    for name in JOINS:
        before, old_slots = samples[name + ".site"]
        after, new_slots = samples[name + ".join"]
        expect, slots, _ = native_effect(name, before, old_slots)
        _match(name + ".join", expect, after)
        _frame_match(name + ".join", slots, new_slots)

    def regs(label):
        return samples[label][0]

    _match("boot.site", _edit(caller, {A5: 28}), regs("boot.site"))
    saved = (caller[S0], caller[RA])
    # At first getter entry 4ec6 has executed; c.jal at 4ec8 changes only ra.
    _match("getter_small", _edit(regs("boot.join"), {RA: 0x84004EC8 + 2}), regs("getter_small"))
    _match("getter_regular", _edit(regs("small_clear.join"), {RA: 0x84004EEC + 2}),
           regs("getter_regular"))
    in_frame = _edit(caller, {SP: frame_sp})
    resident = _edit(in_frame, {S0: _at(0x84004F02, 0x79A, 0xBA8FF)})
    for label, _ in COLD_POINTS[3:-1]:  # from first getter until finish.join, inclusive
        _frame_match(label, saved, samples[label][1])
        base = resident if label in ("getter_finish", "last_result") else in_frame
        _match(label + " cold ABI", base, regs(label), ABI_HELD)
    _match("getter_finish", _edit(resident, {RA: 0x84004F2A + 2, A0: 0x1D}),
           regs("getter_finish"), (RA, A0))

    # No call semantics guessed: last_result is the observed return at 4f2c.
    # The two c.lwsp and the AUIPC are the only changes on the way to finish.site.
    s0_word, ra_word = samples["last_result"][1]
    _match("finish.site", _edit(regs("last_result"), {RA: ra_word, S0: s0_word, A5: _at(0x84004F30)}),
           regs("finish.site"))
    finish = regs("finish.join")
    _match("ret", _edit(finish, {A0: 0, SP: finish[SP] + 16}), regs("ret"))
    for kind, entry, ret in (("stand", regs("stand.site"), regs("stand.join")),
                             ("cold", caller, regs("ret"))):
        diffs = pre_ret_abi_diffs(kind, entry, ret)
        _need(not diffs, kind + " pre-ret ABI: " + "; ".join(diffs))
    return samples


def check_trace(doc, parent=None):
    """Check one stand and one cold observation stream, optionally paired to a parent.

    With no parent, equality is to the native slice on the observed inputs.
    A supplied parent must be a like-for-like observation of the same PCs.
    """
    observed = _checked(doc)
    if parent is not None:
        original = _checked(parent)
        for label, (gpr, _) in observed.items():
            _match("parent vs candidate " + label, original[label][0], gpr)
    return {"strict_gpr_joins": list(JOINS), "native_frame_slots": True,
            "pre_ret_abi": {"stand": True, "cold": True}, "paired_parent": parent is not None}


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        _need(key not in obj, f"duplicate JSON field {key!r}")
        obj[key] = value
    return obj


def _load(path):
    _need(path.is_file(), "expected a local regular snapshot JSON file")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT + 1)
    _need(len(data) <= MAX_INPUT, "snapshot JSON exceeds 64 KiB")
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path, help="local ordered snapshot JSON, not firmware")
    parser.add_argument("--parent", type=Path, help="optional matched parent snapshot JSON")
    args = parser.parse_args(argv)
    try:
        doc = _load(args.trace)
        # Do not treat a supplied JSON null as absence of a parent.
        parent = _load(args.parent) if args.parent is not None else None
        if args.parent is not None:
            _need(parent is not None, "parent trace cannot be null")
        report = check_trace(doc, parent)
    except (OSError, ValueError, RecursionError) as exc:
        print(f"joins: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
