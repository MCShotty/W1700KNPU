"""Strict fixture JSON parser and offline differential for rx-history-inputs-v1."""
import argparse
import json
from pathlib import Path

from rx_history import (METADATA_BYTES, NO_ID, SLOTS, U32, DataSlot, Fixture, Handoff,
                        HistoryError, PopReply, compare_histories, expected_history)

SCHEMA = "rx-history-inputs-v1"


def _object(raw, required, where, optional=()):
    if type(raw) is not dict:
        raise HistoryError(f"{where}: expected an object")
    missing = set(required) - raw.keys()
    extra = raw.keys() - set(required) - set(optional)
    if missing or extra:
        raise HistoryError(f"{where}: missing {sorted(missing)}, extra {sorted(extra)}")
    return raw


def _int(value, lo, hi, where):
    if type(value) is not int or not lo <= value <= hi:
        raise HistoryError(f"{where}: expected an integer in [{lo}, {hi}]")
    return value


def _array(raw, lo, hi, where):
    if type(raw) is not list or not lo <= len(raw) <= hi:
        raise HistoryError(f"{where}: expected a list with {lo} to {hi} entries")
    return raw


def _words(raw, keys, where):
    obj = _object(raw, keys, where)
    return tuple(_int(obj[k], 0, U32, f"{where}.{k}") for k in keys)


def _slot(raw, where):
    obj = _object(raw, ("status", "data_offset", "metadata"), where)
    text = obj["metadata"]
    if (type(text) is not str or len(text) != 2 * METADATA_BYTES
            or any(c not in "0123456789abcdefABCDEF" for c in text)):
        raise HistoryError(f"{where}.metadata: expected exactly {METADATA_BYTES} bytes in hex")
    return DataSlot(_int(obj["status"], 0, U32, where + ".status"),
                    _int(obj["data_offset"], 0, U32, where + ".data_offset"), bytes.fromhex(text))


def _forward(raw, where):
    obj = _object(raw, ("band", "result", "reads"), where)
    reads = []
    for i, item in enumerate(_array(obj["reads"], 1, 128, where + ".reads (metadata read schedule)")):
        field = f"{where}.reads[{i}] metadata read"
        r = _object(item, ("offset", "width"), field)
        offset = _int(r["offset"], 0, METADATA_BYTES - 1, field + " offset")
        width = r["width"]
        if type(width) is not int or width not in (1, 2, 4):
            raise HistoryError(f"{field} width: expected 1, 2 or 4")
        if offset + width > METADATA_BYTES:
            raise HistoryError(f"{field}: offset + width exceeds the metadata object")
        reads.append((offset, width))
    return Handoff(_int(obj["band"], 0, 1, where + ".band"),
                   _int(obj["result"], 0, NO_ID - 1, where + ".result"), tuple(reads))


def _pop(raw, where):
    obj = _object(raw, ("id",), where, ("forward",))
    id_ = _int(obj["id"], 0, U32, where + ".id")
    if id_ == NO_ID:
        if obj.get("forward") is not None:
            raise HistoryError(f"{where}.forward: no-ID pop cannot hand off")
        return PopReply(id_, None)
    _int(id_, 0, 0xffff, where + ".id")
    if "forward" not in obj:
        raise HistoryError(f"{where}.forward: missing successful handoff schedule")
    return PopReply(id_, _forward(obj["forward"], where + ".forward"))


def parse_fixture(raw):
    """Decode one explicit fixture and reject incomplete or unbounded schedules."""
    obj = _object(raw, ("ring", "start", "budget", "slots", "stats", "pops", "band_cursors"),
                  "case", ("band_masks", "band_widths"))
    ring = _int(obj["ring"], 0, 1, "case.ring")
    start = _int(obj["start"], 0, SLOTS - 1, "case.start")
    budget = _int(obj["budget"], 0, U32, "case.budget")
    slots = tuple(_slot(x, f"case.slots[{i}]")
                  for i, x in enumerate(_array(obj["slots"], 1, SLOTS, "case.slots")))
    ready, no_id, total = _words(obj["stats"], ("ready", "no_id", "no_id_total"), "case.stats")
    pops = tuple(_pop(x, f"case.pops[{i}]")
                 for i, x in enumerate(_array(obj["pops"], 0, SLOTS, "case.pops")))
    masks = tuple(_int(x, 1, 0xffff, f"case.band_masks[{i}]")
                  for i, x in enumerate(_array(obj.get("band_masks", [511, 1023]), 2, 2,
                                               "case.band_masks")))
    if any(m & (m + 1) for m in masks):
        raise HistoryError("case.band_masks: expected contiguous low-bit masks")
    cursors = tuple(_int(x, 0, masks[i], f"case.band_cursors[{i}]")
                    for i, x in enumerate(_array(obj["band_cursors"], 2, 2, "case.band_cursors")))
    widths = tuple(_array(obj.get("band_widths", [4, 4]), 2, 2, "case.band_widths"))
    for i, w in enumerate(widths):
        if w is not None and (type(w) is not int or w not in (2, 4)):
            raise HistoryError(f"case.band_widths[{i}]: expected 2, 4 or null (unused band)")
    case = Fixture(ring, start, budget, slots, ready, no_id, total, pops, cursors, masks, widths)
    expected_history(case)  # Validate that a concrete stop and all consumed replies exist.
    return case


def check_inputs(raw):
    """Check a JSON bundle; optional provenance and receipt are informational here."""
    _object(raw, ("schema", "cases"), "bundle", ("source",))
    if raw["schema"] != SCHEMA or type(raw["cases"]) is not dict or not raw["cases"]:
        raise HistoryError(f"bundle: expected schema {SCHEMA!r} with nonempty cases")
    counts = {}
    for name, row in raw["cases"].items():
        try:
            _object(row, ("fixture", "reference", "candidate"), "input", ("receipt",))
            compare_histories(parse_fixture(row["fixture"]), row["reference"], row["candidate"])
        except HistoryError as exc:
            raise HistoryError(f"cases[{name!r}]: {exc}") from None
        counts[name] = len(row["reference"])
    return counts


def actual_inputs(cache=None):
    """Return JSON-compatible W23/W24 inputs; the recorder is loaded lazily."""
    from w24_rx_adapter import actual_inputs as capture
    return capture(cache=cache)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="local JSON event bundle")
    args = parser.parse_args(argv)
    try:
        counts = check_inputs(json.loads(args.input.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print(json.dumps({"matched_event_counts": counts}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
