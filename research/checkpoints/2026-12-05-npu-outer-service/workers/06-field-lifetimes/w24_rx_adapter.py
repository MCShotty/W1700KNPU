"""Read-only adapter from the recorded W24 ordinary CPU fixture to RX histories.

Only the optional actual_inputs() path imports the project's outer_run. This
module does not build images, run the loader, or contact a device. All guest
locations below are coordinates supplied by outer_run's synthetic fixture.
"""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path

from rx_history import (METADATA_BYTES, SLOTS, U32, HistoryError, event, meta_field,
                        slot_field, compare_histories)
from rx_history_io import SCHEMA, parse_fixture

STRIDE = 32
# Public SERVICE.json (s8): case name, complete CPU event count and ordered hash.
RECORDED = {
    "ready": ("mixed-eight", 435, "afec688a05358657044b2e04791cba700974d5eac04dbd9f11c5598eca3c2c04"),
    "refused": ("mixed-refusal-eighth", 407, "a11dc83c408b97fc3f2411f859ccacb7a8c06a30b3a0cc5c466ad012b7ef05a0"),
    "empty": ("zero-empty", 7, "a1e99cc8c99df48c98a7fda83aa04e646d93574257bef02275114e86274a53db"),
}


@dataclass(frozen=True)
class FixtureLayout:
    """Private parser coordinates, never serialized in the event bundle."""
    rx_bases: tuple
    rx_cursors: tuple
    rx_indices: tuple
    ready_stats: tuple
    no_id_stats: tuple
    no_id_total: int
    band_indices: tuple
    pool_origin: int

    def data_offset(self, word):
        # A bijection on words for this fixture, not a lossy high-bit mask.
        return (word - self.pool_origin) & U32

    def fixed_fields(self):
        fields = {self.no_id_total: "rx.stats.no_id_total"}
        for ring in (0, 1):
            rx = f"rx[{ring}]"
            fields.update({self.rx_cursors[ring]: rx + ".software_cursor",
                           self.rx_indices[ring]: rx + ".public_index",
                           self.ready_stats[ring]: rx + ".stats.ready",
                           self.no_id_stats[ring]: rx + ".stats.no_id",
                           self.band_indices[ring]: f"band[{ring}].public_index"})
        return fields

    def field_at(self, key, width, fixed):
        if key == "band_out":
            return None  # the stack output byte is not part of the RX slot
        if type(key) is not int or type(width) is not int or width not in (1, 2, 4):
            raise HistoryError("unexpected CPU memory event shape")
        for ring, base in enumerate(self.rx_bases):
            rel = key - base
            if not -width < rel < STRIDE * SLOTS:
                continue
            index, offset = divmod(rel, STRIDE)
            if rel < 0 or offset + width > STRIDE:
                raise HistoryError("CPU memory effect crosses an RX slot boundary")
            slot = slot_field(ring, index)
            if offset < 12 and offset + width > 8:
                if (offset, width) != (8, 4):
                    raise HistoryError(f"{slot}.data_address: expected a whole 4-byte word")
                return slot + ".data_address"
            if offset == 4:
                return slot + ".status"
            if offset >= 16:
                return meta_field(slot, offset - 16)
            return f"{slot}.bytes+0x{offset:02x}"  # do not drop unexpected slot effects
        for base, field in fixed.items():
            off = key - base
            if -width < off < 4:
                if off < 0 or off + width > 4:
                    raise HistoryError(f"{field}: CPU memory effect crosses the field boundary")
                return field if off == 0 else f"{field}+0x{off:02x}"
        return None


def project(cpu_events, layout):
    """Project native_rx Machine.events, preserving width, order and helper role.

    An element of cpu_events is (event_key, observed_pc). The PC is not used.
    Unrelated memory effects, barriers and modeled instruction inputs are not
    in this projection; case_run still compares its complete event stream.
    """
    out = []
    fixed = layout.fixed_fields()
    rx = active = target = None
    ended = False
    for key, _pc in cpu_events:
        kind, *args = key
        if ended or (rx is None and kind != "outer-entry"):
            raise HistoryError("CPU event outside the ordinary outer call")
        if kind == "outer-entry":
            ring, budget = args
            if rx is not None or ring not in (0, 1):
                raise HistoryError("unexpected CPU outer entry")
            rx = f"rx[{ring}]"
            out.append(event("outer", "enter", rx, budget))
        elif kind == "outer-return":
            result, = args
            if active is not None:
                raise HistoryError("outer returned with an active helper")
            out.append(event("outer", "return", rx, result))
            ended = True
        elif kind == "call":
            name, *av = args
            if active is not None:
                raise HistoryError("unexpected nested CPU helper")
            active = name
            value = None
            if name == "pop":
                if av:
                    raise HistoryError("unexpected pop arguments in the trace")
                target = "pool.id"
            elif name == "forward":
                old_buffer, length, old_id, metadata, out_byte, _old_band = av
                ref = layout.field_at(metadata, 1, fixed)
                if out_byte != "band_out" or not ref or not ref.endswith(".metadata+0x00"):
                    raise HistoryError("forward: expected the metadata start of an RX slot")
                target = ref.split("+", 1)[0]
                value = dict(data_offset=layout.data_offset(old_buffer), length=length, old_id=old_id)
            elif name == "publish":
                band, value = av
                if band not in (0, 1):
                    raise HistoryError("unexpected publisher band in the trace")
                target = f"band[{band}].publish"
            elif name == "empty-delay":
                continue  # outside the descriptor projection
            else:
                raise HistoryError("unexpected CPU helper in an ordinary fixture")
            out.append(event(name, "call", target, value))
        elif kind == "return":
            name, *rv = args
            if name != active:
                raise HistoryError("unexpected CPU helper return")
            if name == "empty-delay":
                active = target = None
                continue
            if name == "forward":
                result, band = rv
                value = dict(result=result, band=band)
            else:
                a0, = rv
                value = a0 if name == "pop" else None  # the publisher is void
            out.append(event(name, "return", target, value))
            active = target = None
        elif kind in ("r", "w"):
            address, width, value = args
            field = layout.field_at(address, width, fixed)
            if field is not None:
                if type(value) is not int or not 0 <= value < 1 << (8 * width):
                    raise HistoryError(f"{field}: CPU memory value does not fit the width")
                if field.endswith(".data_address"):
                    value = layout.data_offset(value)
                out.append(event(active or "outer", kind, field, value, width))
        elif kind not in ("model", "barrier"):
            raise HistoryError("unrecognized CPU event kind")
    if not ended:
        raise HistoryError("no ordinary outer return in CPU events")
    return out


def _layout(f, before):
    # s1's RAM-relative pointer/counter offsets; s5 supplies the fixture's RAM
    # object, ring slots, cursor/port coordinates and initial byte images.
    ptrs = tuple(before.read(f.RAM + off) for off in (0x1f04, 0x1f18))
    pool = before.read(f.RAM + 0x2ab8)
    return FixtureLayout(tuple(f.slot(r, 0) for r in (0, 1)),
                         (f.RX_CUR, f.RX_CUR + 4), (f.RXREG, f.RXREG + 16),
                         tuple(p + 0x104 for p in ptrs), tuple(p + 0x54 for p in ptrs),
                         f.RAM + 0x46d4, tuple(f.PORT[b] + 8 for b in (0, 1)),
                         (pool & 0x3fffffff) | 0x80000000)


def _pop_schedule(reference):
    # Keep the reference helper schedule, not candidate values or rearm order.
    pops = []
    target = reads = None
    for e in reference:
        role, op, field = e["role"], e["op"], e["field"]
        if (role, op) == ("pop", "return"):
            pops.append(dict(id=e["value"]))
        elif (role, op) == ("forward", "call"):
            target, reads = field, []
        elif target and (role, op) == ("forward", "r") and field.startswith(target + "+"):
            reads.append(dict(offset=int(field.rsplit("+", 1)[1], 16), width=e["width"]))
        elif (role, op) == ("forward", "return"):
            if not pops or target is None or "forward" in pops[-1]:
                raise HistoryError("forward return without a unique preceding pop")
            pops[-1]["forward"] = dict(e["value"], reads=reads)
            target = reads = None
    return pops


def _fixture(f, before, case, layout, reference):
    s = case.fixture
    slots = []
    for i in range(min(SLOTS, s.ready + 1)):
        a = f.slot(s.ring, (s.start + i) % SLOTS)
        metadata = b"".join(before.read(a + 16 + off, 4).to_bytes(4, "little")
                            for off in range(0, METADATA_BYTES, 4))
        slots.append(dict(status=before.read(a + 4, 4),
                          data_offset=layout.data_offset(before.read(a + 8, 4)),
                          metadata=metadata.hex()))
    widths = []
    for band in (0, 1):
        got = {e["width"] for e in reference if e["role"] == "publish" and e["op"] == "w"
               and e["field"] == f"band[{band}].public_index"}
        if len(got) > 1:
            raise HistoryError("recorded publisher uses multiple widths for one band")
        widths.append(next(iter(got), None))
    return dict(ring=s.ring, start=before.read(layout.rx_cursors[s.ring], 4),
                budget=case.budget, slots=slots, pops=_pop_schedule(reference),
                stats=dict(ready=before.read(layout.ready_stats[s.ring], 4),
                           no_id=before.read(layout.no_id_stats[s.ring], 4),
                           no_id_total=before.read(layout.no_id_total, 4)),
                band_cursors=[before.read(a, 2) for a in f.BAND_CUR],
                band_masks=[f.BAND_MASK[b] for b in (0, 1)], band_widths=widths)


def actual_inputs(cache=None):
    """Return JSON-compatible inputs for three *real recorded* W23/W24 replays.

    Requires the trusted W24 outer_run module and its already-present checked
    local views. With cache=None, p.views uses its own existing default. No
    receipt-only substitute or synthetic fallback is returned on failure.
    """
    try:
        import outer_run as runner
    except ImportError:
        raise HistoryError("optional replay requires the local W24 outer_run and its dependencies") from None
    p, f = runner.p, runner.f
    try:
        pair_path = p.HERE / "PAIR.json"
        pair = p.get(pair_path)
        service = p.get(p.HERE / "SERVICE.json")
        pair_hash = p.sha(pair_path)
        images = p.views() if cache is None else p.views(Path(cache))
    except (OSError, ValueError):
        raise HistoryError("could not read the existing checked local pair and service receipts") from None
    if service["pair"] != pair_hash or any(
            p.digest(images[side][0]) != service[side] for side in ("parent", "child")):
        raise HistoryError("SERVICE.json does not describe these checked local views")
    if service["physical"] is not False or service["modeled_callees"] != []:
        raise HistoryError("expected the ordinary offline CPU service receipt")

    cases = {}
    body_size = pair["build"]["sections"][".outer_text"]["bytes"]
    scenes = runner.scenes()
    for label, (name, event_count, ordered) in RECORDED.items():
        case, receipt = scenes[name], service["cases"][name]
        if (receipt["event_count"], receipt["ordered"]) != (event_count, ordered):
            raise HistoryError(f"{name}: recorded CPU event pin differs")
        captured = []

        def capture(parent, child, observed_case, _left):
            if observed_case is not case:
                raise HistoryError("unexpected scene at CPU event hook")
            captured.append((tuple(parent.events), tuple(child.events)))

        try:
            measured = runner.case_run(images, case, name in f.SCENES, body_size, extra=capture)
        except Exception:
            # The project's raw diagnostics can include guest coordinates.
            raise HistoryError(f"{name}: fixed CPU replay did not pass outer_run.case_run") from None
        if len(captured) != 1 or json.dumps(measured, sort_keys=True) != json.dumps(receipt, sort_keys=True):
            raise HistoryError(f"{name}: replay receipt differs from SERVICE.json")
        raw_left, raw_right = captured[0]
        for side, raw in (("parent", raw_left), ("child", raw_right)):
            if len(raw) != event_count or runner.n.hash_events([key for key, _ in raw]) != ordered:
                raise HistoryError(f"{name}: {side} CPU events differ from the recorded witness")

        # Initial bytes come from case_run's deterministic setup. The two
        # histories come separately from their own observed CPU event streams.
        before = f.Fixture(runner.setup(case))
        layout = _layout(f, before)
        try:
            reference = project(raw_left, layout)
            candidate = project(raw_right, layout)
            fixture = _fixture(f, before, case, layout, reference)
            compare_histories(parse_fixture(fixture), reference, candidate)
        except HistoryError as exc:
            raise HistoryError(f"{name}: {exc}") from None
        fields = ("ring", "budget", "ready", "free", "accepted", "refused", "returned",
                  "software_cursor", "publications", "event_count", "ordered")
        summary = {k: receipt[k] for k in fields}
        summary["scene"] = name
        cases[label] = dict(fixture=fixture, reference=reference, candidate=candidate, receipt=summary)
    return dict(schema=SCHEMA, source=dict(kind="outer_run fixed local CPU replay", pair_sha256=pair_hash),
                cases=cases)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, help="already-present local outer_pair.views directory")
    args = parser.parse_args(argv)
    try:
        data = actual_inputs(args.cache)
    except HistoryError as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    print(json.dumps(data, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
