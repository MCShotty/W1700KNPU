"""Check the 26 paired W25 instruction-entry captures in the offline sandbox."""

from collections import Counter

from w25_prefix import (Action, DESCRIPTOR, Fixture, PrefixError, PUBLIC_ENTRY,
                        Sample, TOTAL_ADDR, verify_prefix)

_ACQUIRE, _ACQUIRE_RETURN, _RELEASE = 0x840064B4, 0x84004BAA, 0x8400651C
_STATUS_LOAD, _RELEASE_STORE = 0x840064F4, 0x84006554
_SEM = 0x1EC03000
_LINK_MARKS = ("public", "acquire", "acquire-return", "release", "caller")
_NEXT = {"status": None, "table": "table_store", "count": "counter",
         "cursor": "cursor_store", "stat": "stats", "release": "tail_release_store",
         "caller": None}


def _need(ok, message):
    if not ok:
        raise PrefixError(message)


def _read(regions, address, width):
    for base, buf in regions.items():
        off = address - base
        if 0 <= off and off + width <= len(buf):
            return int.from_bytes(buf[off:off + width], "little")
    raise PrefixError(f"missing snapshot cell at {address:#x}")


def _check_capture(f, ports, stage, recorded_pc, trace):
    """Check one side of compare(); no runner state is available to this function."""
    halt, pcs = trace["halt"], trace["pcs"]
    boundary = {"status": _STATUS_LOAD, "release": _RELEASE_STORE, "caller": f.return_pc}
    _need(halt == recorded_pc == boundary.get(stage, recorded_pc)
          and halt not in pcs and trace["ret"] is None, "not a stop before the requested instruction")
    _need(trace["events"] == [d[1:] for d in trace["detail"]], "inconsistent event and PC logs")

    # These marks come from the runner's checked transfers, not from PCs alone.
    marks = [(name, pc, ra, a0) for name, pc, ra, _, a0 in trace["marks"] if name in _LINK_MARKS]
    want = [("public", PUBLIC_ENTRY, f.return_pc, f.a0),
            ("acquire", _ACQUIRE, _ACQUIRE_RETURN, DESCRIPTOR)]
    if stage != "status":
        want.append(("acquire-return", _ACQUIRE_RETURN, _ACQUIRE_RETURN, 0))
    if stage in ("release", "caller"):
        want.append(("release", _RELEASE, f.return_pc, DESCRIPTOR))
    if stage == "caller":
        want.append(("caller", f.return_pc, f.return_pc, 0))
    _need(marks == want, "missing or invalid public/helper/caller transfer")

    end = len(pcs)
    positions = {pc: i for i, pc in enumerate(pcs)}
    marked = [positions.get(pc, end) for name, pc, _, _ in marks if name != "caller"]
    _need(marked == sorted(set(marked)) and end not in marked, "transfer marks outside the executed path")
    enter, acquired = positions[_ACQUIRE], positions.get(_ACQUIRE_RETURN, end)
    tail = positions.get(_RELEASE, end)
    _, entry_pc, link, _ = marks[0]
    records = [Action("caller_entry", (entry_pc, link, f.hart))]
    cells = {f.table + 2*f.cursor: ("table_store", 2), TOTAL_ADDR: ("counter", 4),
             f.gp + 0x7EC: ("cursor_store", 2)}
    if f.stats_ctx:
        cells[f.stats_ctx + 0x4C] = ("stats", 4)

    request, status, release = ports
    hart_word = f.hart << 8
    steps = iter(enumerate(pcs))
    for pc, mode, address, width, value in trace["detail"]:
        # Each observed non-stack memory access here is a single load or store.
        idx = next((i for i, executed in steps if executed == pc), None)
        _need(idx is not None, "memory event outside the ordered executed PCs")
        if address == request:
            _need(enter <= idx < acquired and _ACQUIRE <= pc < _RELEASE
                  and (mode, width, value) == ("w", 4, hart_word | 0x40), "bad acquire request")
            records.append(Action("acquire_request", (DESCRIPTOR,)))
        elif address == status or pc == _STATUS_LOAD:
            _need(enter < idx < acquired and pc == _STATUS_LOAD
                  and (mode, address, width) == ("r", status, 4), "bad status load")
            # Decode only the ordinary word used by this fixture (s7:79–82,95–96).
            reported = (value >> 8) & 0xFF
            records.append(Action("status_retired", (reported, value == (0x10000 | (reported << 8)))))
        elif address == release or pc == _RELEASE_STORE:
            _need(tail < idx and pc == _RELEASE_STORE
                  and (mode, address, width, value) == ("w", release, 4, hart_word), "bad tail release store")
            records.append(Action("tail_release_store", (DESCRIPTOR,)))
        elif mode == "w":
            _need(acquired < idx < tail and address in cells, "unexpected non-stack write")
            records.append(Action(cells[address][0], (address, width, value)))
        else:
            _need(mode == "r" and not _SEM <= address < _SEM + 0x1000, "unexpected semaphore access")

    if halt == _STATUS_LOAD:
        records.append(Action("status_pending"))
    if marks[-1][0] == "caller":
        records.append(Action("caller_return", (marks[-1][1],)))
    for address, (_, width) in cells.items():
        records.append(Sample(address, width, _read(trace["after"], address, width)))
    prefix = verify_prefix(f, records)
    _need(prefix.next_label == _NEXT[stage] and prefix.stopped_at_status == (stage == "status")
          and prefix.returned == (stage == "caller"), f"wrong semantic boundary for {stage}")
    return prefix


def actual_inputs():
    """Return compact JSON-serializable counts, or fail on missing/different inputs."""
    # Import the sandbox runner only on explicit use, never in baseline tests.
    import return_pair as pair
    import return_run as run

    pair_path = pair.HERE / "PAIR.json"
    receipt = pair.get(pair.HERE / "PREFIX.json")
    _need(receipt["pair"] == pair.sha(pair_path), "prefix receipt does not name this pair")
    images = pair.views()
    size = pair.get(pair_path)["build"]["sections"][".return_text"]["bytes"]
    seen, cuts, checks = set(), Counter(), Counter()
    for hart in (0, 7):
        for stats in (False, True):
            case = run.Fixture(16, 11, 3, stats, hart, hart, 29, 19, 17, 22)
            before = run.fixture(case, images["parent"][1])
            _need(before == run.fixture(case, images["child"][1]), "different initial fixture")
            raw = case.tokens()[1][0]
            read = run.Memory(before).read
            cursor, table, ctx = read(run.PROD, 2), read(run.TAB, 4), read(run.PTR, 4)
            f = Fixture(hart, run.CALLER + 8, raw, run.GP, table, read(run.LIMIT, 4),
                        cursor, read(table + 2*cursor, 2), read(TOTAL_ADDR, 4),
                        ctx, read(ctx + 0x4C, 4) if ctx else None)
            ports = run.ports(hart, read(DESCRIPTOR, 4), True)
            same_release = read(ports[2], 4) == hart << 8
            for stage in _NEXT:
                if stage == "stat" and not stats:
                    continue
                name = f"h{hart}:{int(stats)}:{stage}"
                row = receipt["cases"][name]
                captures = run.compare(images, case, raw, size, stop=stage, before=before)
                for side, trace in zip(("parent", "child"), captures):
                    try:
                        prefix = _check_capture(f, ports, stage, row[f"{side}_pc"], trace)
                        # The receipt anchors the cuts and exact raw sequence only;
                        # none of its summarized labels are passed to verify_prefix.
                        _need(run.sha_events(trace["events"]) == row["ordered"], "different ordered event receipt")
                    except PrefixError as exc:
                        raise PrefixError(f"{name}/{side}: {exc}") from exc
                    checks["image_prefixes"] += 1
                    checks["status_stops_without_read"] += int(prefix.stopped_at_status)
                    checks["pre_release_stops_without_store"] += int(prefix.next_label == "tail_release_store")
                    checks["caller_continuations"] += int(prefix.returned)
                    checks["same_value_release_stores"] += int(prefix.returned and same_release)
                seen.add(name)
                cuts[stage] += 1
    _need(len(seen) == 26 and seen == set(receipt["cases"]), "incomplete prefix matrix")
    return {"paired_prefixes": len(seen), "cuts": dict(cuts), **checks,
            "physical": False, "engine_retirement_observed": False}
