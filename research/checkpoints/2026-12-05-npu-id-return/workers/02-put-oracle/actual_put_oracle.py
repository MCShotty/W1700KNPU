"""Apply the typed W25 oracle to fresh, published ordinary-put guest records."""

from dataclasses import dataclass
from hashlib import sha256
import json
from typing import Any

from w25_put import (Access, Call, ENTRY, Fixture, FixtureError, Ledger, Region,
                     Snapshot, Trace, TraceMismatch, predict, validate_trace)

# Fixed return_run publication layout (s7), not inferred from observed accesses.
_SEM, _RAM, _TABLE_PAGE = 0x1EC03000, 0x3E900000, 0x46240000
_SIZES = {_SEM: 0x1000, _RAM: 0x5000, _TABLE_PAGE: 0x1000}
_GP, _TABLE, _LINK = 0x3E9013A8, 0x46240080, 0x46510008
_LIMIT, _TAB, _PROD, _CONS = 0x3E900BC0, 0x3E901B84, 0x3E901B94, 0x3E901BB4
_TOTAL, _DESCRIPTOR, _PTR, _STATS = 0x3E901BB0, 0x3E901BC4, 0x3E901F08, 0x3E904000
_PAIR_SHA = "489d2a2dc81a4ba9b5540b029065e9f574048cacafb78834e49ee2148afb854d"


def _require(ok: bool, message: str) -> None:
    if not ok:
        raise TraceMismatch(message)


def _book_image(pages: dict[int, bytes], *, initial: bool) -> Snapshot:
    if set(pages) != set(_SIZES) or any(type(pages[a]) is not bytes or len(pages[a]) != n
                                       for a, n in _SIZES.items()):
        error = FixtureError if initial else TraceMismatch
        raise error("expected complete SRAM, guarded table and modeled port pages")
    # The port page belongs to the enclosing calls and is checked separately.
    return Snapshot(tuple(Region(a, pages[a]) for a in (_RAM, _TABLE_PAGE)))


def _peek(image: Snapshot, address: int, width: int) -> int:
    region = image.covering(address, width)
    start = address - region.base
    return int.from_bytes(region.data[start:start + width], "little")


def _owned_fixture(pages: dict[int, bytes], raw: int, *, slots: int, consumer: int,
                   resident: tuple[int, ...], owned: frozenset[int]) -> Fixture:
    """Attach the external, closed CPU-only catalogue ledger, not an SRAM inference."""
    if (type(slots) is not int or not 2 <= slots <= 256 or
            type(consumer) is not int or not 0 <= consumer < slots or
            type(resident) is not tuple or type(owned) is not frozenset or
            not resident or not owned or any(type(i) is not int for i in (*resident, *owned))):
        raise FixtureError("explicit resident order and nonempty CPU-owned set required")
    ids = set(resident)
    if len(ids) != len(resident) or ids & owned or (ids | owned) != set(range(slots)):
        raise FixtureError("resident and CPU-owned IDs must partition the fixture's ID domain")
    live = tuple((consumer + i) % slots for i in range(len(resident)))
    before = _book_image(pages, initial=True)
    fields = ((_LIMIT, 4, slots), (_TAB, 4, _TABLE), (_CONS, 2, consumer),
              (_PROD, 2, (consumer + len(resident)) % slots))
    if (any(_peek(before, a, n) != value for a, n, value in fields) or
            tuple(_peek(before, _TABLE + 2 * i, 2) for i in live) != resident):
        raise FixtureError("catalogue resident order/space disagrees with initialized SRAM/table")
    f = Fixture(before, _GP, raw, _LINK, slots, slots, Ledger(owned, frozenset(live)))
    predict(f)  # reject ownership, backing or availability errors before any invocation
    return f


@dataclass(frozen=True)
class _Frame:
    acquire: tuple[Access, ...]
    release: tuple[Access, ...]
    port_after: bytes


def _frame(f: Fixture, port_before: bytes, hart: int, selector: int,
           ports: tuple[int, int, int]) -> _Frame:
    """Check the existing ordinary status; predict passive page bytes for comparison only."""
    req, status, rel = ports
    if (type(hart) is not int or not 0 <= hart < 8 or len(set(ports)) != 3 or
            any(a % 4 or not _SEM <= a <= _SEM + len(port_before) - 4 for a in ports) or
            _peek(f.before, _DESCRIPTOR, 4) != selector):
        raise FixtureError("unexpected ordinary put descriptor or modeled port location")
    identity = hart << 8
    completed = 0x10000 | identity
    off = status - _SEM
    if int.from_bytes(port_before[off:off + 4], "little") != completed:
        raise FixtureError("the existing fixture must have normal matching status before entry")
    desc = Access("r", _DESCRIPTOR, 4, selector)
    request = Access("w", req, 4, identity | 0x40)
    release = Access("w", rel, 4, identity)
    page = bytearray(port_before)
    for e in (request, release):
        off = e.addr - _SEM
        page[off:off + 4] = e.value.to_bytes(4, "little")
    return _Frame((desc, request, Access("r", status, 4, completed)), (desc, release), bytes(page))


def _audit(f: Fixture, guest: dict[str, Any], frame: _Frame) -> Trace:
    """Project every non-stack access by guest phase, never by data address."""
    _require(guest["halt"] is None and guest["ret"] == 0 and guest["identities"] == 2,
             "not an ordinary completed caller return")
    names = ("public", "acquire", "acquire-return", "release", "caller")
    marks = [m for m in guest["marks"] if m[0] in names]
    _require(tuple(m[0] for m in marks) == names, "missing, duplicate or misordered public boundaries")
    (_, public, pub_ra, _, arg), (_, acquire, link, _, desc), (_, begin, begin_ra, _, rc), \
        (_, release, caller_ra, _, rel_desc), (_, caller, resumed_ra, _, returned) = marks
    pcs = guest["pcs"]
    _require((public, pub_ra, arg) == (ENTRY, f.caller_link, f.a0) and
             (begin, begin_ra, rc) == (link, link, 0) and
             caller == caller_ra == resumed_ra and caller not in pcs and returned == 0,
             "inconsistent public argument, completed acquire or caller boundary")
    edges = (public, acquire, begin, release)
    _require(all(pcs.count(pc) == 1 for pc in edges), "ambiguous instruction entry boundary")
    order = [pcs.index(pc) for pc in edges]
    _require(order == sorted(set(order)), "instruction entry boundaries out of order")
    _, a, b, c = order
    phases = (set(pcs[a:b]), set(pcs[b:c]), set(pcs[c:]))
    detail = guest["detail"]
    _require([d[1:] for d in detail] == guest["events"], "per-PC data records disagree with event stream")
    groups: list[list[Access]] = [[], [], []]
    previous = 0
    for pc, op, address, width, value in detail:
        where = [i for i, phase in enumerate(phases) if pc in phase]
        _require(len(where) == 1 and where[0] >= previous, "data access outside its unique ordered phase")
        _require(type(op) is str and all(type(v) is int for v in (address, width, value)),
                 "noninteger or untyped data record")
        previous = where[0]
        groups[previous].append(Access(op, address, width, value))
    _require(tuple(groups[0]) == frame.acquire and tuple(groups[2]) == frame.release,
             "unexpected accesses in the enclosing native calls")
    trace = Trace(f.before, (Call(acquire, desc, link), *groups[1], Call(release, rel_desc, caller_ra)),
                  _book_image(guest["after"], initial=False))
    validate_trace(f, trace)
    _require(guest["after"][_SEM] == frame.port_after, "modeled port page bytes differ")
    return trace


def actual_inputs() -> dict[str, object]:
    """Audit both loader-published images on the fixed 24 public put fixtures.

    Optional host-sandbox entry point. The baseline import needs no runner or
    published images. Missing or mismatched actual inputs fail, not fall back.
    """
    import return_pair as pair
    import return_run as run

    pair_bytes = (pair.HERE / "PAIR.json").read_bytes()
    _require(sha256(pair_bytes).hexdigest() == _PAIR_SHA, "different W25 PAIR.json publication")
    publication = json.loads(pair_bytes)
    build = publication["build"]
    _require(sha256((pair.W24 / "PAIR.json").read_bytes()).hexdigest() == build["parent"],
             "different parent loader receipt")
    receipt = json.loads((pair.HERE / "RETURN.json").read_bytes())
    _require(receipt["pair"] == _PAIR_SHA and receipt["physical"] is False and
             receipt["engine_retirement_observed"] is False and receipt["modeled_callees"] == [],
             "RETURN.json is not the ordinary offline receipt for this publication")
    images = pair.views()  # verifies published CODE and initialized DATA, not raw DATA
    for role, key in (("parent", "parent_code"), ("child", "code")):
        _require(sha256(images[role][0]).hexdigest() == build[key] == receipt[role],
                 f"{role}: CODE and receipts do not bind to the same publication")
    size = build["sections"][".return_text"]["bytes"]
    cases, rows = run.single_cases(), receipt["cases"]
    _require(len(cases) == 24 and set(cases) == set(rows), "expected the 24 published paired cases")
    body_accesses = stats_cases = wraps = decorated = total_wraps = stat_wraps = 0
    for name, case in sorted(cases.items()):
        resident, held = case.tokens()  # external to captured memory; includes the extra resident
        if len(resident) != case.available + 1 or not held:
            raise FixtureError(f"{name}: no explicit catalogue ownership/space witness")
        raw = held[0] | (0xA5C30000 if case.decorated else 0)
        row = rows[name]
        _require(row["fixture"] == vars(case) and row["raw"] == raw, f"{name}: different receipt input")
        before = run.fixture(case, images["parent"][1])
        if before != run.fixture(case, images["child"][1]):
            raise FixtureError(f"{name}: initial pages differ between loader images")
        f = _owned_fixture(before, raw, slots=case.limit, consumer=case.consumer,
                           resident=tuple(resident), owned=frozenset(held))
        if (_peek(f.before, _TOTAL, 4), _peek(f.before, _PTR, 4), _peek(f.before, _STATS + 0x4C, 4)) != (
                case.total, _STATS if case.stats else 0, case.stat):
            raise FixtureError(f"{name}: seeds do not match the ordinary catalogue case")
        frame = _frame(f, before[_SEM], case.put_hart, case.put_slot,
                       run.ports(case.put_hart, case.put_slot, True))
        pair_results = []
        for role in ("parent", "child"):
            guest = run.execute(images[role][0], before, case, "put", raw, role == "child", size, stop=None)
            try:
                trace = _audit(f, guest, frame)
            except TraceMismatch as exc:
                raise TraceMismatch(f"{name}/{role}: {exc}") from exc
            _require(run.brief(guest) == row[role], f"{name}/{role}: captured record differs from RETURN.json")
            body_accesses += len(trace.events) - 2
            pair_results.append((guest["events"], guest["after"]))
        _require(pair_results[0] == pair_results[1], f"{name}: paired data histories differ")
        decorated += bool(raw >> 16)
        wraps += _peek(trace.after, _PROD, 2) == 0
        stats_cases += case.stats
        total_wraps += _peek(trace.after, _TOTAL, 4) == 0
        stat_wraps += case.stats and _peek(trace.after, _STATS + 0x4C, 4) == 0
    return dict(pair_sha256=_PAIR_SHA, paired_cases=len(cases), guest_runs=2 * len(cases),
                body_accesses=body_accesses, stats_present_cases=stats_cases, equality_wrap_cases=wraps,
                decorated_cases=decorated, total_word_wrap_cases=total_wraps, stat_word_wrap_cases=stat_wraps,
                final_bytes_per_run=sum(_SIZES.values()), physical=False,
                checks=["loader and return receipt binding", "ordered typed effects and full guarded data images",
                        "native call records and complete modeled port page"],
                limits=["ownership is the isolated catalogue ledger, not inferred from SRAM",
                        "modeled fixture status and hart identity are not physical arbitration or DMA retirement"])
