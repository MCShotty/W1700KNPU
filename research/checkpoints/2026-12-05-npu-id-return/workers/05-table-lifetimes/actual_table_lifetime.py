"""Optional adapter for the checked local W25 CPU runner; no host imports at import time."""

from dataclasses import replace
from types import MappingProxyType
from unittest.mock import patch

from w25_state import Fixture, Layout, Ownership, Run, StateError, check


_ROLES = ("parent", "child")


def _need(condition, message):
    if not condition:
        raise StateError(message)


def _owned_fixture(runner, scene, ticket):
    resident, held = scene.tokens()
    old = scene.producer
    occupied = {(scene.consumer + i) % scene.limit for i in range(len(resident))}
    _need(ticket in held and ticket not in resident and old not in occupied,
          "ownership: local fixture must hold the ticket and reserve the producer slot")
    raw = ticket | (0xA5C30000 if scene.decorated else 0)
    layout = Layout(runner.LIMIT, runner.TAB, runner.PROD, runner.CONS,
                    runner.COUNT, runner.PTR)
    return Fixture(layout, raw, Ownership(ticket, old, "cpu",
                   "typed CPU fixture: held-ticket ledger and producer outside resident slots"))


def _capture(runner, pair, code, seed, scene, raw, *, child, size):
    # The existing runner starts a fresh CPU at its normal caller and enforces its guards.
    # Add only observers to its actual VM. Do not change registers/memory, inputs, or stops.
    seed = MappingProxyType(dict(seed))
    watched = (runner.RAM, runner.TABLE)
    bounds = []
    writes = []

    def on_code(vm, pc, _size, _data):
        if pc in (pair.SITE, pair.EPILOGUE):
            snapshot = MappingProxyType({a: bytes(vm.mem_read(a, len(seed[a]))) for a in watched})
            bounds.append((pc, snapshot))

    def on_write(_vm, _kind, addr, width, value, _data):
        if bounds and bounds[-1][0] == pair.SITE:
            # Mask at the hook's actual width, including for same-value stores.
            writes.append(("w", addr, width, value & ((1 << (8 * width)) - 1)))

    make_vm = runner.Uc

    def observed_vm(*args, **kwargs):
        vm = make_vm(*args, **kwargs)
        vm.hook_add(runner.UC_HOOK_CODE, on_code)
        vm.hook_add(runner.UC_HOOK_MEM_WRITE, on_write)
        return vm

    with patch.object(runner, "Uc", observed_vm):
        result = runner.execute(code, seed, scene, "put", raw, child, size)
    _need(result["halt"] is None and result["ret"] == 0, "expected a completed normal put")
    _need(tuple(pc for pc, _ in bounds) == (pair.SITE, pair.EPILOGUE),
          "expected one ordered bookkeeping window")
    before, after = (snapshot for _, snapshot in bounds)
    _need(before == {a: seed[a] for a in watched}, "captured entry differs from the fixture seed")
    return Run(before, after, tuple(writes))


def _store_summary(runner, capture, old):
    at = runner.TABLE_AT + 2 * old - runner.TABLE
    before = capture.before[runner.TABLE][at:at + 2]
    after = capture.after[runner.TABLE][at:at + 2]
    return dict(stores=len(capture.writes), id_store_bytes=capture.writes[0][2],
                id_changed_bytes=sum(a != b for a, b in zip(before, after)))


def actual_inputs():
    """Check the local, loader-verified pair and return a compact JSON-ready report.

    Call serially in the verified offline host sandbox. Imports are deferred so
    baseline tests do not need the host runner or any of its dependencies.
    """
    import return_pair as pair
    import return_run as runner

    receipt = pair.HERE / "PAIR.json"
    pin = pair.sha(receipt)
    size = pair.get(receipt)["build"]["sections"][".return_text"]["bytes"]
    views = pair.views()

    def identity(images):
        return tuple(pair.digest(blob) for role in _ROLES for blob in images[role])

    pinned = identity(views)
    fixed = runner.single_cases()
    cases = [(name, fixed[name], fixed[name].tokens()[1][0])
             for name in ("h0:empty", "h0:middle", "h0:wrap")]
    # The fixture fills unused slots with 0x5a5a. In the larger, otherwise
    # ordinary pool, 0x005a is a held ID: only the high byte should change.
    cases.append(("h0:one-byte", replace(fixed["h0:empty"], limit=128, decorated=True), 0x5A))
    rows = {}
    for name, scene, ticket in cases:
        fixture = _owned_fixture(runner, scene, ticket)
        captures = {}
        for role in _ROLES:
            code, data = views[role]
            seed = runner.fixture(scene, data)
            captures[role] = _capture(runner, pair, code, seed, scene, fixture.raw_id,
                                      child=role == "child", size=size)
        parent, child = (captures[role] for role in _ROLES)
        check(fixture, parent, child)
        state = runner.Memory(child.after)
        old = fixture.ownership.reserved_slot
        row = dict(old_slot=old, next_producer=state.read(runner.PROD, 2),
                   consumer=state.read(runner.CONS, 2), canaries_retained=True,
                   stats_after=state.read(runner.STATS + 0x4C, 4) if scene.stats else None,
                   parent=_store_summary(runner, parent, old), child=_store_summary(runner, child, old))
        if name == "h0:one-byte":
            _need(all(row[role]["id_changed_bytes"] == 1 for role in _ROLES),
                  "expected exactly one changed byte in each observed ID halfword")
        rows[name] = row
    _need(identity(views) == pinned == identity(pair.views()) and pair.sha(receipt) == pin,
          "checked publication identity changed")
    return dict(pair=pin, inputs_unchanged=True, runs=2 * len(rows), cases=rows,
                scope="Isolated ordinary CPU bookkeeping only; no device behavior observed.")
