"""Capture schema-v2 evidence using only the published outer_run.Runtime fixture."""
from __future__ import annotations

import argparse
import json
from importlib import import_module
from pathlib import Path
from typing import Any, TypedDict, cast

from w24_history import (
    ABI_REGS, ARITY, BODY, BODY_BYTES, DISPATCH, PARENT_END, PUBLIC, RANGES, SCHEMA,
    CallEvent, CallerEvent, DispatchEvent, Event, Layout, ReturnEvent, Role,
    StackEvent, Summary, Trace, TraceError, Transfer, verify,
)

CASES = ("one-r0", "one-r1-wrap-cross")
_BOUNDARIES = {"outer-entry", "call", "return", "outer-return"}


class ServiceObservation(TypedDict):
    code_sha256: str
    data_sha256: str
    event_count: int
    ordered_sha256: str
    final_sha256: dict[str, str]


class Observation(TypedDict):
    trace: Trace
    summary: Summary
    service: ServiceObservation


class CaseObservation(TypedDict):
    parent: Observation
    child: Observation


class CaptureReport(TypedDict):
    source: str
    pair_sha256: str
    cases: dict[str, CaseObservation]


class CaptureError(RuntimeError):
    """Missing or inconsistent evidence from the published fixture."""


def _need(ok: bool, message: str) -> None:
    if not ok:
        raise CaptureError(message)


def _observer_type(service: Any) -> type[Any]:
    # The untyped boundary here is the checkout's Runtime API, not a substitute VM.
    Runtime = service.Runtime
    caller, stack = service.ins.CALLER, service.f.STACK
    stack_end = stack + service.f.STACK_BYTES
    floor, top = service.n.STACK_FLOOR, service.f.SP

    class ObservedRuntime(Runtime):
        def __init__(self, image: bytes, integrated: bool, case: Any,
                     initial: dict[str, bytes], body_size: int) -> None:
            self.history: list[Event] = []
            self._last_step: tuple[int, int] | None = None
            super().__init__(image, integrated, case, initial, body_size)

        def _witness(self, incoming: Any) -> Transfer:
            last = self._last_step
            if incoming is None or last is None or incoming.pc != last[0]:
                raise CaptureError("transfer has no matching predecessor instruction hook")
            site, size = last
            return Transfer(pc=site, size=size, target=incoming.target, rd=incoming.rd,
                            ret=bool(incoming.ret))

        def code(self, vm: Any, pc: int, size: int, data: Any) -> None:
            incoming = self.previous
            if pc == caller:
                self.history.append(CallerEvent(kind="caller", seq=len(self.history), pc=pc,
                                                size=size, args=[self.reg(10), self.reg(11)],
                                                abi=list(self.abi())))
            super().code(vm, pc, size, data)
            # Runtime validated these actual arrivals (including x1). No new frame.
            if self.intg and pc in (DISPATCH, BODY):
                self.history.append(DispatchEvent(kind="dispatch", seq=len(self.history), pc=pc,
                                                  transfer=self._witness(incoming), ra=self.reg(1),
                                                  abi=list(self.abi())))
            self._last_step = (pc, size)

        def link_from(self, incoming: Any, target: int) -> Any:
            # Runtime calls this before executing the first instruction in the callee.
            link = super().link_from(incoming, target)
            transfer = self._witness(link)
            _need(link.fallthrough == transfer["pc"] + transfer["size"],
                  "decoded link disagrees with the observed instruction width")
            label = "outer" if target == PUBLIC else service.HELPERS[target][0]
            _need(label in ARITY, f"out-of-scope callee: {label}")
            name = cast(Role, label)
            abi = list(self.abi())
            args = [self.reg(10 + i) for i in range(ARITY[name])]
            before = None
            if name == "forward" and floor <= abi[0] <= args[4] < top:
                before = self.value(args[4], 1)
            self.history.append(CallEvent(kind="call", seq=len(self.history), pc=self.pc,
                                         transfer=transfer, ra=self.reg(1), abi=abi,
                                         name=name, args=args, band_before=before))
            return link

        def returned_from(self, incoming: Any, lo: int, hi: int,
                          entry_call: Any, saved: tuple[int, ...], label: str) -> None:
            super().returned_from(incoming, lo, hi, entry_call, saved, label)
            # Read the resumed hardware-model values, not Runtime's saved tuple.
            after = self.value(self.band_ptr, 1) if label == "forward" else None
            self.history.append(ReturnEvent(kind="return", seq=len(self.history), pc=self.pc,
                                           transfer=self._witness(incoming), ra=self.reg(1),
                                           abi=list(self.abi()), name=cast(Role, label),
                                           result=self.reg(10), band_after=after))

        def memory(self, vm: Any, op: int, address: int, width: int, value: int, data: Any) -> None:
            super().memory(vm, op, address, width, value, data)
            if self.active is None:
                return
            saved = self.active[4]
            if address < stack_end and address + width > max(stack, saved[0]):
                reading = op == service.n.UC_MEM_READ
                observed = self.value(address, width) if reading else value & ((1 << (8 * width)) - 1)
                self.history.append(StackEvent(kind="stack", seq=len(self.history), pc=self.pc,
                                              op="r" if reading else "w", address=address,
                                              width=width, value=observed, sp=self.reg(2)))

    return ObservedRuntime


def _observation(service: Any, machine: Any, layout: Layout, image: tuple[bytes, bytes],
                 fixture_row: Any, case_name: str) -> Observation:
    context = f"{case_name}/{layout}"
    _need(machine.error is None, f"{context}: Runtime did not return: {machine.error}")
    trace = Trace(schema=SCHEMA, layout=layout, stack_floor=service.n.STACK_FLOOR,
                  events=machine.history)
    try:
        checked = verify(trace)
    except TraceError as exc:
        raise CaptureError(f"{context}: {exc}") from exc
    keys = [key for key, _pc in machine.events]
    projected = tuple(key for key in keys if key[0] in _BOUNDARIES
                      or (key[0] in ("r", "w") and key[1] == "band_out"))
    _need(checked.logical == projected, f"{context}: hook history disagrees with Runtime events")
    _need([row[1] for row in projected if row[0] == "call"] == ["pop", "forward", "publish"],
          f"{context}: missing or extra helper invocation in one-packet fixture")

    measured = ServiceObservation(code_sha256=service.digest(image[0]),
                                  data_sha256=service.digest(image[1]), event_count=len(keys),
                                  ordered_sha256=service.n.hash_events(keys),
                                  final_sha256={k: service.digest(v) for k, v in machine.final.items()})
    _need(measured["event_count"] == fixture_row["event_count"]
          and measured["ordered_sha256"] == fixture_row["ordered"]
          and measured["final_sha256"] == fixture_row["state"]
          and machine.result == fixture_row["returned"], f"{context}: published SERVICE digest/result differs")
    _need(list(machine.flow) == fixture_row["entries"][layout]
          and [list(c) for c in sorted(set(machine.seen_calls))] == fixture_row["calls"][layout]
          and machine.band_ptr == fixture_row["stack_output"][layout] == checked.summary["band_pointer"],
          f"{context}: published route, call sites or band pointer differ")
    return Observation(trace=trace, summary=checked.summary, service=measured)


def actual_inputs(*, cache: str | Path | None = None) -> CaptureReport:
    """Return a JSON-serializable report, or fail; there is no synthetic fallback.

    Requires the catalogued outer_run on sys.path and its already-published local
    views. cache, if provided, is the existing export accepted by outer_pair.views.
    """
    service = import_module("outer_run")
    pair_path = service.HERE / "PAIR.json"
    pair = service.get(pair_path)
    receipt = service.get(service.HERE / "SERVICE.json")
    pair_hash = service.sha(pair_path)
    size = pair["build"]["sections"][".outer_text"]["bytes"]
    _need(pair_hash == receipt["pair"], "SERVICE.json does not describe the current PAIR.json")
    _need((service.PUBLIC, service.DISPATCH, service.BODY, service.n.RX_END, size, service.n.NONVOLATILE)
          == (PUBLIC, DISPATCH, BODY, PARENT_END, BODY_BYTES, ABI_REGS), "unexpected Runtime layout or ABI")
    for name, (entry, end) in RANGES.items():
        _need(service.HELPERS.get(entry) == (name, ARITY[name], end), "unexpected helper identity or extent")
    images = service.p.views() if cache is None else service.p.views(Path(cache))
    _need(all(service.digest(images[k][0]) == receipt[k] for k in ("parent", "child")),
          "published CODE views disagree with SERVICE.json")

    Observer = _observer_type(service)
    scenes = service.scenes()
    report = CaptureReport(source="outer_run.Runtime", pair_sha256=pair_hash, cases={})
    for name in CASES:
        case, row = scenes[name], receipt["cases"][name]
        _need(case.fixture.ring in (0, 1) and (case.fixture.ring, case.budget) == (row["ring"], row["budget"]),
              f"{name}: not the published ordinary input")
        initial = service.setup(case)
        parent = Observer(images["parent"][0], False, case, initial, size).run()
        left = _observation(service, parent, "parent", images["parent"], row, name)
        child = Observer(images["child"][0], True, case, initial, size).run()
        right = _observation(service, child, "child", images["child"], row, name)
        _need([event for event, _ in parent.events] == [event for event, _ in child.events]
              and parent.final == child.final, f"{name}: ordered effects or final bytes differ")
        report["cases"][name] = CaseObservation(parent=left, child=right)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, help="existing published export, not built by this command")
    args = parser.parse_args()
    print(json.dumps(actual_inputs(cache=args.cache), sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
