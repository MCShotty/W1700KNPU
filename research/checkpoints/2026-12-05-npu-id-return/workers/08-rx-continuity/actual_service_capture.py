"""Capture both ordinary-public service replays from the checked local loader views."""

import argparse
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from importlib import import_module
import json
from pathlib import Path

import w25_service_compare as compare_service

# Exact checkpoint PAIR.json pin, recorded independently in RETURN/CHAIN/REFERENCE.
W25_PAIR = "489d2a2dc81a4ba9b5540b029065e9f574048cacafb78834e49ee2148afb854d"
# v1 receipt projection. Runtime continues to check its own full ABI snapshot.
ABI_REGS = (2, 8, 9, *range(18, 28))  # sp, s0..s11


class CaptureError(RuntimeError):
    """Missing, inconsistent or out-of-scope runtime evidence."""


def _need(ok, reason):
    if not ok:
        raise CaptureError(reason)


def _sha(raw):
    return sha256(raw).hexdigest()


def _encode(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _bind_views(views, expected):
    """Measure the immutable CODE and initialized DATA, not the raw build DATA."""
    identities = {}
    for side in ("parent", "child"):
        pair = views.get(side)
        _need(type(pair) is tuple and len(pair) == 2 and all(type(x) is bytes and x for x in pair),
              f"{side}: missing checked CODE/initialized DATA view")
        identity = dict(code=_sha(pair[0]), runtime_data=_sha(pair[1]))
        for field, value in identity.items():
            _need(value == expected[side][field], f"{side}: checked {field} view does not match its loader trial")
        identities[side] = identity
    _need(identities["parent"]["code"] != identities["child"]["code"], "W24-to-itself replay")
    return identities


def _bind_layout(service, views, w24_build):
    c = compare_service
    _need((service.PUBLIC, service.DISPATCH, service.BODY) == c.ENTRIES, "changed service entry tuple")
    _need({role: (pc, end) for pc, (role, _, end) in service.HELPERS.items()} == c.HELPERS,
          "changed Runtime helper extents")
    _need(service.f.HART == c.HEADER["modeled_instruction_inputs"]["mhartid"], "changed ordinary fixture hart")
    sections = w24_build["sections"]
    for name, pc, size in ((".outer_entry", c.PUBLIC, 4), (".outer_dispatch", c.DISPATCH, c.BODY - c.DISPATCH),
                           (".outer_text", c.BODY, c.BODY_END - c.BODY)):
        sec = sections[name]
        off = pc - service.BASE
        _need((sec["pc"], sec["bytes"]) == (pc, size) and off >= 0, f"wrong {name} extent")
        for side in ("parent", "child"):
            code = views[side][0]
            _need(off + size <= len(code) and _sha(code[off:off + size]) == sec["sha256"],
                  f"{side}: unchanged service section {name} does not match W24")
    return sections[".outer_text"]["bytes"]


def _observer_type(service):
    """Use Runtime's guarded hooks. Observe only entries, real transfers and returns."""
    c = compare_service
    caller = service.ins.CALLER
    continuation = caller + 8

    class Observer(service.Runtime):
        def __init__(self, code, case, initial, body_size):
            self.bound_code = code
            self.start_pc = None
            self._capture_last_hook = None
            self._caller_frame = None
            self._outer = None
            self._helper = None
            self.arguments = None
            self.helpers = []
            self.selector_edges = []
            self.words = {}
            self.probe_visits = self.put_entry_hits = 0
            # Both W24 direct and W25 child already contain the integrated service.
            super().__init__(code, True, case, initial, body_size)

        def _frame(self):
            return [self.reg(i) for i in ABI_REGS]

        def _bind_word(self, pc, size):
            if caller <= pc < continuation:
                source, off = self.caller, pc - caller
            else:
                source, off = self.bound_code, pc - service.BASE
            _need(size in (2, 4) and 0 <= off <= len(source) - size, f"unbound instruction at {pc:#x}")
            observed = bytes(self.vm.mem_read(pc, size))
            _need(observed == source[off:off + size], f"mapped instruction differs at {pc:#x}")
            self.words[pc, size] = int.from_bytes(observed, "little")

        def _predecessor(self, incoming, target):
            last = self._capture_last_hook
            _need(last is not None and incoming is not None and incoming.pc == last[0]
                  and incoming.target == target, f"no actual predecessor transfer to {target:#x}")
            pc, size = last
            self._bind_word(pc, size)
            return pc, size

        def code(self, vm, pc, size, data):
            self.probe_visits += 1
            if pc == c.PUT:
                self.put_entry_hits += 1
                # Abort at entry, before running any of the out-of-scope put path.
                vm.emu_stop()
                raise CaptureError("observed native put entry in the ordinary service fixture")
            if self.start_pc is None:
                _need(pc == caller and size == 4, "did not start at the ordinary two-word caller")
                self.start_pc, self._caller_frame = pc, self._frame()
            incoming = self.previous
            super().code(vm, pc, size, data)
            if pc in c.ENTRIES or pc in service.HELPERS or caller <= pc < continuation:
                self._bind_word(pc, size)
            if pc in (c.DISPATCH, c.BODY):
                site, _ = self._predecessor(incoming, pc)
                self.selector_edges.append([site, pc, incoming.rd, self.reg(1)])
            self._capture_last_hook = (pc, size)

        def link_from(self, incoming, target):
            # Runtime validates the taken link/ra before the callee's first instruction.
            link = super().link_from(incoming, target)
            pc, size = self._predecessor(link, target)
            ra, frame = self.reg(1), self._frame()
            _need(size == 4 and link.rd == 1 and pc + size == link.fallthrough == ra,
                  "observed call did not link to its fallthrough")
            role = "outer" if target == c.PUBLIC else service.HELPERS[target][0]
            record = dict(call=[role, pc, target, link.fallthrough], call_rd=link.rd, entry_ra=ra, before=frame)
            if role == "outer":
                _need(self._outer is None and ra == continuation and frame == self._caller_frame,
                      "wrong ordinary caller link or entry frame")
                self.arguments = self.reg(10), self.reg(11)
                self._outer = record
            else:
                _need(self._helper is None, "unexpected nested helper")
                self._helper = record
            return link

        def returned_from(self, incoming, lo, hi, entry_call, saved, label):
            super().returned_from(incoming, lo, hi, entry_call, saved, label)
            pc, size = self._predecessor(incoming, self.pc)
            record = self._outer if label == "outer" else self._helper
            _need(record is not None and "leave" not in record and
                  record["call"] == [label, entry_call.pc, entry_call.target, self.pc] and
                  incoming.ret and incoming.rd == 0 and lo <= pc and pc + size <= hi,
                  "no matching real return to the saved caller link")
            resumed = self._frame()  # read live registers, not the saved tuple
            _need(resumed == record["before"], f"{label}: caller frame was not restored")
            record.update(leave=[pc, size, self.pc, incoming.rd], after=resumed)
            if label != "outer":
                self.helpers.append(record)  # Runtime prohibits nesting, so this preserves entry order
                self._helper = None

        def receipt_trace(self):
            last = self._capture_last_hook
            _need(not self.error and last is not None and last[0] == continuation
                  and self.result is not None and self.caller_steps == 2 and not self.csr_resume
                  and self.active is None and self._helper is None and self._outer is not None
                  and "leave" in self._outer, f"Runtime did not complete its checked public return: {self.error}")
            # The continuation is seen by the hook, but is not executed/profiled.
            _need(self.put_entry_hits == 0 and self.probe_visits == 1 + sum(self.profile.values()),
                  "entry probes did not cover the complete checked path")
            return dict(all_instructions_checked=True, put_entry_hits=self.put_entry_hits, start_pc=self.start_pc,
                        selector_edges=self.selector_edges, outer=self._outer, helpers=self.helpers,
                        delay_values=list(self.delay_stores))

    return Observer


@dataclass
class _Observation:
    row: dict
    events: list
    initial: dict
    final: dict
    words: dict
    probe_visits: int


def _observe(service, Observer, code, identity, case, size, legacy):
    f, s = service.f, case.fixture
    initial = service.setup(case)
    m = Observer(code, case, initial, size).run()
    trace = m.receipt_trace()
    _need(m.arguments == (s.ring, case.budget), "public call arguments do not match the fixture")
    events = [event for event, _pc in m.events]
    calls = [tuple(rec["call"]) for rec in trace["helpers"]]
    roles = [link[0] for link in calls]
    _need(calls == m.seen_calls and all([e[1] for e in events if e[0] == tag] == roles for tag in ("call", "return")),
          "observed call/return history disagrees with ordered Runtime events")
    if legacy:
        stores, final = f.oracle(s, initial)
        _need([e for e in events if e[0] not in ("r", "barrier")] == stores and m.final == final,
              "different from the independent complete store/whole-memory oracle")

    ring, budget = m.arguments
    before, after = f.Fixture(initial), f.Fixture(m.final)
    rx_cur = f.RX_CUR + 4 * ring
    band_start = [before.read(addr, 2) for addr in f.BAND_CUR]
    fixture = dict(rx_start=before.read(rx_cur), band=s.band, pattern=list(case.pattern),
                   diag_flag=before.read(f.RAM + 0x4640), pool_capacity=f.CAPACITY,
                   pool_before=before.read(f.POOL_NEXT, 2), pool_after=after.read(f.POOL_NEXT, 2))
    _need(fixture["rx_start"] == s.start and fixture["diag_flag"] == case.diag_flag and
          fixture["pool_before"] == f.FIRST_FREE and band_start[s.band] == s.band_start,
          "prepared memory does not match the ordinary fixture inputs")
    ports = {f.RXREG, f.RXREG + 16, f.PORT[0] + 8, f.PORT[1] + 8}
    counts = Counter(roles)
    row = dict(image=identity, fixture=fixture, trace=trace,
               ring=ring, budget=budget, ready=s.ready, free=s.free,
               accepted=counts["forward"], refused=counts["pop"] - counts["forward"], returned=m.result,
               band_start=band_start, band_end=[after.read(addr, 2) for addr in f.BAND_CUR],
               publications=[list(args) for args in m.submitted],
               indices=[[e[1], e[3]] for e in events if e[0] == "w" and e[1] in ports],
               software_cursor=after.read(rx_cur), ordered=service.n.hash_events(events), event_count=len(events),
               state={name: _sha(buf) for name, buf in m.final.items()},
               entries=list(m.flow), stack_output=m.band_ptr,
               profile={role: {str(width): m.profile[role, width] for width in (2, 4)}
                        for role in sorted({role for role, _width in m.profile})},
               empty_delay_stores=len(m.delay_stores), independent_complete_store_oracle=legacy)
    return _Observation(row, events, initial, m.final, m.words, m.probe_visits)


def _match(name, w24, w25):
    _need(w24.initial == w25.initial, f"{name}: replay fixture bytes differ")
    _need(w24.events == w25.events, f"{name}: ordered external effects differ")
    _need(w24.final == w25.final, f"{name}: whole fixture memory differs")
    _need(w24.words == w25.words, f"{name}: observed caller, callee or transfer words differ")
    for key, value in w24.row.items():
        if key != "image":
            compare_service._eq(w25.row[key], value, f"{name}.replay.{key}")


def _capture(cache):
    c = compare_service
    # Optional host dependencies are imported only for actual capture. No build/run
    # entry points other than the published ordinary Runtime are invoked.
    pair_module = import_module("return_pair")
    service = import_module("outer_run")
    w25_pair = (Path(pair_module.HERE) / "PAIR.json").read_bytes()
    w24_pair = (Path(service.HERE) / "PAIR.json").read_bytes()
    original = (Path(service.HERE) / "SERVICE.json").read_bytes()
    _need(_sha(w25_pair) == W25_PAIR, "wrong W25 checkpoint PAIR pin")
    _need(_sha(w24_pair) == c.W24_PAIR, "wrong W24 checkpoint PAIR pin")
    p24 = c._decode(w24_pair, "W24 PAIR")
    old = c._obj(c._decode(original, "W24"), "W24", c.HEADER.keys() | {"pair", "parent", "child", "cases"})
    c._fields(old, dict(c.HEADER, pair=c.W24_PAIR, parent=c.W24_PARENT_CODE, child=c.W24_CODE), "W24")
    expected = dict(parent=c._loader_image(p24["loader"]["rows"]["candidate"], c.W24_CODE, c.W24_DATA,
                                           "W24 PAIR.loader.rows.candidate"),
                    child=c._pair_image(c._decode(w25_pair, "W25 PAIR"), W25_PAIR))
    views = pair_module.views() if cache is None else pair_module.views(Path(cache))
    ids = _bind_views(views, expected)
    size = _bind_layout(service, views, p24["build"])
    Observer = _observer_type(service)
    scenes = service.scenes()
    _need(len(scenes) == 29 and set(scenes) == c._obj(old["cases"], "W24.cases").keys(),
          "ordinary Runtime is not the complete archived 29-schedule matrix")

    rows, words = {}, {}
    links = set()
    runs, probes, put_entries = Counter(), Counter(), Counter()
    for name, case in sorted(scenes.items()):
        _need(case.fixture.ring in (0, 1), f"{name}: not an ordinary selector input")
        pair = {}
        for side in ("parent", "child"):
            try:
                obs = _observe(service, Observer, views[side][0], ids[side], case, size, name in service.f.SCENES)
            except CaptureError as exc:
                raise CaptureError(f"{name}/{side}: {exc}") from exc
            pair[side] = obs
            runs[side] += 1
            probes[side] += obs.probe_visits
            put_entries[side] += obs.row["trace"]["put_entry_hits"]
        left, right = pair["parent"], pair["child"]
        _match(name, left, right)
        for site, word in right.words.items():
            _need(words.setdefault(site, word) == word, f"{name}: conflicting observed word at {site[0]:#x}")
        links.add(tuple(right.row["trace"]["outer"]["call"]))
        rows[name] = right.row

    fresh = dict(c.HEADER, schema=c.SCHEMA, pair=_sha(w25_pair), w24_service=_sha(original),
                 parent=ids["parent"]["code"], child=ids["child"]["code"], cases=rows, scope=c.SCOPE,
                 modeled_instruction_inputs={"mhartid": service.f.HART})
    args = w25_pair, original, _encode(fresh)
    report = c.compare(*args, expected_pair_sha256=W25_PAIR)
    report["capture"] = dict(runtime="outer_run.Runtime", images=ids, completed_runs=dict(runs),
                             put_entry_hits=dict(put_entries), entry_probes_including_continuation=dict(probes),
                             caller_links=[list(link) for link in sorted(links)], bound_word_sites=len(words),
                             bound_words_sha256=_sha(_encode([[*k, words[k]] for k in sorted(words)])),
                             receipt_sha256=_sha(args[2]), natural_startup=False,
                             runtime_data_scope="loader identity only; independent isolated service fixtures")
    return args, report


def capture(*, cache=None):
    """Return (W25 PAIR bytes, archived W24 SERVICE bytes, fresh W25 SERVICE bytes).

    These are the exact arguments to compare(). Requires checked local views;
    cache can name an existing export accepted by return_pair.views().
    """
    return _capture(cache)[0]


def actual_inputs(*, cache=None):
    """Run and compare the full matrix; return only compact JSON-safe evidence."""
    return _capture(cache)[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, help="existing checked return_pair.views export")
    args = parser.parse_args()
    print(json.dumps(actual_inputs(cache=args.cache), sort_keys=True))


if __name__ == "__main__":
    main()
