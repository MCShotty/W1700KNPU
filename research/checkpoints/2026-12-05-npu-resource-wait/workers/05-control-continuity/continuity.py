"""Passive continuity checks on reduced public evidence.

    python continuity.py PCI.json OUTER_BOUNDARY.json
    python continuity.py --history-only PCI.json OUTER_BOUNDARY.json

The CLI reads only the two observed historical receipt formats (s2/s3).
Exit 0 means an explicitly requested historical-only check passed; 1 means
contradictory or malformed input; 2 means the requested proof is missing.
In particular, a valid historical pair alone exits 2 in continuity mode.

For later captures, verify(..., post_set={...}) accepts *in-process* observation
objects, not a proposed receipt format. An adapter must obtain those facts from
independent compiler evidence and the actual per-cohort runtime observations.
No decoder for an unmeasured receipt, protocol status code, or counter rule is
assumed here. The checker reconciles evidence; it does not authenticate a recorder.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re


COHORTS = ("parent", "child")
SET_APIS = (18, 32, 8, 23, 7, 12)
MT76_RESUME = 285274604
PINNED_MODULES = {
    "airoha_npu.ko": "b25e74a7abd43348317c1356d74d49fc26919f8a718bbec226470bfc6da20e29",
    "mt76-connac-lib.ko": "d31505522029992b45f9c553f6ad35bc2e61ef1a4f8e180b11ffb32bbb7e9118",
    "mt76.ko": "8a040f3bef89fcfe4863e5b643ff6358895e036d89765be0caca76421b571b62",
    "mt7996e.ko": "257f54d17723c75dd3508550e838f73b12e5459d9c5ef446a8fb0e693b2e525d",
}
_SET_LINKS = (302004908, 302004956, 302004956, 302004956, 302004956, 302004988)
_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class ExpectedCall:
    """Independently established compiler path, not synthesized from replies."""
    operation: str
    call_pc: int
    entry_pc: int
    resume_pc: int
    status_poll: bool = False


BIND = ExpectedCall("BIND", 302005488, 302018896, 302005492)


@dataclass(frozen=True)
class ObservedCall:
    """One ordered runtime observation; None means not supplied.

    Acceptance at the firmware and at the stock host consumer must be witnessed
    separately. Reply association is more than a matching number, and the three
    equalities relate each exchange to its own PCI/SET run, not to the other
    cohort. Provide only equality predicates, never the underlying identifiers.
    next_expected_sequence is the observer's post-exchange expectation, not a
    guessed increment or a copy taken from the following request.
    """
    operation: str | None = None
    call_pc: int | None = None
    entry_pc: int | None = None
    resume_pc: int | None = None
    guest_executed: bool | None = None
    firmware_accepted: bool | None = None
    host_accepted: bool | None = None
    reply_observed: bool | None = None
    reply_for_request: bool | None = None
    request_sequence: int | None = None
    reply_sequence: int | None = None
    next_expected_sequence: int | None = None
    same_session: bool | None = None
    same_boot: bool | None = None
    same_owner: bool | None = None


@dataclass(frozen=True)
class PostSetObservations:
    """All facts refer to one current, reset-started modeled run.

    completed_set_apis is derived from observed successful callbacks in order.
    ordered_same_run is evidence that these exchanges follow those callbacks,
    with no unaccounted exchange or reset, and any provider return follows them.
    plan is the independently established ordered normal call path for the
    window; repeated poll sites are allowed, with no requirement to be READY.
    sequence_at_boundary is a control sequence expectation, not a SET serial.
    """
    pinned_pci_reset_run: bool | None = None
    completed_set_apis: tuple[int, ...] | None = None
    ordered_same_run: bool | None = None
    sequence_at_boundary: int | None = None
    plan: tuple[ExpectedCall, ...] | None = None
    exchanges: tuple[ObservedCall, ...] | None = None
    provider_returned: bool | None = None
    provider_resume_pc: int | None = None
    provider_succeeded: bool | None = None
    endpoint_entered: bool | None = None


def _get(obj, key):
    return obj.get(key) if type(obj) is dict else None


def _exact(value, expected):
    if type(value) is not type(expected):
        return False
    if type(expected) in (list, tuple):
        return len(value) == len(expected) and all(
            _exact(a, b) for a, b in zip(value, expected))
    if type(expected) is dict:
        return value.keys() == expected.keys() and all(
            _exact(value[k], v) for k, v in expected.items())
    return value == expected


class _Audit:
    def __init__(self):
        self.missing = []
        self.disagreements = []

    def kind(self, name, value, cls):
        if value is None:
            self.missing.append(name)
        elif type(value) is not cls:
            self.disagreements.append(name)
        else:
            return True
        return False

    def expect(self, name, value, expected):
        if not self.kind(name, value, type(expected)):
            return False
        if not _exact(value, expected):
            self.disagreements.append(name)
            return False
        return True

    def fields(self, name, value, expected):
        if self.kind(name, value, dict):
            for key, want in expected.items():
                self.expect(f"{name}.{key}", value.get(key), want)

    def rows(self, name, value, cls, count):
        if not self.kind(name, value, cls):
            return ()
        if len(value) < count:
            self.missing.append(f"{name}.rows")
        if len(value) > count:
            self.disagreements.append(f"{name}.rows")
        return value

    def uint(self, name, value):
        if self.kind(name, value, int):
            if value >= 0:
                return value
            self.disagreements.append(name)
        return None

    def digest(self, name, value):
        if self.kind(name, value, str):
            if _DIGEST.fullmatch(value):
                return value
            self.disagreements.append(name)
        return None

    def state(self):
        if self.disagreements:
            return "not_verified"
        return "missing_evidence" if self.missing else "verified"

    def report(self, **facts):
        return dict(state=self.state(), missing=self.missing,
                    disagreements=self.disagreements, **facts)


def _pair_state(states):
    if "not_verified" in states:
        return "not_verified"
    return "missing_evidence" if "missing_evidence" in states else "verified"


def _history_cohort(pci, outer):
    a = _Audit()
    set_returns = 0
    if a.kind("pci", pci, dict):
        a.fields("pci", pci, dict(physical=False, companion_returned=True,
                                  zero_radio_before_pci=True, primary_returned=False,
                                  endpoint_entered=False, module_pins=PINNED_MODULES))
        a.fields("pci.inner_return", pci.get("inner_return"),
                 dict(link=302005472, pc=302005004, result=0))
        a.expect("pci.discovery.serials", [r.get("serial") if type(r) is dict else None
                 for r in a.rows("pci.discovery", pci.get("discovery"), list, 1)], [1])
        frames = a.rows("pci.frames", pci.get("frames"), list, 6)
        commands = a.rows("pci.commands", pci.get("commands"), list, 6)
        calls = a.rows("pci.calls", pci.get("calls"), list, 12)
        if len(calls) >= 6:
            a.fields("pci.provider_call", calls[4], dict(
                caller="mt76_npu_init", to="airoha_npu_wlan_init_session",
                kind="BLR", call_pc=285274600, link=MT76_RESUME, entry=302005072,
                target_matches=True))
            a.fields("pci.memory_call", calls[5], dict(
                caller="airoha_npu_wlan_init_session", to="airoha_npu_wlan_init_memory",
                kind="BL", call_pc=302005468, link=302005472, entry=302004832,
                target_matches=True))
        for i, (frame, cmd, call) in enumerate(zip(frames[:6], commands[:6], calls[6:12])):
            prefix = f"set[{i}]"
            before = len(a.missing) + len(a.disagreements)
            link = _SET_LINKS[i]
            a.fields(prefix + ".frame", frame, dict(
                serial=i + 2, api=SET_APIS[i], bytes=12, header=17 if i == 0 else 16,
                flags=7, host_service_link=301992108))
            a.fields(prefix + ".callback", cmd, dict(
                replied=True, result=0, status=[7], entry=302004008,
                ret=302004172, link=link, resume=link))
            a.fields(prefix + ".call", call, dict(
                caller="airoha_npu_wlan_init_memory", to="airoha_npu_wlan_cmd_with_retry",
                call_pc=link - 4, entry=302004008, link=link, kind="BL", target_matches=True))
            req = a.digest(prefix + ".request", _get(frame, "request"))
            reply = a.digest(prefix + ".reply", _get(frame, "reply"))
            consumed = a.digest(prefix + ".callback_reply", _get(cmd, "reply"))
            if None not in (req, reply, consumed) and not req == reply == consumed:
                a.disagreements.append(prefix + ".recorded_echo")
            if before == len(a.missing) + len(a.disagreements):
                set_returns += 1
    cutoff = None
    if a.kind("outer", outer, dict):
        a.expect("outer.provider_dispatch", outer.get("indirect"), [dict(
            link=MT76_RESUME, pc=285274600, receiver="published-provider",
            register=1, target=302005072, word=3594453024)])
        a.expect("outer.success_prefix", outer.get("success_prefix"), [
            [302005472, 704644086], [302005476, 905968000],
            [302005480, 2853635040], [302005484, 1384120353]])
        before = len(a.missing) + len(a.disagreements)
        a.fields("outer.next_call", outer.get("next_call"), dict(
            operation="BIND", entered=False, returned=False, pc=BIND.call_pc,
            symbol="npu_linux_control_exchange", target=BIND.entry_pc, word=2483031320))
        if before == len(a.missing) + len(a.disagreements):
            cutoff = False
    return a.report(matching_set_returns=set_returns, control_bind_entered_at_cutoff=cutoff)


def verify_history(pci=None, outer=None):
    """Check the relevant W30-era records, not the current parent/child runs."""
    a = _Audit()
    a.fields("pci", pci, dict(schema="w30-pci/v1", physical=False,
                             scope="checked-W29-W30/paired-PCI-to-real-init-memory-return/six-normal-SET"))
    a.fields("outer", outer, dict(schema="w30-outer-boundary/v1", physical=False,
                                 additional_requests=0, primary_returned=False,
                                 scope="normal-real-PCI/success-fallthrough/stop-before-next-control-call"))
    if type(pci) is dict:
        a.kind("pci.cohorts", pci.get("cohorts"), dict)
    if type(outer) is dict:
        a.kind("outer.cohorts", outer.get("cohorts"), dict)
    # The reference is recorded metadata, not a documented file hashing rule.
    if type(outer) is dict:
        a.expect("outer.recorded_pci_reference", outer.get("pci"),
                 "4bbd69a5bcdbc246b51e12b2192d6be81bd9aaa57e1c071ade050abc0febbcdf")
    pc, oc = _get(pci, "cohorts"), _get(outer, "cohorts")
    reports = {name: _history_cohort(_get(pc, name), _get(oc, name)) for name in COHORTS}
    result = a.report(cohorts=reports)
    result["state"] = _pair_state([a.state()] + [r["state"] for r in reports.values()])
    return result


def _plan(a, plan):
    if not a.kind("compiler_plan", plan, tuple):
        return ()
    if not plan:
        a.missing.append("compiler_plan.first_bind")
    for i, step in enumerate(plan):
        key = f"compiler_plan[{i}]"
        if not a.kind(key, step, ExpectedCall):
            continue
        if a.kind(key + ".operation", step.operation, str) and not step.operation.strip():
            a.disagreements.append(key + ".operation")
        for field in ("call_pc", "entry_pc", "resume_pc"):
            a.uint(f"{key}.{field}", getattr(step, field))
        a.kind(key + ".status_poll", step.status_poll, bool)
        if i == 0 and step != BIND:
            a.disagreements.append("compiler_plan.first_bind")
    return plan


def _post_set(value):
    a = _Audit()
    if not a.kind("current_run", value, PostSetObservations):
        return a.report(verified_control_prefix=0, verified_status_polls=0,
                        control_bind_entry_observed=None, pci_endpoint_entered=None,
                        provider_returned=None), None
    a.expect("pinned_pci_reset_run", value.pinned_pci_reset_run, True)
    a.expect("completed_set_apis", value.completed_set_apis, SET_APIS)
    a.expect("ordered_same_run", value.ordered_same_run, True)
    endpoint_ok = a.expect("pci_endpoint_entered", value.endpoint_entered, False)
    expected_seq = a.uint("sequence_at_boundary", value.sequence_at_boundary)
    plan = _plan(a, value.plan)
    if plan:
        exchanges = a.rows("exchanges", value.exchanges, tuple, len(plan))
    else:
        exchanges = value.exchanges if a.kind("exchanges", value.exchanges, tuple) else ()
    valid_prefix = a.state() == "verified"
    prefix = polls = 0
    bind_entry = None
    if exchanges and type(exchanges[0]) is ObservedCall:
        first = exchanges[0]
        if first.operation == BIND.operation and first.call_pc == BIND.call_pc:
            if type(first.entry_pc) is int:
                bind_entry = first.entry_pc == BIND.entry_pc
    elif value.exchanges == () and value.ordered_same_run is True:
        bind_entry = False

    for i, (want, got) in enumerate(zip(plan, exchanges)):
        key = f"exchange[{i}]"
        before = len(a.missing) + len(a.disagreements)
        if not a.kind(key, got, ObservedCall) or type(want) is not ExpectedCall:
            valid_prefix = False
            expected_seq = None
            continue
        for field in ("operation", "call_pc", "entry_pc", "resume_pc"):
            a.expect(f"{key}.{field}", getattr(got, field), getattr(want, field))
        for field in ("guest_executed", "firmware_accepted", "host_accepted", "reply_observed",
                      "reply_for_request", "same_session", "same_boot", "same_owner"):
            a.expect(f"{key}.{field}", getattr(got, field), True)
        req = a.uint(key + ".request_sequence", got.request_sequence)
        reply = a.uint(key + ".reply_sequence", got.reply_sequence)
        if req is not None and expected_seq is not None:
            a.expect(key + ".sequence_continuation", req, expected_seq)
        if reply is not None and req is not None:
            a.expect(key + ".reply_sequence_matches_request", reply, req)
        if i + 1 < len(plan):
            expected_seq = a.uint(key + ".next_expected_sequence", got.next_expected_sequence)
        valid_prefix = valid_prefix and before == len(a.missing) + len(a.disagreements)
        if valid_prefix:
            prefix += 1
            polls += int(want.status_poll)

    # This compares only the verified control-call path, not firmware internals,
    # provider return, actual sequence numbers, or any equality across boots.
    signature = plan if plan and valid_prefix and prefix == len(plan) and endpoint_ok else None
    a.expect("provider_returned", value.provider_returned, True)
    if value.provider_returned is True:
        a.expect("provider_resume_pc", value.provider_resume_pc, MT76_RESUME)
        a.expect("provider_succeeded", value.provider_succeeded, True)
    elif value.provider_returned is False and (value.provider_resume_pc is not None
                                                or value.provider_succeeded is True):
        a.disagreements.append("provider_return_evidence_without_return")
    return a.report(verified_control_prefix=prefix, verified_status_polls=polls,
                    control_bind_entry_observed=bind_entry,
                    pci_endpoint_entered=_public_bool(value.endpoint_entered),
                    provider_returned=_public_bool(value.provider_returned)), signature


def _public_bool(value):
    return value if type(value) is bool else None


def verify(pci=None, outer=None, *, post_set=None):
    """Return a redacted JSON-compatible summary; do not mix historical cohorts
    with current runs. post_set, if supplied, maps parent/child to observations.
    """
    a = _Audit()
    if post_set is not None and a.kind("cohorts", post_set, dict):
        if set(post_set).difference(COHORTS):
            a.disagreements.append("unexpected_cohorts")
    parent, p_path = _post_set(_get(post_set, "parent"))
    child, c_path = _post_set(_get(post_set, "child"))
    post = a.report(cohorts=dict(parent=parent, child=child),
                    same_verified_control_path=(p_path == c_path
                        if p_path is not None and c_path is not None else None))
    post["state"] = _pair_state([a.state(), parent["state"], child["state"]])
    return {"historical_baseline": verify_history(pci, outer), "post_set": post}


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def _reject_constant(_):
    raise ValueError("non-JSON number")


def _read_public_json(path):
    if path is None:
        return None
    limit = 2 * 1024 * 1024
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("receipt too large")
    return json.loads(data, object_pairs_hook=_unique_object, parse_constant=_reject_constant)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check only offline public continuity evidence")
    parser.add_argument("--history-only", action="store_true")
    parser.add_argument("pci", nargs="?")
    parser.add_argument("outer", nargs="?")
    args = parser.parse_args(argv)
    try:
        report = verify(_read_public_json(args.pci), _read_public_json(args.outer))
    except (OSError, ValueError, RecursionError):
        # Never echo input bytes or values from a failed decode.
        print(json.dumps({"error": "unreadable or malformed public receipt"}))
        return 1
    print(json.dumps(report, sort_keys=True))
    history = report["historical_baseline"]["state"]
    if history == "not_verified":
        return 1
    return 0 if args.history_only and history == "verified" else 2


if __name__ == "__main__":
    raise SystemExit(main())
