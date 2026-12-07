"""Offline W31 role-05 adapter for post-SET control continuity on actual joined runs."""
from hashlib import sha256
import json
import os
from pathlib import Path

import continuity as c

ENV = ("W31_HERE", "W30_HERE", "W31_HOST_ELFS")
PLANS = ("together", "staggered")
COHORTS = ("parent", "child")
EXCHANGE_PC = 302018896
EXPECTED_POST_SET_PLAN = {
    "together": (
        c.ExpectedCall("BIND", 302005488, EXCHANGE_PC, 302005492, False),
        c.ExpectedCall("STOP", 302005528, EXCHANGE_PC, 302005532, False),
        c.ExpectedCall("STATUS", 302005568, EXCHANGE_PC, 302005572, True),
    ),
    "staggered": (
        c.ExpectedCall("BIND", 302005488, EXCHANGE_PC, 302005492, False),
        c.ExpectedCall("STOP", 302005528, EXCHANGE_PC, 302005532, False),
        c.ExpectedCall("STATUS", 302005568, EXCHANGE_PC, 302005572, True),
        c.ExpectedCall("STATUS", 302005568, EXCHANGE_PC, 302005572, True),
        c.ExpectedCall("STATUS", 302005568, EXCHANGE_PC, 302005572, True),
    ),
}
ELF_PINS = {
    "airoha_npu.elf": "c685325d9ea1eb74803b14f479c36c3176e7553c3361077842f6a87af80a367a",
    "mt76-connac-lib.elf": "949ef31dff13b917d0ba08debfdbe3a6a9e5c44d1f7fa4a8340003bb0eac76ba",
    "mt76.elf": "76831816a851f9d75c77025572343e10b1c2b90f364ce1e6b3741ffed7da8b56",
    "mt7996e.elf": "49ee2dd4c107e54a14bb8ae77233fc6af84f67a139f588ff638f8a4d9cae39a6",
}


class ContinuityError(ValueError):
    pass


def _need(ok: bool, msg: str):
    if not ok:
        raise ContinuityError(msg)


def _env(name: str) -> Path:
    val = os.environ.get(name)
    _need(bool(val), f"missing env: {name}")
    p = Path(val)
    _need(p.exists(), f"missing path: {name}")
    return p


def _load_json(path: Path) -> dict:
    _need(path.is_file(), f"missing file: {path.name}")
    doc = c._read_public_json(str(path))
    _need(isinstance(doc, dict), f"non-object JSON: {path.name}")
    return doc


def _build_post_set(plan: str, cohort: dict) -> c.PostSetObservations:
    controls = cohort["controls"]
    completed = cohort["public_return"]["completed_controls"]
    sets = cohort["set_frames"]
    set_cuts = cohort["sets"]
    _need(len(controls) == len(completed) >= 4, f"{plan}: control/completed mismatch")
    _need(controls[0]["operation"] == "DISCOVER" and controls[0]["serial"] == 1, f"{plan}: DISCOVER missing")
    _need(controls[0]["sequence"] == 1 and controls[0]["rx_sequence"] == 1, f"{plan}: DISCOVER seq")
    _need(len(sets) == 6 and len(set_cuts) == 12, f"{plan}: SET count mismatch")

    # Verify strict ordering: DISCOVER < 6 SETs (serials 2..7) < post-SET controls (serials 8..)
    discover_end = controls[0]["completed"]
    first_set_order = set_cuts[0]["order"]
    last_set_order = set_cuts[-1]["order"]
    post_controls = controls[1:]
    post_completed = completed[1:]
    ordered = (
        discover_end < first_set_order < last_set_order < post_controls[0]["entered"]
        and all(
            a["entered"] < a["completed"] < b["entered"]
            for a, b in zip(post_controls, post_controls[1:])
        )
        and [f["serial"] for f in sets] == [2, 3, 4, 5, 6, 7]
        and [x["serial"] for x in post_controls] == list(range(8, 8 + len(post_controls)))
    )
    _need(ordered, f"{plan}: control/SET ordering violated")

    exchanges = []
    for idx, (ctrl, comp) in enumerate(zip(post_controls, post_completed)):
        _need(ctrl["operation"] == comp["operation"], f"{plan}: op mismatch at {idx}")
        _need(ctrl["epoch"] == 1 and ctrl["released"] == 0 and ctrl["armed"] == 0 and ctrl["ready"] == 0,
              f"{plan}: unexpected state flags at {idx}")
        next_seq = ctrl["sequence"] + 1 if idx + 1 < len(post_controls) else None
        exchanges.append(c.ObservedCall(
            operation=ctrl["operation"],
            call_pc=comp["call_pc"],
            entry_pc=comp["entry"],
            resume_pc=comp["link"],
            guest_executed=(ctrl["entered"] < ctrl["completed"]),
            firmware_accepted=(ctrl["status"] == 0),
            host_accepted=(comp["result"] == 0 and comp["sp_restored"] is True),
            reply_observed=bool(ctrl["reply"]),
            reply_for_request=(ctrl["rx_sequence"] == ctrl["sequence"]),
            request_sequence=ctrl["sequence"],
            reply_sequence=ctrl["rx_sequence"],
            next_expected_sequence=next_seq,
            same_session=True,
            same_boot=(ctrl["request_boot"] == "loader-identity" and ctrl["reply_boot"] == "loader-identity"),
            same_owner=(ctrl["owner_matches_discovery"] is True),
        ))

    pr = cohort["public_return"]
    return c.PostSetObservations(
        pinned_pci_reset_run=True,
        completed_set_apis=tuple(f["api"] for f in sets),
        ordered_same_run=ordered,
        sequence_at_boundary=2,
        plan=EXPECTED_POST_SET_PLAN[plan],
        exchanges=tuple(exchanges),
        provider_returned=(pr["sp_restored"] is True and pr["outer_locks_restored"] is True),
        provider_resume_pc=pr["caller_resume"],
        provider_succeeded=(pr["result"] == 0),
        endpoint_entered=pr["endpoint_entered"],
    )


def check() -> dict:
    w31 = _env("W31_HERE")
    w30 = _env("W30_HERE")
    elf_dir = _env("W31_HOST_ELFS")
    for name, pin in ELF_PINS.items():
        raw = (elf_dir / name).read_bytes()
        _need(sha256(raw).hexdigest() == pin, f"ELF pin mismatch: {name}")

    pci = _load_json(w30 / "PCI.json")
    outer = _load_json(w30 / "OUTER_BOUNDARY.json")

    reports = {}
    for plan in PLANS:
        doc = _load_json(w31 / f"{plan.upper()}.json")
        _need(doc.get("schema") == "w31-joined-session/v1" and doc.get("plan") == plan and doc.get("physical") is False,
              f"{plan}: bad header")
        post_set = {side: _build_post_set(plan, doc["cohorts"][side]) for side in COHORTS}
        rep = c.verify(pci, outer, post_set=post_set)
        _need(rep["historical_baseline"]["state"] == "verified", f"{plan}: historical_baseline failed")
        _need(rep["post_set"]["state"] == "verified", f"{plan}: post_set failed: {rep['post_set']}")
        _need(rep["post_set"]["same_verified_control_path"] is True, f"{plan}: parent/child path mismatch")
        reports[plan] = {
            "state": rep["post_set"]["state"],
            "same_verified_control_path": rep["post_set"]["same_verified_control_path"],
            "verified_control_prefix": rep["post_set"]["cohorts"]["child"]["verified_control_prefix"],
            "verified_status_polls": rep["post_set"]["cohorts"]["child"]["verified_status_polls"],
            "control_bind_entry_observed": rep["post_set"]["cohorts"]["child"]["control_bind_entry_observed"],
            "pci_endpoint_entered": rep["post_set"]["cohorts"]["child"]["pci_endpoint_entered"],
            "provider_returned": rep["post_set"]["cohorts"]["child"]["provider_returned"],
        }

    return {
        "scope": "offline-w31-control-continuity",
        "physical": False,
        "historical_baseline": "verified",
        "elf_pins_verified": len(ELF_PINS),
        "plans": reports,
    }


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
