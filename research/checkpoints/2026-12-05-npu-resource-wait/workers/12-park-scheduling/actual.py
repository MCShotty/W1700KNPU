"""Offline W31 role-12 adapter for eight-hart together vs staggered park scheduling."""
from hashlib import sha256
import json
import os
from pathlib import Path

import parking as pk

PLANS = ("together", "staggered")
COHORTS = ("parent", "child")
EXPECTED_GROUPS = {
    "together": [[0, 1, 2, 3, 4, 5, 6, 7]],
    "staggered": [[0], [1, 2, 3], [4, 5, 6, 7]],
}
EXPECTED_MASKS = {
    "together": [255],
    "staggered": [1, 15, 255],
}
HART0_PARK_PC = 0x840474DE
WORKER_PARK_PC = 0x840400B2


def _need(ok: bool, msg: str):
    if not ok:
        raise pk.EvidenceError(msg)


def _env_dir(name: str) -> Path:
    val = os.environ.get(name)
    _need(bool(val), f"missing {name}")
    p = Path(val)
    _need(p.is_dir(), f"not a directory: {name}")
    return p


def _load_json(path: Path) -> tuple[dict, bytes]:
    _need(path.is_file(), f"missing {path.name}")
    raw = path.read_bytes()
    _need(bool(raw), f"empty {path.name}")
    doc = json.loads(raw, object_pairs_hook=pk._unique_keys, parse_constant=pk._invalid_constant)
    _need(isinstance(doc, dict), f"non-object JSON: {path.name}")
    return doc, raw


def _verify_plan(plan: str, doc: dict, boot_terminal: dict) -> dict:
    _need(doc.get("schema") == "w31-joined-session/v1"
          and doc.get("plan") == plan
          and doc.get("physical") is False
          and doc.get("observer_state_writes") is False,
          f"{plan}: bad top-level scope")
    want_groups = EXPECTED_GROUPS[plan]
    want_masks = EXPECTED_MASKS[plan]
    out = {}

    for side in COHORTS:
        c = doc["cohorts"][side]
        sleeps = c["sleeps"]
        controls = c["controls"]
        park_writes = c["resources"]["park_writes"]
        terminal = c["terminal"]
        tmask = c["terminal_mask"]

        _need(len(sleeps) == len(want_groups), f"{plan}.{side}: sleep count mismatch")
        _need(c["admission"] == 0, f"{plan}.{side}: admission must be closed (0)")
        _need(tmask == {"epoch": 1, "mask": 255}, f"{plan}.{side}: terminal_mask mismatch")
        _need(c["public_return"]["endpoint_entered"] is False
              and c["public_return"]["primary_returned"] is False,
              f"{plan}.{side}: out-of-scope endpoint or primary return")

        # Verify each sleep advances exact hart group and mask progression
        seen_harts = []
        prev_mask = 0
        sleep_orders = []
        for idx, (sl, grp, wmask) in enumerate(zip(sleeps, want_groups, want_masks), start=1):
            _need(sl["sleep"] == idx and sl["admission"] == 0
                  and sl["group"] == grp
                  and sl["before"] == {"epoch": 1, "mask": prev_mask}
                  and sl["after"] == {"epoch": 1, "mask": wmask},
                  f"{plan}.{side}: sleep {idx} state mismatch")
            cur = prev_mask
            for row, h in zip(sl["harts"], grp, strict=True):
                want_pc = HART0_PARK_PC if h == 0 else WORKER_PARK_PC
                nxt = cur | (1 << h)
                _need(row["hart"] == h and row["before"] == cur and row["after"] == nxt
                      and row["terminal"] == want_pc,
                      f"{plan}.{side}: sleep {idx} hart {h} transition mismatch")
                cur = nxt
                seen_harts.append(h)
            _need(cur == wmask, f"{plan}.{side}: sleep {idx} final mask mismatch")
            prev_mask = wmask
            sleep_orders.append(sl["order"])
        _need(seen_harts == list(range(8)), f"{plan}.{side}: not all 8 harts parked")
        _need(all(a < b for a, b in zip(sleep_orders, sleep_orders[1:])), f"{plan}.{side}: sleep orders not increasing")

        # Verify STATUS replies match sleep masks and classify via parking.classify_mask
        statuses = [x for x in controls if x["operation"] == "STATUS"]
        _need(len(statuses) == len(want_masks), f"{plan}.{side}: STATUS count mismatch")
        classified = []
        for st_row, wmask in zip(statuses, want_masks):
            _need(st_row["status"] == 0 and st_row["epoch"] == 1
                  and st_row["parked"] == wmask and st_row["ready"] == 0
                  and st_row["drain"] == 0 and st_row["released"] == 0 and st_row["armed"] == 0,
                  f"{plan}.{side}: STATUS row mismatch")
            classified.append(pk.classify_mask(st_row["parked"]))
        _need(classified[-1] == "full" and all(x == "partial" for x in classified[:-1]),
              f"{plan}.{side}: mask classifications unexpected: {classified}")

        # Verify actual guest park writes (8 writes, one per hart 0..7, epoch 0->1, during sleep)
        _need(len(park_writes) == 8, f"{plan}.{side}: expected 8 park_writes")
        pw_harts = []
        for pw in park_writes:
            _need(pw["slot"] == pw["hart"] and pw["epoch"] == 1 and pw["prior"] == 0
                  and pw["phase"].startswith("sleep:"),
                  f"{plan}.{side}: bad park_write {pw}")
            pw_harts.append(pw["hart"])
        _need(pw_harts == list(range(8)), f"{plan}.{side}: park_writes harts mismatch")

        # Verify terminal PCs match W30 BOOT for worker harts 1..7 and hart 0 park site
        _need(set(terminal) == {str(i) for i in range(8)}, f"{plan}.{side}: terminal hart keys")
        _need(terminal["0"] == HART0_PARK_PC, f"{plan}.{side}: hart 0 terminal PC mismatch")
        for h in range(1, 8):
            _need(terminal[str(h)] == WORKER_PARK_PC == boot_terminal[str(h)],
                  f"{plan}.{side}: worker hart {h} terminal PC mismatch")

        out[side] = {
            "sleep_count": len(sleeps),
            "sleep_groups": want_groups,
            "status_masks": want_masks,
            "status_classifications": classified,
            "park_write_count": len(park_writes),
            "terminal_mask": tmask,
            "admission": c["admission"],
        }
    return out


def check() -> dict:
    w31 = _env_dir("W31_HERE")
    w30 = _env_dir("W30_HERE")
    w29 = w31.parent / "2026-12-05-npu-bootstrap-delivery"
    _need(w29.is_dir(), "missing W29 directory")

    boot, _ = _load_json(w30 / "BOOT.json")
    pci, _ = _load_json(w30 / "PCI.json")
    host_comp, _ = _load_json(w29 / "HOST_COMPLETION.json")
    hist = pk.historical_context(boot, pci, host_comp)
    _need(hist["historical_lineage_matches"] is True
          and hist["scheduled_run_evidence"] == "missing",
          "historical context check failed")

    boot_terminal = boot["cohorts"]["child"]["terminal"]
    plans = {}
    for plan in PLANS:
        doc, _ = _load_json(w31 / f"{plan.upper()}.json")
        plans[plan] = _verify_plan(plan, doc, boot_terminal)

    return {
        "scope": "offline-w31-park-scheduling",
        "physical": False,
        "historical_lineage_matches": True,
        "plans": plans,
        "schedule_difference_observed": {
            "together_status_masks": EXPECTED_MASKS["together"],
            "staggered_status_masks": EXPECTED_MASKS["staggered"],
            "final_mask_equal": True,
        },
        "device_completion": "not-established",
        "device_retirement": "not-established",
    }


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
