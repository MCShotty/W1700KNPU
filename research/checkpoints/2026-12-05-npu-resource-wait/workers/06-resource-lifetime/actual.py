"""Offline W31 role-06 adapter for actual four-cell resource lifetimes across joined runs."""
from hashlib import sha256
import json
import os
from pathlib import Path

import lifetime as lt

ENV = ("W31_HERE", "W30_HERE", "W31_TOGETHER_OBSERVATIONS", "W31_STAGGERED_OBSERVATIONS")
PLANS = ("together", "staggered")
COHORTS = ("parent", "child")
ZERO4 = sha256(bytes(4)).hexdigest()
RESET_PC = 0x84000096
W31_READER_LOAD_PC = 0x8405D030
TXPKT_PRESENCE_PC = 0x84055BC6
TXPKT_RX_READ_PC = 0x84055C3C


class LifetimeError(ValueError):
    pass


def _need(ok: bool, msg: str):
    if not ok:
        raise LifetimeError(msg)


def _env(name: str) -> Path:
    val = os.environ.get(name)
    _need(bool(val), f"missing env: {name}")
    p = Path(val)
    _need(p.is_file(), f"missing file: {name}")
    return p


def _json_file(path: Path) -> tuple[dict, bytes]:
    _need(path.is_file(), f"missing file: {path.name}")
    raw = path.read_bytes()
    _need(bool(raw), f"empty file: {path.name}")
    def unique(pairs):
        out = {}
        for k, v in pairs:
            _need(k not in out, f"duplicate key in {path.name}: {k}")
            out[k] = v
        return out
    doc = json.loads(raw, object_pairs_hook=unique)
    _need(isinstance(doc, dict), f"non-object JSON: {path.name}")
    return doc, raw


def _norm_sha(obj) -> str:
    return sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _val_digest(v: str) -> str:
    return ZERO4 if v == "zero" else v


def _verify_plan(plan: str, doc: dict, obs: dict, obs_sha: str, resources: dict) -> dict:
    _need(doc.get("schema") == "w31-joined-session/v1" and doc.get("plan") == plan
          and doc.get("physical") is False and doc.get("observation_capture") == obs_sha,
          f"{plan}: header/capture mismatch")
    native = resources["native"]
    summary = {}
    for side in COHORTS:
        c = doc["cohorts"][side]
        cells_pub = c["resources"]["cells"]
        cells_priv = obs[side]["cells"]
        _need(set(cells_pub) == set(lt.CELLS) and set(cells_priv) == set(lt.CELLS),
              f"{plan}.{side}: cell set mismatch")

        stages = [lt.Stage("joined", rank=0, shared_ordinal=True)]
        accesses = []
        coverage = [
            lt.Coverage(f"{plan}-{side}", "joined", 0, cell, reads=True, writes=True)
            for cell in lt.CELLS
        ]
        for cell in lt.CELLS:
            events = cells_priv[cell]
            pub = cells_pub[cell]
            _need(len(events) == pub["count"] and _norm_sha(events) == pub["sequence"],
                  f"{plan}.{side}.{cell}: private/public sequence mismatch")
            _need(pub["initial"] == "zero" and pub["final"] == native[cell]["stored"],
                  f"{plan}.{side}.{cell}: initial/final mismatch")
            # Re-verify groups
            groups = []
            for e in events:
                same = {k: v for k, v in e.items() if k != "order"}
                if not groups or groups[-1]["event"] != same:
                    groups.append(dict(event=same, count=0, first=e["order"], last=e["order"]))
                groups[-1]["count"] += 1
                groups[-1]["last"] = e["order"]
            _need(groups == pub["groups"], f"{plan}.{side}.{cell}: group reduction mismatch")

            for e in events:
                is_reset = (e["kind"] == "write" and e["pc"] == RESET_PC and e["phase"] == "reset")
                op_num = None
                inp = None
                if e["kind"] == "write" and e["phase"].startswith("set:"):
                    op_num = int(e["phase"].split(":", 1)[1])
                    inp = native[cell]["incoming"]
                accesses.append(lt.Access(
                    at=lt.Point(f"{plan}-{side}", "joined", e["hart"], e["order"]),
                    cell=cell,
                    op=e["kind"],
                    pc=e["pc"],
                    width=4,
                    offset=0,
                    digest=_val_digest(e["value"]),
                    prior_digest=_val_digest(e["previous"]) if e["kind"] == "write" else None,
                    input_digest=inp,
                    operation=op_num,
                    reset=is_reset,
                ))

        decisions = []
        for d in c["resources"]["decisions"]:
            want_load_pc = d["start"] if side == "parent" else W31_READER_LOAD_PC
            _need(d["load"]["pc"] == want_load_pc, f"{plan}.{side}: decision load pc mismatch")
            decisions.append(lt.WaitDecision(
                at=lt.Point(f"{plan}-{side}", "joined", d["hart"], d["load"]["order"]),
                entry_pc=d["start"],
                a5_digest=_val_digest(d["load"]["value"]),
                next_pc=d["join"],
                read_at=lt.Point(f"{plan}-{side}", "joined", d["hart"], d["load"]["order"]),
            ))

        rep = lt.verify_lifetime(
            f"{plan}-{side}", stages=stages, accesses=accesses,
            coverage=coverage, decisions=decisions,
        )
        # Validate expected scoped counts
        _need(cells_pub["pkt"]["count"] == 2 and cells_pub["ba"]["count"] == 2
              and cells_pub["txcheck"]["count"] == 4 and cells_pub["txpkt"]["count"] == 2051,
              f"{plan}.{side}: unexpected event counts")
        txpkt_reads = [e for e in cells_priv["txpkt"] if e["kind"] == "read"]
        _need(len(txpkt_reads) == 2049
              and txpkt_reads[0]["pc"] == TXPKT_PRESENCE_PC
              and all(e["pc"] == TXPKT_RX_READ_PC for e in txpkt_reads[1:]),
              f"{plan}.{side}: txpkt read PC profile mismatch")
        summary[side] = {
            "counts": {k: cells_pub[k]["count"] for k in lt.CELLS},
            "txcheck_read_pcs": sorted({e["pc"] for e in cells_priv["txcheck"] if e["kind"] == "read"}),
            "txpkt_read_count": len(txpkt_reads),
            "pkt_read_count": sum(1 for e in cells_priv["pkt"] if e["kind"] == "read"),
            "ba_read_count": sum(1 for e in cells_priv["ba"] if e["kind"] == "read"),
            "decisions_checked": len(decisions),
            "physical_backing_known": rep["physical_backing_known"],
            "physical_ownership": rep["physical_ownership"],
        }
    return summary


def check() -> dict:
    w31 = Path(os.environ.get("W31_HERE", ""))
    w30 = Path(os.environ.get("W30_HERE", ""))
    _need(bool(os.environ.get("W31_HERE")) and w31.is_dir(), "missing W31_HERE")
    _need(bool(os.environ.get("W30_HERE")) and w30.is_dir(), "missing W30_HERE")

    resources, _ = _json_file(w30 / "RESOURCES.json")
    effects, _ = _json_file(w30 / "EFFECTS.json")
    boot = lt.check_bootstrap(resources, effects)
    _need(boot.get("status") == "reference_checked", f"bootstrap check failed: {boot}")

    plans = {}
    for plan in PLANS:
        obs_path = _env(f"W31_{plan.upper()}_OBSERVATIONS")
        obs, obs_raw = _json_file(obs_path)
        doc, _ = _json_file(w31 / f"{plan.upper()}.json")
        plans[plan] = _verify_plan(plan, doc, obs, sha256(obs_raw).hexdigest(), resources)

    return {
        "scope": "offline-w31-resource-lifetime",
        "physical": False,
        "bootstrap_reference": boot["status"],
        "plans": plans,
        "physical_ownership": "not_established",
    }


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
