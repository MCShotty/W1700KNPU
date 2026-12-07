"""Offline W31 role-07 adapter for actual 32-GPR decision cutpoints and isolated cases."""
from hashlib import sha256
import json
import os
from pathlib import Path
import struct

import decision as dec

PLANS = ("together", "staggered")
COHORTS = ("parent", "child")
DELAY_ENTRY = 0x8400420A
CHILD_READER_ENTRY = 0x8405D02C
CHILD_READER_LOAD = 0x8405D030
CHILD_ROUTE_LINK = 0x8405D010


def _need(ok: bool, msg: str):
    if not ok:
        raise dec.VerificationError(msg)


def _env(name: str, *, expect_dir: bool = False) -> Path:
    val = os.environ.get(name)
    if not val:
        raise dec.MissingEvidence(f"missing-{name}")
    p = Path(val)
    if expect_dir:
        if not p.is_dir():
            raise dec.MissingEvidence(f"missing-dir-{name}")
    elif not p.is_file():
        raise dec.MissingEvidence(f"missing-file-{name}")
    return p


def _load_json(path: Path) -> tuple[dict, bytes]:
    if not path.is_file():
        raise dec.MissingEvidence(f"missing-{path.name}")
    raw = path.read_bytes()
    _need(bool(raw), f"empty-{path.name}")
    def unique(pairs):
        out = {}
        for k, v in pairs:
            _need(k not in out, f"duplicate-key-{path.name}")
            out[k] = v
        return out
    doc = json.loads(raw, object_pairs_hook=unique)
    _need(isinstance(doc, dict), f"non-object-{path.name}")
    return doc, raw


def _vec_hash(vec: list[int]) -> str:
    return sha256(struct.pack("<32I", *vec)).hexdigest()


def _token(word: int) -> str:
    return sha256(struct.pack("<I", word & 0xFFFFFFFF)).hexdigest() if word else "zero"


def _verify_plan(plan: str, doc: dict, regs: dict, regs_sha: str) -> dict:
    _need(doc.get("schema") == "w31-joined-session/v1" and doc.get("plan") == plan
          and doc.get("physical") is False and doc.get("register_capture") == regs_sha,
          f"{plan}-header")
    _need(set(regs) == set(COHORTS) and regs["parent"] == regs["child"], f"{plan}-regs-cohort-mismatch")

    p_res = doc["cohorts"]["parent"]["resources"]
    c_res = doc["cohorts"]["child"]["resources"]
    _need(len(p_res["decisions"]) == 2 and len(c_res["decisions"]) == 2, f"{plan}-decision-count")
    _need(p_res["reader"] == [] and len(c_res["reader"]) == 2, f"{plan}-reader-count")
    _need(len(p_res["delay"]) == 1 and len(c_res["delay"]) == 1, f"{plan}-delay-count")

    outcomes = {}
    for idx, (name, site) in enumerate((("first", dec.FIRST), ("retry", dec.RETRY))):
        pd = p_res["decisions"][idx]
        cd = c_res["decisions"][idx]
        _need(pd["site"] == name and cd["site"] == name, f"{plan}-{name}-site")
        _need(pd["start"] == site and cd["start"] == site, f"{plan}-{name}-start")
        _need(pd["load"]["pc"] == site and cd["load"]["pc"] == CHILD_READER_LOAD, f"{plan}-{name}-load-pc")
        _need(pd["load"]["width"] == 4 and cd["load"]["width"] == 4, f"{plan}-{name}-load-width")

        p_before = tuple(regs["parent"][name]["before"])
        p_after = tuple(regs["parent"][name]["after"])
        c_before = tuple(regs["child"][name]["before"])
        c_after = tuple(regs["child"][name]["after"])

        # Check GPR hashes, SP and RA match public JSON receipts
        for side, d, bef, aft in (("parent", pd, p_before, p_after), ("child", cd, c_before, c_after)):
            _need(_vec_hash(list(bef)) == d["cuts"]["before"]["gpr"]
                  and bef[2] == d["cuts"]["before"]["sp"] and bef[1] == d["cuts"]["before"]["ra"],
                  f"{plan}-{side}-{name}-before-hash")
            _need(_vec_hash(list(aft)) == d["cuts"]["after"]["gpr"]
                  and aft[2] == d["cuts"]["after"]["sp"] and aft[1] == d["cuts"]["after"]["ra"],
                  f"{plan}-{side}-{name}-after-hash")
            loaded = aft[dec.A5]
            _need(_token(loaded) == d["load"]["value"] and bool(loaded) == d["nonzero"],
                  f"{plan}-{side}-{name}-loaded-token")

        outcomes[name] = dec.verify_joined_site(
            site,
            dec.Cutpoint(pd["start"], p_before, pd["order"]),
            dec.Cutpoint(pd["join"], p_after, pd["joined"]),
            p_after[dec.A5],
            dec.Cutpoint(cd["start"], c_before, cd["order"]),
            dec.Cutpoint(cd["join"], c_after, cd["joined"]),
            c_after[dec.A5],
        )
        # Strict local order per cohort
        dec.verify_order(pd["order"], pd["load"]["order"], pd["joined"])
        cr = c_res["reader"][idx]
        _need(cr["site"] == name and cr["pc"] == CHILD_READER_ENTRY and cr["link"] == CHILD_ROUTE_LINK,
              f"{plan}-child-reader-{name}")
        dec.verify_order(cd["order"], cr["order"], cd["load"]["order"], cd["joined"])

    _need(outcomes == {"first": "wait", "retry": "span"}, f"{plan}-outcomes")

    # Verify native delay call + strict ordering between first rejoin and retry start
    for side, res in (("parent", p_res), ("child", c_res)):
        dl = res["delay"][0]
        _need(dl["pc"] == DELAY_ENTRY, f"{plan}-{side}-delay-pc")
        dec.verify_delay(dec.DELAY_CALL, dl["argument"], dl["link"], res["decisions"][1]["start"])
        dec.verify_order(res["decisions"][0]["joined"], dl["order"], res["decisions"][1]["order"])

    return {
        "decisions": outcomes,
        "gprs_per_cutpoint": 32,
        "matched_cutpoints": 4,
        "child_reader_entries": 2,
        "native_delays_checked": 2,
    }


def _verify_cases(cases: dict, pair_sha: str) -> dict:
    _need(cases.get("schema") == "w31-opaque-predicate/v1"
          and cases.get("pair") == pair_sha
          and cases.get("physical") is False
          and cases.get("device") is False
          and cases.get("mailbox") is False
          and cases.get("stopped_before_continuation") is True
          and cases.get("declaration_read_only_during_execution") is True
          and cases.get("programs") == 3
          and cases.get("calls_per_program") == 4,
          "cases-header")
    total_calls = 0
    for side in COHORTS:
        progs = cases["cohorts"][side]
        _need(len(progs) == 3, f"cases-{side}-programs")
        for p_idx, prog in enumerate(progs):
            _need(len(prog) == 4, f"cases-{side}-{p_idx}-len")
            for row in prog:
                want_start = dec.FIRST if row["site"] == "first" else dec.RETRY
                want_join = dec.SPAN if row["nonzero"] else dec.WAIT
                want_read = want_start if side == "parent" else CHILD_READER_LOAD
                _need(row["start"] == want_start and row["join"] == want_join
                      and row["reads"] == [want_read]
                      and (row["token"] != "zero") == row["nonzero"],
                      f"cases-{side}-{p_idx}-row")
                total_calls += 1
    return {"programs": 3, "calls_per_program": 4, "total_calls_verified": total_calls}


def check() -> dict:
    w31 = _env("W31_HERE", expect_dir=True)
    pair, pair_raw = _load_json(w31 / "PAIR.json")
    pair_sha = sha256(pair_raw).hexdigest()
    cases, _ = _load_json(w31 / "CASES.json")

    plans = {}
    for plan in PLANS:
        reg_path = _env(f"W31_{plan.upper()}_REGISTERS")
        regs, regs_raw = _load_json(reg_path)
        doc, _ = _load_json(w31 / f"{plan.upper()}.json")
        plans[plan] = _verify_plan(plan, doc, regs, sha256(regs_raw).hexdigest())

    return {
        "scope": "offline-w31-decision-registers",
        "physical": False,
        "pair": pair_sha,
        "plans": plans,
        "isolated_cases": _verify_cases(cases, pair_sha),
    }


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
