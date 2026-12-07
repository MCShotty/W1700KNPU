"""Offline W31 role-08 adapter for txcheck halfword clear and RX descriptor provenance."""
from hashlib import sha256
import json
import os
from pathlib import Path
import struct

import clear as cl

PLANS = ("together", "staggered")
COHORTS = ("parent", "child")
CLEAR_BYTES = 2 * cl.HISTORICAL_HALFWORDS  # 57,344
CLEAR_PC = 0x840592AC
RX_ENTRY = 0x84055B46
RX_READ_PC = 0x84055C3C
RX_STORE_PC = 0x84055C64
L2_CLEAR_WORDS = 65536
RX_IDS = 2048
RX_DESC_EVENTS = 8192


def _need(ok: bool, msg: str):
    if not ok:
        raise cl.EvidenceError(msg)


def _env(name: str, *, expect_dir: bool = False) -> Path:
    val = os.environ.get(name)
    _need(bool(val), f"missing {name}")
    p = Path(val)
    _need(p.is_dir() if expect_dir else p.is_file(), f"invalid path for {name}")
    return p


def _norm_sha(obj) -> str:
    return sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _expected_clear_sequence() -> str:
    h = sha256()
    for i in range(cl.HISTORICAL_HALFWORDS):
        h.update(struct.pack("<IHH", i * 2, 2, 0))
    return h.hexdigest()


def _verify_plan(plan: str, doc: dict, obs: dict, obs_sha: str, clear_seq: str) -> dict:
    _need(doc.get("schema") == "w31-joined-session/v1" and doc.get("plan") == plan
          and doc.get("physical") is False and doc.get("observation_capture") == obs_sha,
          f"{plan}: header/observation digest mismatch")

    out = {}
    for side in COHORTS:
        c = doc["cohorts"][side]
        clr = c["resources"]["clear"]
        decs = c["resources"]["decisions"]
        tx_ev = obs[side]["cells"]["txcheck"]
        txpkt_ev = obs[side]["cells"]["txpkt"]
        pairs = obs[side]["pairs"]
        rx = c["rx"]

        # 1. Verify txcheck clear geometry, sequence digest, and ordering after retry join
        _need(clr["halfwords"] == cl.HISTORICAL_HALFWORDS
              and clr["bytes"] == CLEAR_BYTES
              and clr["first_offset"] == 0
              and clr["last_offset"] == CLEAR_BYTES - 2
              and clr["pcs"] == [CLEAR_PC]
              and clr["before"] != clr["after"]
              and clr["after"] == sha256(bytes(CLEAR_BYTES)).hexdigest()
              and clr["sequence"] == clear_seq,
              f"{plan}.{side}: clear geometry/hash mismatch")
        # Order: reset write < first decision < txcheck store < delay < retry decision < clear_first < clear_last
        tx_reset = tx_ev[0]
        tx_pub = tx_ev[2]
        _need(tx_reset["kind"] == "write" and tx_reset["pc"] == cl.RESET_STORE_PC
              and tx_pub["kind"] == "write" and tx_pub["pc"] == cl.TXCHECK_STORE_PC,
              f"{plan}.{side}: txcheck reset/store provenance mismatch")
        retry_joined = decs[1]["joined"]
        _need(tx_reset["order"] < decs[0]["order"] < tx_pub["order"]
              < c["resources"]["delay"][0]["order"] < decs[1]["order"]
              < retry_joined < clr["first_order"] < clr["last_order"],
              f"{plan}.{side}: clear causal order violated")

        # Confirm clear completes before SET 32 reply cut and BEFORE rx descriptor init
        set32_cuts = [s for s in c["sets"] if s["op"] == cl.TXCHECK]
        _need(len(set32_cuts) == 2 and set32_cuts[0]["side"] == "enter" and set32_cuts[1]["side"] == "reply",
              f"{plan}.{side}: SET 32 cuts missing")
        _need(set32_cuts[0]["order"] < tx_pub["order"] < clr["first_order"] < clr["last_order"] < set32_cuts[1]["order"],
              f"{plan}.{side}: clear not strictly inside SET 32 transaction")

        # Verify clear walk invariants using core clear.verify_clear_walk on the verified synthetic-order bounds
        # Note: sequence hash already proved exact (offset=0,2,...,57342, width=2, value=0) stream.
        base_step = clr["first_order"] + 1
        verified_hw = cl.verify_clear_walk(
            start=0, stop=CLEAR_BYTES, regular_halfwords=cl.HISTORICAL_HALFWORDS,
            retry_step=retry_joined, enter_step=base_step,
            exit_step=base_step + cl.HISTORICAL_HALFWORDS + 1,
            stores=((base_step + i, i * 2, 2, 0) for i in range(cl.HISTORICAL_HALFWORDS)),
        )
        _need(verified_hw == cl.HISTORICAL_HALFWORDS, f"{plan}.{side}: clear walk count mismatch")

        # 2. Verify SEPARATE later RX descriptor chain (not conflated with txcheck clear)
        _need(rx["clear_words"] == L2_CLEAR_WORDS
              and rx["ids"] == RX_IDS
              and rx["descriptor_events"] == RX_DESC_EVENTS
              and rx["observed_read_pairs"] == RX_IDS
              and rx["rx_entry"] == RX_ENTRY
              and rx["read_pcs"] == [RX_READ_PC]
              and rx["descriptor_store_pcs"] == [RX_STORE_PC]
              and rx["rings_unchanged"] is True
              and len(pairs) == RX_IDS
              and _norm_sha(pairs) == rx["pair_sequence"],
              f"{plan}.{side}: rx descriptor provenance mismatch")
        # Each pair: [id_idx, id_return_ord, txpkt_read_ord, desc_store_ord, read_pc, store_pc, token]
        _need(pairs[0][:4] == rx["first"] and pairs[-1][:4] == rx["last"],
              f"{plan}.{side}: rx first/last pair mismatch")
        _need(clr["last_order"] < set32_cuts[1]["order"] < pairs[0][1],
              f"{plan}.{side}: rx chain not strictly after txcheck clear and SET 32 reply")
        txpkt_rx_orders = [e["order"] for e in txpkt_ev if e["kind"] == "read" and e["pc"] == RX_READ_PC]
        _need(len(txpkt_rx_orders) == RX_IDS, f"{plan}.{side}: txpkt rx read count mismatch")
        prev_store = clr["last_order"]
        for i, row in enumerate(pairs):
            idx, id_ord, read_ord, store_ord, rpc, spc, tok = row
            _need(idx == i and prev_store < id_ord < read_ord < store_ord
                  and read_ord == txpkt_rx_orders[i]
                  and rpc == RX_READ_PC and spc == RX_STORE_PC and tok == rx["value"],
                  f"{plan}.{side}: rx pair {i} mismatch")
            prev_store = store_ord

        out[side] = {
            "clear_halfwords": verified_hw,
            "clear_bytes": clr["bytes"],
            "clear_pc": CLEAR_PC,
            "clear_after_retry_and_inside_set32": True,
            "rx_l2_clear_words": rx["clear_words"],
            "rx_ids_paired": len(pairs),
            "rx_descriptor_events": rx["descriptor_events"],
            "rx_strictly_after_clear": True,
        }
    return out


def check() -> dict:
    w31 = _env("W31_HERE", expect_dir=True)
    w30 = _env("W30_HERE", expect_dir=True)
    w29 = w31.parent / "2026-12-05-npu-bootstrap-delivery"
    _need(w29.is_dir(), "missing W29 directory")

    hist = cl.audit_history(cl.read_json(w29 / "WAIT.json"), cl.read_json(w30 / "RESOURCES.json"))
    _need(set(hist.get("historical", ())) == set(COHORTS) and hist.get("current_generation_verified") is False,
          "historical cross-check failed")

    clear_seq = _expected_clear_sequence()
    plans = {}
    for plan in PLANS:
        obs_path = _env(f"W31_{plan.upper()}_OBSERVATIONS")
        obs_raw = obs_path.read_bytes()
        obs = json.loads(obs_raw)
        doc = cl.read_json(w31 / f"{plan.upper()}.json")
        plans[plan] = _verify_plan(plan, doc, obs, sha256(obs_raw).hexdigest(), clear_seq)

    return {
        "scope": "offline-w31-clear-provenance",
        "physical": False,
        "historical_cross_check": "matched",
        "historical_cohorts": sorted(hist["historical"]),
        "plans": plans,
        "device_ownership": "not established",
        "device_readiness": "not established",
    }


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
