"""Offline W31 role-04 adapter for actual host ELFs and joined session return evidence."""
from hashlib import sha256
import json
import os
from pathlib import Path
from stat import S_ISREG

import session as s

ENV = ("W31_HERE", "W30_HERE", "W31_HOST_ELFS")
PLANS = ("together", "staggered")
COHORTS = ("parent", "child")
EXPECTED_OPS = {
    "together": ("DISCOVER", "BIND", "STOP", "STATUS"),
    "staggered": ("DISCOVER", "BIND", "STOP", "STATUS", "STATUS", "STATUS"),
}
EXCHANGE_SYMBOL = "npu_linux_control_exchange"
EXCHANGE_PC = 302018896
EXCHANGE_BYTES = 364
EXCHANGE_SHA = "486b03454b5c14190ea95046860f69242ce980b551b3ec8a2f02c61077aaa59e"


def _env(name: str) -> Path:
    val = os.environ.get(name)
    if not val:
        raise s.MissingEvidence(f"missing required environment variable: {name}")
    p = Path(val)
    if not p.exists():
        raise s.MissingEvidence(f"missing required path: {name}")
    return p


def _read_regular(path: Path, label: str) -> bytes:
    try:
        st = path.stat()
    except FileNotFoundError:
        raise s.MissingEvidence(f"missing local file: {label}") from None
    except OSError:
        raise s.InvalidEvidence(f"unreadable local file: {label}") from None
    if not S_ISREG(st.st_mode):
        raise s.InvalidEvidence(f"not a regular file: {label}")
    raw = path.read_bytes()
    s.require(bool(raw), f"empty file: {label}")
    return raw


def _norm_sha(obj) -> str:
    return sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _verify_host_elfs(elf_dir: Path):
    s.require(elf_dir.is_dir(), "W31_HOST_ELFS is not a directory")
    text = {}
    for elf_name, pin in s.ELF_PINS.items():
        raw = _read_regular(elf_dir / elf_name, elf_name)
        s.require(sha256(raw).hexdigest() == pin, f"ELF pin mismatch: {elf_name}")
        module = elf_name[:-4] + ".ko"
        symbols = [name for name, span in s.SPANS.items() if span.module == module]
        if elf_name == "airoha_npu.elf":
            symbols.append(EXCHANGE_SYMBOL)
        if not symbols:
            continue
        found = s.elf_functions(raw, symbols)
        for name, (pc, data) in found.items():
            if name == EXCHANGE_SYMBOL:
                s.require(
                    (pc, len(data), sha256(data).hexdigest())
                    == (EXCHANGE_PC, EXCHANGE_BYTES, EXCHANGE_SHA),
                    "compiled symbol pin mismatch: npu_linux_control_exchange",
                )
            else:
                span = s.SPANS[name]
                s.require(
                    (pc, len(data), sha256(data).hexdigest())
                    == (span.pc, span.size, span.digest),
                    f"compiled symbol pin mismatch: {name}",
                )
            text[name] = data
    code = s._Compiled(text)
    for call in s.CALLS:
        s.check_call_word(call, code.word(call.caller, call.pc))
    return code


def _verify_session_plan(plan: str, doc: dict, *, code, pair_sha: str, pci_sha: str,
                         effects_sha: str, prior_child_norm: str) -> dict:
    s.expect(
        doc, f"{plan}",
        schema="w31-joined-session/v1",
        plan=plan,
        pair=pair_sha,
        previous_pci=pci_sha,
        previous_effects=effects_sha,
        physical=False,
        observer_state_writes=False,
    )
    cohorts = s.field(doc, "cohorts")
    s.require(isinstance(cohorts, dict) and set(cohorts) == set(COHORTS), f"{plan}: cohorts")
    out = {}
    for side in COHORTS:
        c = cohorts[side]
        s.require(c.get("prior_host") == prior_child_norm, f"{plan}.{side}: prior_host mismatch")
        pr = s.field(c, "public_return")
        s.expect(
            pr, f"{plan}.{side}.public_return",
            entry=s.SPANS[s.SESSION].pc,
            caller=s.MT76,
            caller_resume=s.PUBLIC.link,
            result=0,
            sp_restored=True,
            outer_locks_restored=True,
            endpoint_entered=False,
            primary_returned=False,
        )
        ret_pc = s.field(pr, "ret")
        s.require(s.SPANS[s.SESSION].owns_word(ret_pc), f"{plan}.{side}: ret outside session")
        s.require(code.word(s.SESSION, ret_pc) == s.RET_X30, f"{plan}.{side}: ret is not RET x30")
        ex = s.field(pr, "exchange")
        s.expect(ex, f"{plan}.{side}.exchange", pc=EXCHANGE_PC, bytes=EXCHANGE_BYTES, sha256=EXCHANGE_SHA)

        completed = s.field(pr, "completed_controls")
        want_ops = EXPECTED_OPS[plan]
        s.require(isinstance(completed, list) and len(completed) == len(want_ops),
                  f"{plan}.{side}: completed_controls count")
        for idx, (row, want_op) in enumerate(zip(completed, want_ops)):
            s.expect(
                row, f"{plan}.{side}.completed_controls[{idx}]",
                operation=want_op,
                entry=EXCHANGE_PC,
                result=0,
                sp_restored=True,
            )
            cpc = s.field(row, "call_pc")
            link = s.field(row, "link")
            word = s.field(row, "word")
            s.require(link == cpc + 4 and s.SPANS[s.SESSION].owns_word(cpc), f"{plan}.{side}: call_pc/link")
            s.require(code.word(s.SESSION, cpc) == word, f"{plan}.{side}: compiled BL word mismatch")
            s.require(s.bl_target(cpc, word) == EXCHANGE_PC, f"{plan}.{side}: BL target mismatch")

        sets = s.field(c, "set_frames")
        s.require(isinstance(sets, list) and len(sets) == 6, f"{plan}.{side}: set_frames count")
        s.require(tuple(r["api"] for r in sets) == (18, 32, 8, 23, 7, 12), f"{plan}.{side}: SET API order")

        out[side] = {
            "entry": pr["entry"],
            "ret": ret_pc,
            "caller": pr["caller"],
            "caller_resume": pr["caller_resume"],
            "result": pr["result"],
            "completed_controls": len(completed),
            "operations": list(want_ops),
            "endpoint_entered": pr["endpoint_entered"],
            "primary_returned": pr["primary_returned"],
            "sp_restored": pr["sp_restored"],
            "outer_locks_restored": pr["outer_locks_restored"],
        }
    return out


def check() -> dict:
    w31 = _env("W31_HERE")
    w30 = _env("W30_HERE")
    elf_dir = _env("W31_HOST_ELFS")

    host = s.read_json(w30 / "HOST.json")
    pci = s.read_json(w30 / "PCI.json")
    outer = s.read_json(w30 / "OUTER_BOUNDARY.json")
    s.check_host(host)
    w30_summary = s.check_w30(pci, outer)
    code = _verify_host_elfs(elf_dir)

    pair_sha = sha256(_read_regular(w31 / "PAIR.json", "W31 PAIR.json")).hexdigest()
    pci_sha = sha256(_read_regular(w30 / "PCI.json", "W30 PCI.json")).hexdigest()
    effects_sha = sha256(_read_regular(w30 / "EFFECTS.json", "W30 EFFECTS.json")).hexdigest()
    prior_child_norm = _norm_sha(pci["cohorts"]["child"])

    plans = {}
    for plan in PLANS:
        doc = s.read_json(w31 / f"{plan.upper()}.json")
        plans[plan] = _verify_session_plan(
            plan, doc, code=code, pair_sha=pair_sha, pci_sha=pci_sha,
            effects_sha=effects_sha, prior_child_norm=prior_child_norm,
        )

    return {
        "scope": "offline-w31-public-session-return",
        "physical": False,
        "elf_pins_verified": len(s.ELF_PINS),
        "static_call_sites_verified": len(s.CALLS),
        "historical_w30_verified": True,
        "historical_w30_cohorts": sorted(w30_summary.keys()),
        "plans": plans,
        "endpoint_entered": False,
        "primary_returned": False,
    }


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
