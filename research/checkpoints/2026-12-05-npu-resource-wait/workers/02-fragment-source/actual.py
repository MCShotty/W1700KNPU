"""Offline W31 role-02 qualification of the mounted static evidence.

Run check() or python3 actual.py in the host's artifact environment. The
retained reference.py supplies the strict original-fragment and RV32 checks.
"""

import json
import os
from pathlib import Path

import reference as ref


ELF_PINS = {
    "W31_STOCK_ELF": "reference_elf",         # canonical original decisions
    "W31_REFERENCE_ELF": "independent_elf",  # role-02 assembly
    "W31_ELF": "candidate_elf",
}
CODE_ROLES = ("W31_PARENT_CODE", "W31_CHILD_CODE", "W31_SHIPPING_CODE")
OWNER = "2026-12-05-npu-pool-setup"
BUILDER = ".setup_builder"
# PAIR.build.sections and PAIR.build.symbols, ordered by virtual address.
LAYOUT = (
    (".rw_first", "w31_first", ref.FIRST, 4),
    (".rw_retry", "w31_retry", ref.RETRY, 4),
    (".rw_route", "w31_wait_route", ref.ROUTE, 44),
    (".rw_text", "w31_read_resident", ref.ROUTE + 44, 10),
)


def _object(doc, label, *keys):
    location = ".".join((label, *keys))
    for key in keys:
        ref.need(isinstance(doc, dict) and key in doc, f"{location}: missing record")
        doc = doc[key]
    ref.need(isinstance(doc, dict), f"{location}: expected a JSON object")
    return doc


def _match(doc, label, **expected):
    for key, value in expected.items():
        ref.need(isinstance(doc, dict) and doc.get(key) == value,
                 f"{label}: {key} does not match the checked evidence")


def _read_json(path, label):
    raw, _ = ref.read_artifact(path, label)
    try:
        doc = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise ref.InvalidEvidence(f"{label}: invalid JSON") from exc
    return _object(doc, label), ref.sha(raw)


def _candidate(build, elf_data, parent, child):
    """Bind the ELF sections to CODE, then account for the entire flat edit."""
    ref.need(len(parent) == len(child), "W31: flat CODE length differs from W30")
    ref.need(not any(ref.flat_at(parent, "W30 route island", ref.ROUTE, 2048)),
             "W30: the documented island is not zero-filled")
    elf = ref.Elf32(elf_data, "W31_ELF")
    sections = _object(build, "PAIR.build", "sections")
    ref.need(set(sections) == {name for name, _, _, _ in LAYOUT},
             "PAIR: unexpected W31 section set")
    verified, bodies = {}, {}
    cursor = changed = 0
    for name, symbol, pc, size in LAYOUT:
        matches = [s for s in elf.sections if s.name == name.encode("ascii")]
        ref.need(len(matches) == 1 and (matches[0].vma, matches[0].size) == (pc, size),
                 f"W31_ELF: wrong or ambiguous {name} extent")
        body = elf.code_at(pc, size)
        digest = ref.sha(body)
        _match(sections[name], f"PAIR {name}", pc=pc, bytes=size, sha256=digest)
        _match(_object(build, "PAIR.build", "symbols", symbol), f"PAIR {symbol}",
               pc=pc, bytes=size)
        ref.need(body == ref.flat_at(child, "W31 CODE", pc, size),
                 f"W31 CODE: {name} differs from W31_ELF")
        off = pc - ref.BASE
        ref.need(cursor <= off and parent[cursor:off] == child[cursor:off],
                 f"W31 CODE: difference outside the linked sections before {name}")
        changed += sum(a != b for a, b in zip(parent[off:off + size], body))
        cursor = off + size
        verified[name] = {"pc": pc, "bytes": size, "sha256": digest}
        bodies[name] = body
    ref.need(parent[cursor:] == child[cursor:],
             "W31 CODE: difference outside the linked sections after the island")
    _match(build, "PAIR.build", different_code_bytes=changed)
    return verified, bodies, changed


def _qualify_redirects(source, parent, bodies, originals):
    redirects = []
    for frag, decoded in zip(ref.FRAGMENTS, originals):
        key = frag.name[len(".rw_"):]
        body = bodies[frag.name]
        target = ref.jal_target(int.from_bytes(body, "little"), frag.pc, 0, "W31_ELF")
        ref.need(target == ref.ROUTE, f"W31_ELF: {frag.name} does not jump to w31_wait_route")
        taken, fallthrough = (int(decoded[k], 16) for k in ("taken", "fallthrough"))
        zero, nonzero = (fallthrough, taken) if frag.nonzero else (taken, fallthrough)
        original_hash = ref.sha(ref.flat_at(parent, "W30 CODE", frag.pc, 4))
        candidate_hash = ref.sha(body)
        _match(_object(source, "SOURCE", "fragments", key), f"SOURCE {key}",
               pc=frag.pc, bytes=4, original=original_hash, candidate=candidate_hash,
               zero=zero, nonzero=nonzero)
        decoded.update(load="c.lw a5,0(s0)", sha256=original_hash,
                       zero=hex(zero), nonzero=hex(nonzero))
        redirects.append({"section": frag.name, "pc": hex(frag.pc), "bytes": 4,
                          "instruction": "jal x0", "target": hex(target),
                          "symbol": "w31_wait_route", "sha256": candidate_hash})
    return redirects


def _qualify_owner(here, source, build, parent, child, summary):
    ancestor, _ = _read_json(here.parent / OWNER / "PAIR.json", "W28 PAIR")
    section = _object(ancestor, "W28 PAIR", "build", "sections", BUILDER)
    _match(section, "W28 PAIR .setup_builder", pc=ref.W28_START, bytes=ref.W28_SIZE,
           sha256=summary["before_sha256"])
    pc, size = section["pc"], section["bytes"]
    before = ref.flat_at(parent, "W30 .setup_builder", pc, size)
    after = ref.flat_at(child, "W31 .setup_builder", pc, size)
    sites = [frag.pc for frag in ref.FRAGMENTS]
    allowed = {site + i for site in sites for i in range(4)}
    changed = {pc + i for i, (a, b) in enumerate(zip(before, after)) if a != b}
    ref.need(changed == allowed, "W28 overlap: changed bytes are not exactly the two pairs")
    facts = dict(generation=OWNER, section=BUILDER, pc=pc, bytes=size,
                 before=ref.sha(before), after=ref.sha(after), sites=sites,
                 changed=len(changed), unchanged_outside=size - len(allowed))
    ordering, _ = _read_json(here / "ORDERING.json", "W31 ORDERING")
    for label, doc in (("SOURCE", source), ("PAIR.build", build), ("ORDERING", ordering)):
        _match(_object(doc, label, "superseded"), f"{label}.superseded", **facts)
    for role, digest_key in (("parent", "before"), ("child", "after")):
        hashes = _object(ordering, "ORDERING", "cohorts", role, "prior_sections", OWNER)
        _match(hashes, f"ORDERING {role} W28", **{BUILDER: facts[digest_key]})
    summary.update(generation=OWNER, section=BUILDER, bytes=size, changed=len(changed))


def check():
    """Return a JSON-safe report; missing or inconsistent evidence raises."""
    roles = (*ELF_PINS, *CODE_ROLES)
    paths = {role: os.environ.get(role) for role in ("W31_HERE", *roles)}
    missing = [role for role, path in paths.items() if not path]
    if missing:
        raise ref.MissingEvidence("missing artifact path: " + ", ".join(missing))
    here = Path(paths["W31_HERE"])
    source, _ = _read_json(here / "SOURCE.json", "W31 SOURCE")
    pair, pair_digest = _read_json(here / "PAIR.json", "W31 PAIR")
    _match(source, "SOURCE", pair=pair_digest, physical=False)
    build = _object(pair, "PAIR", "build")

    files = {role: ref.read_artifact(paths[role], role) for role in roles}
    ref.need(len({identity for _, identity in files.values()}) == len(roles),
             "W31: distinct binary evidence roles alias one file")
    data = {role: raw for role, (raw, _) in files.items()}
    digests = {role: ref.sha(raw) for role, raw in data.items()}
    for role, pin in ELF_PINS.items():
        ref.need(digests[role] == source.get(pin), f"{role}: SHA-256 differs from SOURCE.{pin}")
    ref.need(digests["W31_STOCK_ELF"] != digests["W31_REFERENCE_ELF"],
             "W31: canonical and independent original ELF file digests must differ")
    _match(build, "PAIR.build", reference_elf=digests["W31_STOCK_ELF"],
           elf=digests["W31_ELF"], code=digests["W31_CHILD_CODE"],
           parent_code=digests["W31_PARENT_CODE"])
    parent, child, shipping = (data[role] for role in CODE_ROLES)

    report = ref.verify(data["W31_REFERENCE_ELF"], shipping, parent,
                        stock=data["W31_STOCK_ELF"], child=child, pinned=True)
    delay = report["delay"]
    _match(_object(source, "SOURCE", "delay"), "SOURCE.delay",
           pc=int(delay["call_pc"], 16), target=int(delay["direct_target"], 16),
           link=int(delay["link_pc"], 16), argument=delay["argument_a0"])
    sections, bodies, changed = _candidate(build, data["W31_ELF"], parent, child)
    redirects = _qualify_redirects(source, parent, bodies, report["fragments"])
    _qualify_owner(here, source, build, parent, child, report["setup_builder"])
    report.update(pair_sha256=pair_digest, physical=False, candidate={
        "elf_sha256": digests["W31_ELF"], "code_sha256": digests["W31_CHILD_CODE"],
        "different_code_bytes": changed, "sections": sections, "redirects": redirects,
    })
    return report


if __name__ == "__main__":
    try:
        print(json.dumps(check(), sort_keys=True))
    except ref.MissingEvidence as exc:
        print(json.dumps({"status": "missing", "reason": str(exc)}))
        raise SystemExit(2)
    except ref.InvalidEvidence as exc:
        print(json.dumps({"status": "invalid", "reason": str(exc)}))
        raise SystemExit(1)
