"""Proposed reset-observations/v1 journal: verify coverage and replay logical state.

Offsets/labels are local to the capture model, not physical addresses or mappings.
This module validates recorded events. It does not produce them or run a guest.
"""

import json
import re

from reset_receipts import (
    SITES, array, boolean, digest, keys, need, require_equal, sha256, text, uint,
    validate_entry, validate_park,
)

SCHEMA = "reset-observations/v1"
START = "loader-published-before-first-reset-step"
END = "closed-terminal-contexts"
ENTRY_PCS = {**SITES, "source_service": 0x84058800}
PROFILE_DIGESTS = ("loader_sha256", "observer_sha256", "control_sha256", "plan_sha256")
EVENT_FIELDS = {
    "id": ("hart", "id"),
    "descriptor": ("hart", "slot", "offset", "data"),
    "l2": ("hart", "op", "offset", "data"),
    "lock": ("hart", "name", "op", "before", "after"),
    "entry": ("hart", "site", "pc"),
    "park": ("sample", "admission", "parked"),
}


def validate_profile(profile, path):
    keys(profile, (*PROFILE_DIGESTS, "entry_pcs", "l2_bytes", "lock_names"), path)
    for key in PROFILE_DIGESTS:
        digest(profile[key], f"{path}.{key}")
    require_equal(ENTRY_PCS, profile["entry_pcs"], path + ".entry_pcs",
                  "the same exact-PC watch set (including W24 source entry) is required on both sides")
    uint(profile["l2_bytes"], path + ".l2_bytes", low=1)
    names = profile["lock_names"]
    array(names, path + ".lock_names")
    for i, name in enumerate(names):
        need(type(name) is str and re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name) is not None,
             f"{path}.lock_names[{i}]", "expected a logical lock label")
    need(bool(names) and names == sorted(set(names)), path + ".lock_names",
         "expected nonempty, distinct, lexicographically ordered lock labels")


def header(doc, target, receipt_sha256, path):
    keys(doc, ("schema", "target", "receipt_sha256", "profile", "coverage", "events",
               "l2_initial", "l2_terminal", "locks_initial", "locks_terminal"), path)
    for key, expected in (("schema", SCHEMA), ("target", target), ("receipt_sha256", receipt_sha256)):
        require_equal(expected, doc[key], f"{path}.{key}", "wrong schema or receipt binding")
    validate_profile(doc["profile"], path + ".profile")
    cov = doc["coverage"]
    p = path + ".coverage"
    keys(cov, ("start", "end", "complete", "dropped", "excluded", "counts"), p)
    for k in ("start", "end"):
        text(cov[k], f"{p}.{k}")
    boolean(cov["complete"], p + ".complete")
    uint(cov["dropped"], p + ".dropped")
    array(cov["excluded"], p + ".excluded")
    for i, region in enumerate(cov["excluded"]):
        text(region, f"{p}.excluded[{i}]")
    keys(cov["counts"], EVENT_FIELDS, p + ".counts")
    for kind, n in cov["counts"].items():
        uint(n, f"{p}.counts.{kind}")
    return [f"{p}.{key}" for key, expected in (
        ("start", START), ("end", END), ("complete", True), ("dropped", 0), ("excluded", []),
    ) if cov[key] != expected]


def _hex_bytes(raw, path, size=None):
    need(type(raw) is str and len(raw) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", raw) is not None,
         path, "expected nonempty lowercase byte hex")
    if size is not None:
        need(len(raw) == 2 * size, path, "snapshot does not cover the full declared L2 extent")
    return bytes.fromhex(raw)


def _locks(raw, names, path):
    keys(raw, names, path)
    for name, word in raw.items():
        uint(word, f"{path}.{name}")
    return dict(raw)


def verify_complete(doc, row, path):
    """Call only after header validation has found no declared coverage issues.

    Returns exact comparable values. The legacy hashes are not assumed to use
    this encoding; the journal's linkage relies on same-reset capture provenance.
    """
    profile = doc["profile"]
    size = profile["l2_bytes"]
    initial = _hex_bytes(doc["l2_initial"], path + ".l2_initial", size)
    terminal = _hex_bytes(doc["l2_terminal"], path + ".l2_terminal", size)
    l2 = bytearray(initial)
    names = profile["lock_names"]
    locks = _locks(doc["locks_initial"], names, path + ".locks_initial")
    locks_end = _locks(doc["locks_terminal"], names, path + ".locks_terminal")
    comparable = {
        "l2_initial": initial, "l2_terminal": terminal, "locks_initial": locks.copy(),
        "locks_terminal": locks_end, "event_order": [], **{k: [] for k in EVENT_FIELDS},
    }
    first, seen, parks = [], set(), []
    hits = dict.fromkeys(SITES, 0)
    events = doc["events"]
    array(events, path + ".events")
    for i, event in enumerate(events):
        p = f"{path}.events[{i}]"
        need(type(event) is dict, p, "expected event object")
        kind = event.get("kind")
        need(type(kind) is str and kind in EVENT_FIELDS, p + ".kind", "unknown event kind")
        fields = EVENT_FIELDS[kind]
        keys(event, ("seq", "kind", *fields), p)
        require_equal(i, event["seq"], p + ".seq", "event sequence must be contiguous from zero")
        payload = {key: event[key] for key in fields}
        comparable["event_order"].append(kind)
        comparable[kind].append(payload)
        if kind != "park":
            uint(event["hart"], p + ".hart", high=7)
        if kind == "id":
            uint(event["id"], p + ".id")
        elif kind == "descriptor":
            uint(event["slot"], p + ".slot")
            uint(event["offset"], p + ".offset")
            data = _hex_bytes(event["data"], p + ".data")
            need(event["offset"] + len(data) <= 1 << 64, p + ".offset", "logical record extent overflows")
        elif kind == "l2":
            op, offset = event["op"], event["offset"]
            need(op in ("read", "write"), p + ".op", "expected read or write")
            uint(offset, p + ".offset")
            data = _hex_bytes(event["data"], p + ".data")
            end = offset + len(data)
            need(end <= size, p + ".offset", "event outside the declared L2 extent")
            if op == "write":
                l2[offset:end] = data
            else:
                need(l2[offset:end] == data, p + ".data", "L2 read disagrees with replay")
        elif kind == "lock":
            name, op = event["name"], event["op"]
            need(type(name) is str and name in locks, p + ".name", "unknown logical lock")
            need(op in ("read", "write", "acquire", "failed_acquire", "release"),
                 p + ".op", "unknown logical lock operation")
            before, after = event["before"], event["after"]
            uint(before, p + ".before")
            uint(after, p + ".after")
            need(before == locks[name], p + ".before", "lock event disagrees with replay")
            need(op not in ("read", "failed_acquire") or before == after, p + ".after",
                 "a read or failed acquire cannot change the modeled word")
            locks[name] = after
        elif kind == "entry":
            hart, site, pc = event["hart"], event["site"], event["pc"]
            validate_entry(hart, site, pc, ENTRY_PCS, p)
            if site in hits:  # legacy projection; the new site is still compared in full
                hits[site] += 1
                if (hart, site) not in seen:
                    seen.add((hart, site))
                    first.append([hart, site, pc])
        else:  # park
            require_equal(len(parks), event["sample"], p + ".sample", "park sample out of order")
            sample = {key: event[key] for key in ("admission", "parked")}
            validate_park(sample, p)
            parks.append(sample)

    totals = {kind: len(comparable[kind]) for kind in EVENT_FIELDS}
    require_equal(doc["coverage"]["counts"], totals, path + ".coverage.counts", "journal counts disagree")
    for field, projection in (
        ("allocated_id_count", totals["id"]), ("descriptor_count", totals["descriptor"]),
        ("observed_sites", hits), ("first_site_per_hart", first), ("parked_samples", parks),
    ):
        require_equal(row[field], projection, f"{path}.projection.{field}", "disagrees with linked summary")
    need(l2 == terminal, path + ".l2_terminal", "full terminal L2 does not agree with replay")
    require_equal(locks_end, locks, path + ".locks_terminal", "terminal lock words disagree with replay")
    return comparable


def fingerprints(comparable):
    """Only for reporting. Comparisons operate on the exact validated values."""
    return {
        name: sha256(value if isinstance(value, bytes) else json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode("ascii")) for name, value in comparable.items()
    }
