"""Strict, read-only schema/provenance helpers for reset_compare (standard library)."""

import hashlib
import json
import re

W23_SCHEMA = "w23-band-cold/v1"
W23_SCOPE = "three-loader-resets/closed-worker/normal-cpu-only"
# Proposed schema and scope, not a claim that a W24 receipt exists in the catalogue.
W24_SCHEMA = "w24-normal-reset/v1"
W24_SCOPE = "one-loader-reset/closed-worker/normal-cpu-only"
FLAGS = ("physical", "forced_ready", "observer_writes")
COHORTS = ("w22", "publisher", "forward")
HARTS = tuple(str(i) for i in range(8))
POLL_PC = 2214854834

# Guest code PCs from s1, not hardware endpoints. `rx_service` is not gate[0].
SITES = {
    "gate_core2_idle": 2214877604,
    "gate_core2_idle_site": 2214653158,
    "gate_core2_outer": 2214877304,
    "gate_core2_outer_site": 2214653122,
    "gate_core2_startup": 2214876996,
    "gate_core2_startup_site": 2214653054,
    "hart2_entry": 2214653450,
    "original_publish": 2214654388,
    "original_writer": 2214654442,
    "rx_service": 0x84009DA4,
    "source_publish": 0x84057200,
    "source_writer": 0x84057400,
    "worker": 2214653000,
}
STARTUP = ("hart2_entry", "worker", "gate_core2_startup_site", "gate_core2_startup")
FIRST = [[2, site, SITES[site]] for site in STARTUP]
HITS = {site: int(site in STARTUP) for site in SITES}
PARKED = [{"admission": 0, "parked": [1] * 8} for _ in range(5)]
ROW_FIELDS = (
    "pre", "allocated_id_count", "descriptor_count", "descriptor_events",
    "pop_port_trace", "l2", "first_site_per_hart", "observed_sites",
    "gate", "initializers", "parked_samples", "terminal_pcs",
)


class ReceiptError(ValueError):
    def __init__(self, path, reason):
        super().__init__(f"{path}: {reason}")
        self.path, self.reason = path, reason


def need(condition, path, reason):
    if not condition:
        raise ReceiptError(path, reason)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def decode(raw, path):
    """Use exact bytes for links; reject ambiguous JSON and non-integral numbers."""
    need(type(raw) is bytes, path, "expected UTF-8 JSON bytes")

    def object_pairs(pairs):
        obj = {}
        for k, v in pairs:
            need(k not in obj, path, "duplicate JSON member")
            obj[k] = v
        return obj

    def not_integer(_):
        raise ReceiptError(path, "fractions, exponents and non-finite numbers are not allowed")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=object_pairs,
                          parse_float=not_integer, parse_constant=not_integer)
    except ReceiptError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ReceiptError(path, "invalid UTF-8 JSON or excessive nesting/number size") from exc


def keys(value, fields, path):
    need(type(value) is dict, path, "expected object")
    expected = set(fields)
    if expected - value.keys():
        raise ReceiptError(f"{path}.{min(expected - value.keys())}", "missing required member")
    need(value.keys() == expected, path, "unexpected member(s) for this schema")


def array(value, path, length=None):
    need(type(value) is list, path, "expected array")
    if length is not None:
        need(len(value) == length, path, f"expected exactly {length} elements")


def uint(value, path, low=0, high=(1 << 64) - 1):
    need(type(value) is int and low <= value <= high, path,
         f"expected integer in [{low}, {high}]")


def digest(value, path):
    need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None,
         path, "expected lowercase SHA-256 hex")


def boolean(value, path):
    need(type(value) is bool, path, "expected JSON boolean")


def text(value, path):
    need(type(value) is str and bool(value), path, "expected nonempty string")


def first_difference(a, b, path):
    """First typed difference, ignoring object key order but not array order."""
    if type(a) is not type(b):
        return path
    if isinstance(a, dict):
        for key in sorted(a.keys() | b.keys()):
            at = f"{path}.{key}"
            if key not in a or key not in b:
                return at
            diff = first_difference(a[key], b[key], at)
            if diff is not None:
                return diff
        return None
    if isinstance(a, list):
        for i, (x, y) in enumerate(zip(a, b)):
            diff = first_difference(x, y, f"{path}[{i}]")
            if diff is not None:
                return diff
        return None if len(a) == len(b) else f"{path}[{min(len(a), len(b))}]"
    return None if a == b else path


def require_equal(expected, actual, path, why):
    diff = first_difference(expected, actual, path)
    if diff is not None:
        raise ReceiptError(diff, why)


def validate_pre(pre, path):
    keys(pre, ("code", "runtime_data"), path)
    for label, obj in pre.items():
        p = f"{path}.{label}"
        keys(obj, ("base", "bytes", "sha256"), p)
        uint(obj["base"], p + ".base")
        uint(obj["bytes"], p + ".bytes", low=1)
        need(obj["base"] + obj["bytes"] <= 1 << 64, p, "segment extent overflows")
        digest(obj["sha256"], p + ".sha256")


def validate_park(sample, path):
    keys(sample, ("admission", "parked"), path)
    uint(sample["admission"], path + ".admission")
    array(sample["parked"], path + ".parked", 8)
    for i, value in enumerate(sample["parked"]):
        uint(value, f"{path}.parked[{i}]")


def validate_entry(hart, site, pc, sites, path):
    uint(hart, path + ".hart", high=7)
    need(type(site) is str and site in sites, path + ".site", "unknown monitored site")
    uint(pc, path + ".pc")
    need(pc == sites[site], path + ".pc", "entry PC is not the declared site PC")


def validate_row(row, sites, path):
    keys(row, ROW_FIELDS, path)
    validate_pre(row["pre"], path + ".pre")
    for name in ("allocated_id_count", "descriptor_count"):
        uint(row[name], f"{path}.{name}")
    for name in ("descriptor_events", "l2", "pop_port_trace"):
        digest(row[name], f"{path}.{name}")
    keys(row["terminal_pcs"], HARTS, path + ".terminal_pcs")
    for hart, pc in row["terminal_pcs"].items():
        uint(pc, f"{path}.terminal_pcs.{hart}")
    array(row["parked_samples"], path + ".parked_samples", 5)
    for i, sample in enumerate(row["parked_samples"]):
        validate_park(sample, f"{path}.parked_samples[{i}]")

    hits = row["observed_sites"]
    keys(hits, sites, path + ".observed_sites")
    for site, count in hits.items():
        uint(count, f"{path}.observed_sites.{site}")
    first = row["first_site_per_hart"]
    array(first, path + ".first_site_per_hart")
    seen = set()
    first_counts = dict.fromkeys(sites, 0)
    for i, triplet in enumerate(first):
        p = f"{path}.first_site_per_hart[{i}]"
        array(triplet, p, 3)
        hart, site, pc = triplet
        validate_entry(hart, site, pc, sites, p)
        need((hart, site) not in seen, p, "repeated hart/site first hit")
        seen.add((hart, site))
        first_counts[site] += 1
    for site, n in first_counts.items():
        need(n <= hits[site] and bool(n) == bool(hits[site]), f"{path}.observed_sites.{site}",
             "site count and hart/site first hits disagree")

    # Preserve the order and all fields of the native call records.
    for field, labels, tag, extra in (
        ("gate", ("public", "gate_call", "gate"), "label", ()),
        ("initializers", ("fill", "anchors", "strided", "lookup", "lookup", "ids", "rx"),
         "role", ("args", "returned")),
    ):
        array(row[field], f"{path}.{field}", len(labels))
        for i, (record, label) in enumerate(zip(row[field], labels)):
            p = f"{path}.{field}[{i}]"
            keys(record, (tag, "pc", "sp", "ra", *extra), p)
            require_equal(label, record[tag], f"{p}.{tag}", "unexpected call record")
            for k in ("pc", "sp", "ra"):
                uint(record[k], f"{p}.{k}")
            if extra:
                uint(record["returned"], p + ".returned")
                array(record["args"], p + ".args")
                for j, arg in enumerate(record["args"]):
                    uint(arg, f"{p}.args[{j}]")


def validate_native(doc, w24=False):
    path = "w24" if w24 else "w23"
    links = ("w23_boot", "parent_full_pair", "publication") if w24 else (
        "publisher_pair", "full_pair", "w22_boot")
    body = ("reset",) if w24 else ("cohorts",)
    keys(doc, ("schema", "scope", "sites", *FLAGS, *links, *body), path)
    require_equal(W24_SCHEMA if w24 else W23_SCHEMA, doc["schema"], path + ".schema",
                  "unsupported receipt schema")
    require_equal(W24_SCOPE if w24 else W23_SCOPE, doc["scope"], path + ".scope",
                  "not a normal closed loader reset receipt")
    for name in links:
        digest(doc[name], f"{path}.{name}")
    for name in FLAGS:
        boolean(doc[name], f"{path}.{name}")
    keys(doc["sites"], SITES, path + ".sites")
    for site, pc in doc["sites"].items():
        uint(pc, f"{path}.sites.{site}")
    if w24:
        validate_row(doc["reset"], doc["sites"], "w24.reset")
        return doc["reset"]

    require_equal(SITES, doc["sites"], "w23.sites", "not the checkpoint's exact-PC hook table")
    keys(doc["cohorts"], COHORTS, "w23.cohorts")
    for name in COHORTS:
        validate_row(doc["cohorts"][name], SITES, f"w23.cohorts.{name}")
    base = doc["cohorts"]["forward"]
    for name in ("w22", "publisher"):
        for field in ROW_FIELDS:
            if field != "pre":
                require_equal(base[field], doc["cohorts"][name][field], f"w23.cohorts.{name}.{field}",
                              "W23 cohorts differ outside pre, contrary to s2")
    for field, expected in (("first_site_per_hart", FIRST), ("observed_sites", HITS),
                            ("parked_samples", PARKED)):
        require_equal(expected, base[field], f"w23.cohorts.forward.{field}",
                      "not the checkpoint's before-service closed reset")
    require_equal(POLL_PC, base["terminal_pcs"]["2"], "w23.cohorts.forward.terminal_pcs.2",
                  "hart 2 is not at the checkpoint poll PC")
    return base


def validate_admission(doc, boot, boot_sha256):
    """Use only s3's actual_resets cross-reference, not its separate earlier window."""
    keys(doc, ("actual_resets", "boot", "conditions", "earlier_window", "physical",
               "selected_gate_receipt", "static_vs_original"), "admission")
    require_equal(boot_sha256, doc["boot"], "admission.boot", "does not link to W23 BOOT bytes")
    require_equal(False, doc["physical"], "admission.physical", "not nonphysical")
    keys(doc["actual_resets"], COHORTS, "admission.actual_resets")
    for name in COHORTS:
        info = doc["actual_resets"][name]
        p = f"admission.actual_resets.{name}"
        keys(info, ("before_service", "code", "hart2_poll", "observed"), p)
        row = boot["cohorts"][name]
        for field, expected in (("before_service", True), ("code", row["pre"]["code"]["sha256"]),
                                ("hart2_poll", row["terminal_pcs"]["2"]),
                                ("observed", row["first_site_per_hart"])):
            require_equal(expected, info[field], f"{p}.{field}", "actual_resets disagrees with BOOT")
