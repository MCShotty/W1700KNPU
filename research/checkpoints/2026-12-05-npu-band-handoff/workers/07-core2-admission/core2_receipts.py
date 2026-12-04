"""Validate projected fields of the public s6--s10 receipts, not new runs."""

import hashlib
import json
import os
from pathlib import Path
import re


class CheckError(ValueError):
    """Input does not support the selected report."""


def need(condition, field, detail):
    if not condition:
        raise CheckError(f"{field}: {detail}")


CODE_PINS = {
    "parent": "e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54",
    "tx7": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "retail": "e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643",
}
RECEIPT_PATHS = {
    "s6": ("W23_BOOT", "research/checkpoints/2026-12-05-npu-buffer-ownership/BOOT.json"),
    "s7": ("W23_GATE_OWNER", "research/checkpoints/2026-12-04-npu-cold-admission/GATE_OWNER.json"),
    "s8": ("W23_RUNTIME", "research/checkpoints/2026-12-05-npu-buffer-ownership/RUNTIME.json"),
    "s9": ("W23_PAIR", "research/checkpoints/2026-12-05-npu-band-handoff/PAIR.json"),
    "s10": ("W23_FULL_PAIR", "research/checkpoints/2026-12-05-npu-band-handoff/FULL_PAIR.json"),
}
W22_PAIR = "21c919a4d1e60e1b8762c670875f88db784d1f3ed41cad29a9942625385253ae"
OLDER_CODE = "9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e"
SOURCE_LOCK = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"
PCS = {
    "bound": 2214883738,
    "gate_call": 2214650746,
    "gate_return": 2214650750,
    "npu_admission_idle": 2214856148,
    "npu_admission_open": 2214856354,
    "npu_barrier_arm": 2214855628,
    "npu_barrier_poll": 2214854834,
    "npu_barrier_prepare": 2214855468,
    "npu_barrier_release": 2214855512,
    "publish": 2214884494,
    "same": 2214884016,
    "sample": 2214883970,
    "start_store": 2214650762,
    "valid": 2214884072,
    "w1700k_cold_ring_gate": 2214883328,
    "wrapper": 2214650672,
}
ENTRIES = dict.fromkeys(PCS, 0)
ENTRIES.update(wrapper=1, gate_call=1, w1700k_cold_ring_gate=1, npu_barrier_poll=9)
OWNER_WINDOW = ("before first wire callback through terminal sampling; excludes pre-wire execution "
                "and Python instruction/MMIO hooks during isolated accelerated RRO slices")
OWNER_ADMISSION = {"active": 0, "closed": 1, "deferred": [0] * 6, "fault": 0}
OWNER_BARRIER = {
    "armed": 0, "drained": [0] * 5, "fault": 0, "parked": [1] * 8,
    "prepared": 0, "ready": [0] * 8, "released": 0, "request": 1,
}
OWNER_WORKER = {"feature": 0, "mode": 3, "service": 1, "start": 0}
OWNER_TERMINAL = {
    "admission": OWNER_ADMISSION, "barrier": OWNER_BARRIER,
    "bootstrap": {"failed": 0, "inflight": 0, "magic": 827347778, "retained_mask": 30, "step": 6},
    "cache": dict.fromkeys(("count0", "count1", "rx0", "rx1", "tx0", "tx1"), 0),
    "session": dict.fromkeys(("admission_nonce_match", "boot_nonzero", "nonce_nonzero",
                             "setup_boot_match", "setup_nonce_match"), True),
    "setup": {"completed": 131071, "endpoint_base": 536870912, "endpoint_bytes": 1048576,
              "failed": 0, "inflight": 0},
    "worker": OWNER_WORKER,
}


def field(obj, name, path):
    need(type(obj) is dict and name in obj, f"{path}.{name}", "missing object field")
    return obj[name]


def equal(got, expected, path):
    # JSON booleans are not register words; Python's True == 1 is too permissive.
    need(type(got) is type(expected), path, f"expected {type(expected).__name__}")
    if type(expected) is dict:
        need(got.keys() == expected.keys(), path, "unexpected object keys")
        for key, val in expected.items():
            equal(got[key], val, f"{path}.{key}")
    elif type(expected) is list:
        need(len(got) == len(expected), path, f"expected {len(expected)} elements")
        for i, val in enumerate(expected):
            equal(got[i], val, f"{path}[{i}]")
    else:
        need(got == expected, path, "does not match selected evidence")
    return got


def project(obj, expected, path):
    return {name: equal(field(obj, name, path), val, f"{path}.{name}")
            for name, val in expected.items()}


def read_json(raw, sid):
    def unique(pairs):
        doc = {}
        for key, val in pairs:
            need(key not in doc, sid, "duplicate JSON member")
            doc[key] = val
        return doc

    def not_json(_token):
        raise ValueError("non-JSON numeric constant")

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=not_json)
    except CheckError:
        raise
    except (ValueError, RecursionError) as exc:
        raise CheckError(f"{sid}: malformed JSON") from exc
    need(type(value) is dict, sid, "receipt must be an object")
    return value


def receipt_files(root=None):
    files = {sid: Path(os.environ[env]) for sid, (env, _) in RECEIPT_PATHS.items() if os.environ.get(env)}
    remaining = {sid: rel for sid, (_, rel) in RECEIPT_PATHS.items() if sid not in files}
    if remaining:
        if root is None and os.environ.get("W23_ROOT"):
            root = os.environ["W23_ROOT"]
        if root is None:
            here = Path(__file__).resolve().parent
            cwd = Path.cwd()
            search = (cwd, *cwd.parents, here, *here.parents, Path("/shared"))
            root = next((p for p in search if all((p / rel).is_file() for rel in remaining.values())), None)
        need(root is not None, "receipts", "set W23_ROOT or specify the named receipt paths")
        files.update({sid: Path(root) / rel for sid, rel in remaining.items()})
    return files


def load_receipts(root=None):
    docs, hashes = {}, {}
    files = receipt_files(root)
    for sid in RECEIPT_PATHS:
        raw = files[sid].read_bytes()
        docs[sid] = read_json(raw, sid)
        hashes[sid] = hashlib.sha256(raw).hexdigest()
    return docs, hashes


def natural_owner(doc):
    """Specific TX7 receipt. No extrapolation of PC counts to all harts/time."""
    owner = project(doc, {
        "schema": "selected-cold-gate-owner/v1", "code": CODE_PINS["tx7"], "physical": False,
        "gate_elf": "4f5e632c9cb981f7efd8024c36103f044034e6ae3830282b5370331f34b9d65e",
        "source_lock": SOURCE_LOCK,
        "stage_capture": "5381f190960fb1a7def322c89804e8c14253c232c962465091d0095c02117853",
        "wire": "fef062c77a8b40dfd78c51b2546fe6103c6c7feaadf7caf65c9a5634948558f5",
        "matched": 339, "terminal_sequences": {"control": 333, "setup": 333},
        "observer_guest_writes": False, "observer_mmio_reads": False,
        "observed_adapter_accesses": [], "window": OWNER_WINDOW,
        "pcs": PCS, "observed_pc_entries": ENTRIES, "terminal": OWNER_TERMINAL,
    }, "s7")
    anchor = field(field(doc, "anchors", "s7"), "1", "s7.anchors")
    first = project(field(anchor, "after", "s7.anchors.1"), {
        "admission": OWNER_ADMISSION,
        "barrier": {**OWNER_BARRIER, "parked": [0] * 8},
        "worker": {"feature": 0, "mode": 0, "service": 0, "start": 0},
    }, "s7.anchors.1.after")
    entries = owner["observed_pc_entries"]
    return {
        **owner, "receipt": "s7", "anchor_1_after_selected_fields": first,
        "selected_pcs_with_entries": [k for k in sorted(entries) if entries[k] > 0],
        "selected_pcs_without_entries_in_window": [k for k in sorted(entries) if entries[k] == 0],
        "park_interpretation": {
            "semantics": "sampled barrier words, not instruction-retirement records",
            "hart2_word_index": 2,
            "hart2_word_at_terminal": owner["terminal"]["barrier"]["parked"][2],
            "hart2_startup_entry": "not established by this receipt",
            "hart2_worker_entry_or_park_pc": "not established by this receipt",
            "writer_or_retirement_provenance_of_parked_words": "not established by this receipt",
        },
        "execution_interpretation": {
            "wrapper_and_gate_poll": "selected PC entries observed in a nonphysical run",
            "gate_return_start_store_and_open": "no entries counted at the selected PCs in the observed window",
            "admission_at_terminal": "sampled closed and inactive; barrier neither armed nor released",
            "mode": "sampled f8 mode is not the worker's f9 load; it does not establish f9 or fa at any worker read",
            "later_worker_calls": "natural execution of the ring-credit or service sites is not established",
            "scope": "zero counts/empty access list do not cover excluded periods or unmonitored PCs",
            "device_outcomes": "no inference of permission, hardware grant, IRQ, DMA or engine retirement",
        },
    }


def boot_context(doc, cold_call):
    identity = project(doc, {
        "pair": W22_PAIR, "physical": False,
        "parent_boot": "c7a00b5adc5500a5996af9d097dfccf6bd1cae1e5ed9e77a2be5a558bfb37301",
    }, "s6")
    # Select the unique boot-comparison block by its shape, never the separate
    # 'pops' block (which also has 'parent'/'child' labels).
    blocks = [k for k, v in doc.items() if type(v) is dict and all(
        type(v.get(role)) is dict and {"closed_samples", "gate", "coordinator"} <= v[role].keys()
        for role in ("parent", "child"))]
    need(len(blocks) == 1, "s6", "expected a unique coordinator/gate/closed-samples block")
    block = blocks[0]
    pops = project(field(field(doc, "pops", "s6"), "child", "s6.pops"), {
        "call": 2214943794, "entry": 2214948864,
        "counts": {"call": 2048, "entry": 2048, "return": 2048}, "hardware_grant_observed": False,
    }, "s6.pops.child")
    runs = {}
    for role in ("parent", "child"):
        path = f"s6.{block}.{role}"
        raw = doc[block][role]
        coordinator = project(raw["coordinator"], {
            "hart": 0, "reset_pc": "0x8400420a", "discovered": True, "queried": True,
        }, path + ".coordinator")
        gate = equal(raw["gate"], [
            {"label": "public", "pc": PCS["wrapper"], "ra": 2214592884, "sp": 2214731216},
            {"label": "gate_call", "pc": cold_call["pc"], "ra": 2214942212, "sp": 2214731200},
            {"label": "gate", "pc": cold_call["target"], "ra": cold_call["link"], "sp": 2214731200},
        ], path + ".gate")
        raw_samples = raw["closed_samples"]
        samples_path = path + ".closed_samples"
        need(type(raw_samples) is list and raw_samples, samples_path, "expected recorded samples")
        if role == "parent":
            need(len(raw_samples) == 5, samples_path, "expected the five parent samples")
        samples = []
        for i, sample in enumerate(raw_samples):
            sample_path = f"{samples_path}[{i}]"
            admission = equal(field(sample, "admission", sample_path), 0, sample_path + ".admission")
            parked = field(sample, "parked", sample_path)
            need(type(parked) is list and len(parked) == 8 and all(type(w) is int and w in (0, 1) for w in parked),
                 sample_path + ".parked", "expected eight per-hart integer words")
            if role == "parent" or i == len(raw_samples) - 1:
                equal(parked, [1] * 8, sample_path + ".parked")
            samples.append({"admission": admission, "parked": parked})
        runs[role] = {"gate": gate, "closed_samples": samples, "coordinator": coordinator}
    return {
        **identity, "receipt": "s6", "comparison_key": block, "runs": runs, "child_startup_pop": pops,
        "scope": "hart-0 boot comparison; child is W22, receipt parent is not TX7; no hart-2 PC attribution",
    }


RUNTIME_WINDOW_PINS = {
    "caller": [2214632868, 2214633416, "efa6050378dcba45d1eadd91b63a65f3de449177ce9d20c164c691688e5d0670"],
    "original_pop": [2214611990, 2214612172, "09ee685408d9d21cdadfcfe40d7c7c6555f9e79c2489004a051761ae2953773b"],
    "source_start_c_jalr": [2214943794, 2214943796, "c48349b1e4a8e7d3efb30b6a45a03956ca5d59cd8ab44c221cb5085ec4a5e567"],
}


def runtime_context(doc, calls, w22_span):
    pop = calls["original_id_pop"]
    link = pop["link"]
    identity = project(doc, {
        "physical": False, "device_irq": False, "modeled_hart_id": True, "pair": W22_PAIR,
        "original_pop": pop["target"], "runtime_return": link, "startup_return": 2214943796,
    }, "s8")
    runtime = field(doc, "runtime", "s8")
    layout = field(runtime, "layout", "s8.runtime")
    expected = [0x84009DA4, pop["pc"], pop["target"], link]
    settings = project(layout, {
        "child_code": CODE_PINS["parent"], "parent_code": OLDER_CODE,
        "equal_windows": RUNTIME_WINDOW_PINS,
        "child": {"pop_end": 2214612172, "runtime": expected,
                  "source_startup": [2214943730, "lui", 2214943794, 2214948864, 2214943796]},
        "parent": {"pop_end": 2214612172, "runtime": expected,
                   "source_startup": [2214943730, "addi", 2214943794, pop["target"], 2214943796]},
    }, "s8.runtime.layout")
    for name, (lo, hi, h) in settings["equal_windows"].items():
        need(hashlib.sha256(w22_span(lo, hi)).hexdigest() == h,
             f"s8.runtime.layout.equal_windows.{name}", "does not match W22 CODE window")
    source_startup = settings["child"]["source_startup"]
    cases = field(runtime, "cases", "s8.runtime")
    evidence = {}
    caller = 1179713536  # isolated experiment caller, not a selected gate PC
    handoff = calls["ordinary_handoff"]["target"]
    for band, owned_id in ((0, 2051), (1, 2175)):
        checks = {
            "no-descriptor:boundary": (caller, None, None, "caller-return"),
            "empty-pop:call": (pop["pc"], None, None, "before-call"),
            "empty-pop:pop-return": (link, 0xFFFFFFFF, link, "at-pop-return"),
            "empty-pop:boundary": (caller, 0xFFFFFFFF, link, "caller-return"),
            "owned:call": (pop["pc"], None, None, "before-call"),
            "owned:pop-return": (link, owned_id, link, "at-pop-return"),
            "owned:boundary": (handoff, owned_id, link, "helper-entry"),
        }
        for label, (pc, value, pop_link, stop) in checks.items():
            key = f"{band}:{label}"
            path = f"s8.runtime.cases.{key}"
            case = field(cases, key, "s8.runtime.cases")
            row = project(case, {"pc": pc, "pop_a0": value, "pop_link": pop_link, "stop": stop,
                                 "pop_abi": True if pop_link is not None else None}, path)
            trace = field(case, "trace_sha256", path)
            need(type(trace) is str and re.fullmatch(r"[0-9a-f]{64}", trace), path, "invalid trace digest field")
            evidence[key] = {**row, "trace_sha256": trace}
    return {
        **identity, "receipt": "s8", "w22_code": settings["child_code"],
        "previous_code": settings["parent_code"], "equal_windows": settings["equal_windows"],
        "startup_pop": {"call": source_startup[2], "target_in_receipt": source_startup[3], "link": source_startup[4]},
        "service_cases": evidence,
        "scope": "isolated service boundaries with modeled hart ID, not a natural passage through the hart-2 worker or gate",
    }


def pair_context(pair, full, calls):
    changes = []
    for name in ("batch_publish", "partial_publish"):
        edge = calls[name]
        changes.append({"site": edge["pc"], "original": edge["target"], "link": edge["link"], "target": 0x84057200})
    build = project(field(pair, "build", "s9"), {
        "parent_code": CODE_PINS["parent"], "parent": W22_PAIR, "calls": changes,
    }, "s9.build")
    loader = project(field(pair, "loader", "s9"), {"production_selected": False}, "s9.loader")
    full_scope = project(full, {"physical": False, "production_selected": False}, "s10")
    parent = field(field(field(full, "loader", "s10"), "rows", "s10.loader"), "parent", "s10.loader.rows")
    parent_row = project(parent, {"code": CODE_PINS["tx7"], "copied": CODE_PINS["tx7"], "checked_pair": True},
                         "s10.loader.rows.parent")
    return {
        "s9": {"build": build, **loader}, "s10": {**full_scope, "loader_parent": parent_row},
        "scope": "later handoff/loader comparisons are not evidence of natural worker admission",
    }
