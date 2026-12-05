"""Strict offline receipt comparison; see README.md for the producer contract."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import sys


class Reject(ValueError):
    """An incomplete, inconsistent, or out-of-scope comparison input."""


SCHEMA = "w25-ordinary-service/v1"
W24_PAIR = "a03599acd4adafbceea542b895d4e49ffb9b7b216862da926f65f731f4fc8a2f"
W24_PARENT_CODE = "55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac"
W24_CODE = "493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab"
W24_DATA = "0dfb58aed3de4d9e5aeb3bb319a63f26f0baf115cd573b99ba5bea6fef6f7d50"
# The actual PAIR loader's 'parent' trial is the unchanged production selection
# (s3/s10), not the W24 direct build parent used in the service replay.
SELECTED_CODE = "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"
SELECTED_DATA = "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf"
SELECTED_RUNTIME_DATA = "63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6"
PUBLIC, DISPATCH, BODY = 0x84009DA4, 0x84058800, 0x84058814
BODY_END = BODY + 490
PUT = 0x84004B96
ENTRIES = (PUBLIC, DISPATCH, BODY)
REGIONS = ("band-ports", "ids", "locks", "out0", "out1", "ram", "rx", "rx-index", "txwi0", "txwi1")
RX_INDEX = (531958024, 531958040)
BAND_INDEX = (1201668104, 1201672200)
BAND_MOD = (512, 1024)
U32 = (1 << 32) - 1

# Observed service helper entries and the instruction extents used by s2.
HELPERS = {
    "pop": (0x84004C16, 0x84004CCC),
    "forward": (2214949888, 2214949888 + 514),
    "publish": (2214949376, 2214949376 + 48),
    "empty-delay": (2214640342, 0x8400BAE6),
}
SITES = {
    "parent": {"pop": (2214633076,), "forward": (2214633142,),
               "publish": (2214633304, 2214633374), "empty-delay": (2214633400,)},
    "child": {"pop": (2214955192,), "forward": (2214955266,),
              "publish": (2214955366, 2214955474), "empty-delay": (2214955428,)},
}

# ring, band, RX start, selected band start, ready, budget, free, pattern, diag flag
ADDED_SCENES = {
    "mixed-eight": (0, 1, 1021, 1021, 8, 8, 12, [1, 0, 0, 1, 1, 0, 1, 0], 0),
    "mixed-two-groups-tail": (1, 0, 1019, 509, 20, 19, 22, [1, 0, 1], 0),
    "mixed-refusal-eighth": (1, 0, 1020, 510, 10, 11, 7, [0, 1], 0),
    "mixed-refusal-after-batch": (0, 1, 1017, 1020, 12, 12, 8, [1, 0], 0),
    "zero-empty": (0, 0, 0, 4, 0, 0, 5, [], 0),
    "zero-over-cap": (1, 1, 985, 990, 131, 0, 145, [0, 1], 0),
    "unsigned-high-cap": (0, 0, 995, 499, 131, U32, 145, [1, 0, 0], 0),
    "boundary-127": (1, 1, 1004, 1021, 131, 127, 141, [], 0),
    "boundary-128": (0, 1, 996, 1020, 131, 128, 140, [], 0),
    "boundary-129": (1, 0, 995, 508, 131, 129, 145, [], 0),
    "delay-empty": (0, 0, 7, 11, 0, 8, 8, [], 1),
    "delay-after-tail": (1, 1, 1022, 1021, 3, 8, 8, [0, 1], 1),
    "delay-after-eight": (0, 1, 1019, 1020, 8, 9, 9, [1, 0], 1),
    "diag-non-one": (1, 0, 11, 9, 0, 3, 8, [], 2),
}
# Other legacy names are taken from the original archive, not manufactured here.
KNOWN_LEGACY = frozenset("""budget-cap eight-plus-partial-r0 eight-plus-partial-r1
    eight-r0-wrap empty-after-eight empty-on-eighth empty-r0 empty-r1-wrap
    no-input-r0 no-input-r1 one-r0 one-r1-wrap-cross two-batches""".split())
HEADER = {
    "entry": "normal RV32 caller to original public address",
    "modeled_instruction_inputs": {"mhartid": 2},
    "modeled_callees": [],
    "physical": False,
    "irq_synthesized": False,
    "engine_completion_observed": False,
}
SCOPE = {"forced_grants": False, "failed_lock_execution": False,
         "pending_device_buffer_reclaim": False}
COMMON = frozenset("""ring budget ready free accepted refused returned band_start
    band_end publications indices software_cursor ordered event_count state
    empty_delay_stores independent_complete_store_oracle""".split())
BOTH = {"entries", "profile", "stack_output"}


def _need(ok, path, why):
    if not ok:
        raise Reject(f"{path}: {why}")


def _obj(got, path, keys=None, *, extra=False):
    _need(type(got) is dict, path, "expected object")
    if keys is not None:
        missing = set(keys) - got.keys()
        unknown = set() if extra else got.keys() - set(keys)
        _need(not (missing or unknown), path,
              f"missing keys {sorted(missing)}; unexpected keys {sorted(unknown)}")
    return got


def _arr(got, path, length=None):
    _need(type(got) is list and (length is None or len(got) == length),
          path, "expected array" if length is None else f"expected {length}-element array")
    return got


def _uint(got, path, hi=U32):
    _need(type(got) is int and 0 <= got <= hi, path, f"expected integer in [0, {hi}]")
    return got


def _hash(got, path):
    _need(type(got) is str and re.fullmatch(r"[0-9a-f]{64}", got) is not None,
          path, "expected lowercase SHA-256")
    return got


def _eq(got, want, path):
    """JSON equality with strict scalar types and no array reordering."""
    _need(type(got) is type(want), path, f"expected {type(want).__name__}")
    if type(want) is dict:
        _obj(got, path, want)
        for k in want:
            _eq(got[k], want[k], f"{path}.{k}")
    elif type(want) is list:
        _arr(got, path, len(want))
        for i, (a, b) in enumerate(zip(got, want)):
            _eq(a, b, f"{path}[{i}]")
    else:
        _need(got == want, path, f"expected {want!r}, got {got!r}")


def _fields(got, want, path):
    for k, v in want.items():
        _eq(got[k], v, f"{path}.{k}")


def _decode(raw, path):
    _need(type(raw) is bytes, path, "pass exact UTF-8 file bytes")

    def unique(pairs):
        result = {}
        for k, v in pairs:
            _need(k not in result, path, f"duplicate JSON key {k!r}")
            result[k] = v
        return result

    def non_integer(text):
        raise Reject(f"{path}: non-integer JSON number {text!r}")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                          parse_float=non_integer, parse_constant=non_integer)
    except Reject:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise Reject(f"{path}: invalid JSON: {exc}") from exc


def _pair_image(pair, pair_hash):
    _need(pair_hash != W24_PAIR, "pair", "the old W24 pair is not a W25 pair")
    _obj(pair, "pair", {"build", "loader", "physical", "production_selected"}, extra=True)
    _fields(pair, {"physical": False, "production_selected": False}, "pair")
    build = _obj(pair["build"], "pair.build", {"parent_code", "parent_data", "code", "data"}, extra=True)
    _fields(build, {"parent_code": W24_CODE, "parent_data": W24_DATA}, "pair.build")
    code, data = (_hash(build[k], f"pair.build.{k}") for k in ("code", "data"))
    _need(code not in (W24_CODE, W24_PARENT_CODE), "pair.build.code",
          "W25 child reuses a W24 image (self-comparison or older image)")
    _need(code not in (data, W24_DATA, pair_hash, W24_PAIR, SELECTED_CODE), "pair.build.code",
          "code identity must be for the new code publication, not data, a receipt, or the production selection")
    loader = _obj(pair["loader"], "pair.loader", {"rows", "production_selected"}, extra=True)
    _eq(loader["production_selected"], False, "pair.loader.production_selected")
    rows = _obj(loader["rows"], "pair.loader.rows", {"parent", "candidate"}, extra=True)
    if "parent" in build:
        _eq(build["parent"], W24_PAIR, "pair.build.parent")
    parent_path = "pair.loader.rows.parent"
    parent = _obj(rows["parent"], parent_path, {"code"}, extra=True)
    if parent["code"] == SELECTED_CODE:
        # In the checkpoint format, the W24 direct-parent trial is recorded
        # in W24 PAIR's candidate, not in W25 PAIR's loader.rows.parent.
        _eq(build.get("parent"), W24_PAIR, "pair.build.parent")
        selected = _loader_image(parent, SELECTED_CODE, SELECTED_DATA, parent_path)
        _eq(selected["runtime_data"], SELECTED_RUNTIME_DATA, f"{parent_path}.runtime_data")
    else:
        _loader_image(parent, W24_CODE, W24_DATA, parent_path)
    return _loader_image(rows["candidate"], code, data, "pair.loader.rows.candidate")


def _loader_image(row, code, data, path):
    expected = {"code": code, "data": data, "copied": code,
                "checked_pair": True, "published": True, "exposed": True, "result": 0}
    _obj(row, path, expected.keys() | {"runtime_data"}, extra=True)
    _fields(row, expected, path)
    return {"code": row["copied"], "runtime_data": _hash(row["runtime_data"], f"{path}.runtime_data")}


def _limits(name, old, fixture, path):
    """Use fixture inputs and arithmetic, not matching result summaries, as the oracle."""
    _obj(fixture, path, {"rx_start", "band", "pattern", "diag_flag", "pool_capacity", "pool_before", "pool_after"})
    ring = _uint(old["ring"], f"{name}.ring", 1)
    ready = _uint(old["ready"], f"{name}.ready", 1024)
    free = _uint(old["free"], f"{name}.free", 65536)
    budget = _uint(old["budget"], f"{name}.budget")
    band = _uint(fixture["band"], f"{path}.band", 1)
    start = _uint(fixture["rx_start"], f"{path}.rx_start", 1023)
    pattern = _arr(fixture["pattern"], f"{path}.pattern")
    for i, b in enumerate(pattern):
        _uint(b, f"{path}.pattern[{i}]", 1)
    diag = _uint(fixture["diag_flag"], f"{path}.diag_flag")
    initial = _arr(old["band_start"], f"{name}.band_start", 2)
    for i, mod in enumerate(BAND_MOD):
        _uint(initial[i], f"{name}.band_start[{i}]", mod - 1)
    _eq(initial[1 - band], 29, f"{name}.band_start[{1 - band}]")
    if name in ADDED_SCENES:
        _eq([ring, band, start, initial[band], ready, budget, free, pattern, diag],
            list(ADDED_SCENES[name]), f"{path}.W24_schedule")
    else:
        _fields(fixture, {"pattern": [], "diag_flag": 0}, path)

    limit = min(budget, 128) if budget else 1 << 32
    wanted = min(limit, ready)
    accepted = min(wanted, free)
    refused = int(accepted < wanted)
    consumed = accepted + refused
    cursors = initial[:]
    publications, indices = [], []
    current = 0
    for begin in range(0, consumed, 8):
        end = min(begin + 8, consumed)
        bands = [pattern[i % len(pattern)] if pattern else band
                 for i in range(begin, min(end, accepted))]
        for b, mod in enumerate(BAND_MOD):
            cursors[b] = (cursors[b] + bands.count(b)) % mod
        indices.append([RX_INDEX[ring], (start + end - 1) % 1024])
        if bands:
            current = bands[-1]
        if end - begin == 8 or bands:
            publications.append([current, len(bands)])
            indices.append([BAND_INDEX[current], cursors[current]])
    delayed = diag == 1 and ready == accepted and accepted < limit and not refused
    delays = list(range(149, -1, -1)) if delayed else []
    capacity = _uint(fixture["pool_capacity"], f"{path}.pool_capacity", 65536)
    _need(capacity > 0 and free <= capacity, path, "invalid fixture pool capacity")
    before = _uint(fixture["pool_before"], f"{path}.pool_before", capacity - 1)
    _eq(fixture["pool_after"], (before + accepted) % capacity, f"{path}.pool_after")
    summary = dict(accepted=accepted, refused=refused, returned=int(consumed != 0),
                   software_cursor=(start + consumed) % 1024, band_end=cursors,
                   publications=publications, indices=indices, empty_delay_stores=len(delays),
                   independent_complete_store_oracle=name not in ADDED_SCENES)
    counts = {"pop": consumed, "forward": accepted, "publish": len(publications), "empty-delay": int(delayed)}
    return summary, {k: n for k, n in counts.items() if n}, delays


def _link(value, path, side):
    role, pc, target, resume = _arr(value, path, 4)
    for i, n in enumerate((pc, target, resume), 1):
        _uint(n, f"{path}[{i}]")
        _need(n % 2 == 0, f"{path}[{i}]", "unaligned instruction PC")
    _need(target != PUT and role not in ("put", "native_put_id"), path,
          "put in ordinary service matrix; a static site is not an observed chain")
    _need(type(role) is str, path, "expected a call role")
    _eq(resume, pc + 4, f"{path}.fallthrough")
    if side == "outer":
        _eq(role, "outer", f"{path}.role")
        _eq(target, PUBLIC, f"{path}.target")
    else:
        _need(role in HELPERS, path, "unexpected observed helper")
        _eq(target, HELPERS[role][0], f"{path}.target")
        _need(pc in SITES[side][role], path, "unexpected helper call PC")
    return role, pc, target, resume


def _w24_roles(old, counts, path):
    for key in ("entries", "calls", "profile", "stack_output"):
        _obj(old[key], f"{path}.{key}", {"parent", "child"})
    for side, flow in (("parent", [PUBLIC]), ("child", list(ENTRIES))):
        _eq(old["entries"][side], flow, f"{path}.entries.{side}")
        site = f"{path}.calls.{side}"
        links = [_link(v, f"{site}[{i}]", side) for i, v in enumerate(_arr(old["calls"][side], site))]
        _need(links == sorted(set(links)), site, "expected the sorted unique dynamic links")
        _need({v[0] for v in links} == counts.keys(), site, "helper roles disagree with service limits")
        site = f"{path}.profile.{side}"
        roles = counts.keys() | {"outer", "caller"} | ({"selector"} if side == "child" else set())
        for tag, book in _obj(old["profile"][side], site, roles).items():
            p = f"{site}.{tag}"
            _obj(book, p, ("2", "4"))
            n2, n4 = (_uint(book[k], f"{p}.{k}") for k in ("2", "4"))
            _need(n2 + n4 > 0, p, "role has no observed instructions")
        _eq(old["profile"][side]["caller"], {"2": 0, "4": 2}, f"{site}.caller")
        if side == "child":
            _eq(old["profile"][side]["selector"], {"2": 0, "4": 4}, f"{site}.selector")
        ptr = old["stack_output"][side]
        p = f"{path}.stack_output.{side}"
        if "forward" in counts:
            _need(_uint(ptr, p) > 0, p, "missing caller-owned output byte")
        else:
            _eq(ptr, None, p)


def _chain(obs, path, side):
    _obj(obs, path, {"call", "call_rd", "entry_ra", "leave", "before", "after"})
    link = _link(obs["call"], f"{path}.call", side)
    role, _, _, resume = link
    _fields(obs, {"call_rd": 1, "entry_ra": resume}, path)
    before = _arr(obs["before"], f"{path}.before", 13)
    for i, n in enumerate(before):
        _uint(n, f"{path}.before[{i}]")
    _need(before[0] > 0 and before[0] % 16 == 0, f"{path}.before[0]", "unaligned ABI SP")
    _eq(obs["after"], before, f"{path}.after")
    leave = _arr(obs["leave"], f"{path}.leave", 4)
    pc, width = (_uint(leave[i], f"{path}.leave[{i}]") for i in range(2))
    lo, hi = (BODY, BODY_END) if side == "outer" else HELPERS[role]
    _need(pc % 2 == 0 and width in (2, 4) and lo <= pc and pc + width <= hi,
          f"{path}.leave", "return not from the executing body/helper")
    _eq(leave[2:], [resume, 0], f"{path}.leave target/rd")
    return link, before[0]


def _trace(row, old, counts, delays, path):
    obs = _obj(row["trace"], path, {"all_instructions_checked", "put_entry_hits", "start_pc",
                                   "selector_edges", "outer", "helpers", "delay_values"})
    _eq(obs["all_instructions_checked"], True, f"{path}.all_instructions_checked")
    _need(type(obs["put_entry_hits"]) is int and obs["put_entry_hits"] == 0, f"{path}.put_entry_hits",
          "must observe zero put entries; a static call site cannot count as a nested put")
    _eq(obs["delay_values"], delays, f"{path}.delay_values")
    (_, pc, _, resume), sp = _chain(obs["outer"], f"{path}.outer", "outer")
    start = _uint(obs["start_pc"], f"{path}.start_pc")
    _need(start + 4 == pc, f"{path}.start_pc", "not the two-instruction ordinary caller")
    edges = _arr(obs["selector_edges"], f"{path}.selector_edges", 2)
    _eq(edges[0], [PUBLIC, DISPATCH, 0, resume], f"{path}.selector_edges[0]")
    second = _arr(edges[1], f"{path}.selector_edges[1]", 4)
    _need(_uint(second[0], f"{path}.selector_edges[1][0]") in (DISPATCH, DISPATCH + 4, DISPATCH + 8),
          f"{path}.selector_edges[1]", "body not reached from the ordinary selector")
    _eq(second[1:], [BODY, 0, resume], f"{path}.selector_edges[1] target/rd/ra")
    links = []
    for i, call in enumerate(_arr(obs["helpers"], f"{path}.helpers")):
        p = f"{path}.helpers[{i}]"
        link, helper_sp = _chain(call, p, "child")
        _need(helper_sp < sp, p, "helper did not run in the caller's service frame")
        if link[0] == "forward":
            _need(helper_sp <= row["stack_output"] < sp, p, "output byte outside the service frame")
        links.append(link)
    _eq(dict(Counter(v[0] for v in links)), counts, f"{path}.helper_counts")
    _eq([list(v) for v in sorted(set(links))], old["calls"]["child"], f"{path}.observed_links")


def compare(pair_json, w24_json, w25_json, *, expected_pair_sha256=None, expected_w24_sha256=None):
    """Compare exact UTF-8 JSON file bytes; return a summary or raise Reject."""
    pair = _decode(pair_json, "pair")
    old = _decode(w24_json, "W24")
    new = _decode(w25_json, "W25")
    _need(w24_json != w25_json, "W25", "cannot compare W24 to itself")
    pair_hash, old_hash = (sha256(raw).hexdigest() for raw in (pair_json, w24_json))
    for got, pin, path in ((pair_hash, expected_pair_sha256, "pair SHA-256"),
                           (old_hash, expected_w24_sha256, "W24 SERVICE SHA-256")):
        if pin is not None:
            _eq(got, _hash(pin, path), path)
    image = _pair_image(pair, pair_hash)
    _obj(old, "W24", HEADER.keys() | {"pair", "parent", "child", "cases"})
    _fields(old, dict(HEADER, pair=W24_PAIR, parent=W24_PARENT_CODE, child=W24_CODE), "W24")
    _obj(new, "W25", HEADER.keys() | {"schema", "pair", "parent", "child", "w24_service", "scope", "cases"})
    _fields(new, dict(HEADER, schema=SCHEMA, pair=pair_hash, parent=W24_CODE,
                      child=image["code"], w24_service=old_hash, scope=SCOPE), "W25")
    cases = _obj(old["cases"], "W24.cases")
    _need(len(cases) == 29 and (ADDED_SCENES.keys() | KNOWN_LEGACY) <= cases.keys(),
          "W24.cases", "expected the full archived 29-case matrix")
    fresh = _obj(new["cases"], "W25.cases", cases)
    for name in sorted(cases):
        p, q = f"W24.cases.{name}", f"W25.cases.{name}"
        left = _obj(cases[name], p, COMMON | BOTH | {"calls"})
        right = _obj(fresh[name], q, COMMON | BOTH | {"image", "fixture", "trace"})
        _hash(left["ordered"], f"{p}.ordered")
        _need(_uint(left["event_count"], f"{p}.event_count") > 0, p, "missing ordered events")
        for region, digest in _obj(left["state"], f"{p}.state", REGIONS).items():
            _hash(digest, f"{p}.state.{region}")
        _eq(right["image"], image, f"{q}.image")
        expected, counts, delays = _limits(name, left, right["fixture"], f"{q}.fixture")
        _fields(left, expected, p)
        _w24_roles(left, counts, p)
        _fields(right, {k: left[k] for k in sorted(COMMON)}, q)
        for k in sorted(BOTH):
            _eq(right[k], left[k]["child"], f"{q}.{k}")
        _trace(right, left, counts, delays, f"{q}.trace")
    return {"matched_cases": len(cases), "legacy_complete_store_oracle_cases": len(cases) - len(ADDED_SCENES),
            "public_entries": list(ENTRIES), "w24_code": W24_CODE, "w25_code": image["code"],
            "w25_pair": pair_hash, "w24_service": old_hash, "physical": False,
            "observed_put_entries": {"w24_parent": 0, "w24_child": 0, "w25_child": 0}}


def _read_local(path):
    p = Path(path)
    _need(p.is_file(), str(p), "expected a local regular JSON file")
    return p.read_bytes()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pair", help="new checked W25 PAIR.json")
    parser.add_argument("w24_service", help="original W24 SERVICE.json")
    parser.add_argument("w25_service", help="fresh W25 ordinary-service receipt")
    parser.add_argument("--expected-pair-sha256", help="independently trusted W25 pair file SHA-256")
    parser.add_argument("--expected-w24-sha256", help="independently trusted W24 service file SHA-256")
    args = parser.parse_args(argv)
    try:
        result = compare(*map(_read_local, (args.pair, args.w24_service, args.w25_service)),
                         expected_pair_sha256=args.expected_pair_sha256,
                         expected_w24_sha256=args.expected_w24_sha256)
    except (Reject, OSError) as exc:
        print(f"reject: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
