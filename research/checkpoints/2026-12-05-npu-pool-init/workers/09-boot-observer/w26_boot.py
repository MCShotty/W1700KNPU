"""Check already collected, passive W25/W26 cold observations. No guest IO."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import struct
import sys

CAPTURE_SCHEMA = "w26-pool-capture/v1"
LAYOUT_SCHEMA = "w26-pool-layout/v1"
SCOPE = "two-loader-resets/normal-cold/no-service-injection"
POLICY = dict(offline=True, healthy_initialized=True, fresh_cpu_owned=True,
              normal_public_entry=True, retired_trace=True, physical=False,
              runtime_edits=False, observer_writes=False, forced_ready=False,
              forced_grants=False, failed_acquire=False, injected_irq=False,
              simulated_retirement=False, substituted_helpers=False)
HARTS = tuple(map(str, range(8)))
ROUTINES = ("boot", "reinit")
U32 = 1 << 32
MAX_CALLS = 4                   # per hart and public routine
MAX_ROWS = 800_000              # total event rows per reset
MAX_INVOCATION_ROWS = 75_000
MAX_DELAYS = 64                 # per boot invocation
MAX_JSON = 48 * 1024 * 1024      # per capture; layout has a smaller CLI limit

# Native sites from s1/s5; native lock helper entries from s3.
BOOT, BOOT_RET, REINIT = 0x84004e76, 0x84004f48, 0x84004e1c
GETTER, DELAY, SLOT = 0x84005200, 0x8400420a, 0x3e90469c
ACQUIRE, RELEASE = 0x840064b4, 0x8400651c
WINDOW = (0x84059000, 0x84059800)
# First native store / native rejoin / native last branch (where specified) / count.
PHASES = {
    "secondary": (0x84004ed2, 0x84004ede, 0x84004eda, 0x4000),
    "regular": (0x84004ef6, 0x84004f02, 0x84004efe, 0x7000),
    "scratch": (0x84004f1e, 0x84004f28, 0x84004f24, 0x7000),
    "reinit": (0x84004e42, 0x84004e4e, None, 0x4000),
}
DESCRIPTORS = ((0x84004e7c, 0x3e901b9c, 0x1c), (0x84004e84, 0x3e901ba0, 0),
               (0x84004e8e, 0x3e901ba8, 0x1d), (0x84004e96, 0x3e901bac, 0),
               (0x84004ea0, 0x3e901bb8, 0x13), (0x84004ea8, 0x3e901bbc, 0),
               (0x84004eb8, 0x3e901bc4, 0x14), (0x84004ec2, 0x3e901bc8, 0))
STORE = struct.Struct("<IBH")
SHA = re.compile(r"[0-9a-f]{64}")


def w25_pre():
    """s3 cohorts.child: direct W25 input, not s3 cohorts.parent (W24)."""
    return {"code": {"base": 2214592512, "bytes": 1099244,
                     "sha256": "f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1"},
            "runtime_data": {"base": 1049624576, "bytes": 25728,
                             "sha256": "191d83a05f5ce7172ff3102571d9e951b30e101fe536c14c866dfb31acfbac79"}}


def inherited_reference():
    """Compact projection of s3 cohorts.child without pre; not new observations."""
    first = [[0, "hart_id_leaf", 2214609426], [0, "native_acquire", ACQUIRE],
             [0, "native_release", RELEASE], [1, "hart_id_leaf", 2214609426],
             [2, "hart_id_leaf", 2214609426], [2, "hart2_entry", 2214653450],
             [2, "worker", 2214653000], [2, "gate_core2_startup_site", 2214653054],
             [2, "gate_core2_startup", 2214876996]]
    first += [[i, "hart_id_leaf", 2214609426] for i in range(3, 8)]
    zeros = dict.fromkeys("gate_core2_idle gate_core2_idle_site gate_core2_outer "
                          "gate_core2_outer_site id_return_epilogue id_return_patch "
                          "id_return_public id_return_window original_publish original_writer "
                          "outer_c outer_dispatch rx_service source_publish source_writer".split(), 0)
    counts = {h: dict(zeros, hart_id_leaf=264 if h == "0" else 195,
                      native_acquire=7 if h == "0" else 0, native_release=7 if h == "0" else 0,
                      **dict.fromkeys(("hart2_entry", "worker", "gate_core2_startup_site",
                                       "gate_core2_startup"), int(h == "2"))) for h in HARTS}
    return dict(
        allocated_id_count=2048,
        pop_port_trace="70ecf9bb93b688f5cc3aee1d3391b340b90f8d0a9bd4d170c26facb85d94a632",
        descriptor_count=8192,
        descriptor_events="9477b5f7c46bb12bab59103ebc0d88f10748e583a55657bea52dfef5e2935c4b",
        l2="76717ae9c218b9c0624320319f811670abe6e3961c3ee8021383fe5c384c6757",
        parked_samples=[dict(admission=0, parked=[1]*8) for _ in range(5)],
        terminal_pcs={h: 2214884574 if h == "0" else 2214854834 for h in HARTS},
        site_counts_per_hart=counts, first_site_per_hart=first,
        observed_sites={site: sum(counts[h][site] for h in HARTS) for site in counts["0"]},
        gate=[dict(label=label, pc=pc, ra=ra, sp=sp) for label, pc, ra, sp in (
            ("public", 2214650672, 2214592884, 2214731216),
            ("gate_call", 2214650746, 2214942212, 2214731200),
            ("gate", 2214883328, 2214650750, 2214731200))],
        initializers=[dict(role=role, args=args, pc=pc, ra=ra, sp=sp, returned=result)
                      for role, args, pc, ra, sp, result in (
            ("fill", [1049100288, 0, 262144], 2214944082, 2214942246, 2214731184, 1049100288),
            ("anchors", [], 2214639912, 2214942938, 2214731168, 0),
            ("strided", [], 2214640302, 2214942978, 2214731168, 2215018496),
            ("lookup", [1048670240, 1, 3], 2214943974, 2214942278, 2214731184, 1048694848),
            ("lookup", [1048670240, 1, 4], 2214943974, 2214942330, 2214731184, 1048825952),
            ("ids", [], 2214943488, 2214942374, 2214731184, 1049287792),
            ("rx", [], 2214943558, 2214942390, 2214731184, 0))],
    )


class EvidenceError(ValueError):
    """Missing, invalid, contradictory, or out-of-budget evidence."""


def need(test, message):
    if not test:
        raise EvidenceError(message)


def keys(obj, names, where):
    need(type(obj) is dict and obj.keys() == set(names.split()), f"{where}: wrong fields")


def same(got, want):
    # Avoid treating bool, integer and float as interchangeable observations.
    if type(got) is not type(want):
        return False
    if type(want) is dict:
        return got.keys() == want.keys() and all(same(got[k], v) for k, v in want.items())
    if type(want) is list:
        return len(got) == len(want) and all(same(a, b) for a, b in zip(got, want))
    return got == want


def u32(value):
    return type(value) is int and 0 <= value < U32


def pc(value):
    return u32(value) and value != 0 and value % 2 == 0


def digest(value):
    return type(value) is str and SHA.fullmatch(value) is not None


def within(addr, span):
    return span[0] <= addr < span[1]


def overlaps(a, b):
    return max(a[0], b[0]) < min(a[1], b[1])


def check_layout(layout):
    keys(layout, "schema pre loops", "layout")
    need(layout["schema"] == LAYOUT_SCHEMA, "wrong layout schema")
    pre = layout["pre"]
    keys(pre, "code runtime_data", "layout.pre")
    for row in pre.values():
        keys(row, "base bytes sha256", "layout.pre region")
        base, n = row["base"], row["bytes"]
        need(u32(base) and u32(n) and n > 0 and base + n <= U32 and digest(row["sha256"]),
             "invalid pinned W26 pre-reset region")
    code = pre["code"]
    lo, hi = code["base"], code["base"] + code["bytes"]
    need(lo <= DELAY and WINDOW[1] <= hi, "W26 CODE span lacks the native sites or adapter window")
    need(code["sha256"] != w25_pre()["code"]["sha256"], "W26 CODE pin is the W25 pin")
    keys(layout["loops"], "secondary regular scratch reinit", "layout.loops")
    adapters, bodies = [], []
    for phase, row in layout["loops"].items():
        keys(row, "adapter body", f"layout.loops.{phase}")
        for kind, dest in (("adapter", adapters), ("body", bodies)):
            span = row[kind]
            a, b = WINDOW if kind == "adapter" else (lo, hi)
            need(type(span) is list and len(span) == 2 and pc(span[0])
                 and type(span[1]) is int and span[1] % 2 == 0 and a <= span[0] < span[1] <= b,
                 f"{phase}: invalid linked {kind} span")
            need(all(s == span or not overlaps(s, span) for s in dest),
                 f"{phase}: ambiguous overlapping {kind} spans")
            dest.append(span)
    for b in bodies:
        need(not overlaps(b, (REINIT, BOOT_RET + 2)) and not any(overlaps(b, a) for a in adapters)
             and not any(within(p, b) for p in (GETTER, DELAY, ACQUIRE, RELEASE)),
             "linked body overlaps a native entry/initializer or an adapter")


class Trace:
    def __init__(self, rows, where):
        self.rows, self.where, self.i = rows, where, 0
        self.comparable = []
        self.getters, self.tables = [], {}
        self.wait = None

    def require(self, ok, message):
        if not ok:
            raise EvidenceError(f"{self.where} row {self.i}: {message}")

    def next_is(self, tag):
        if self.i == len(self.rows):
            return False
        row = self.rows[self.i]
        return type(row) is list and bool(row) and row[0] == tag

    def take(self, tag, n, keep=True):
        self.require(self.next_is(tag) and len(self.rows[self.i]) == n + 1,
                     f"expected {tag} observation (not a static inference)")
        row = self.rows[self.i]
        self.i += 1
        if keep:
            self.comparable.append(row)
        return row[1:]

    def call(self, tag="call", keep=True):
        src, dst, ra, sp, a0 = c = self.take(tag, 5, keep)
        self.require(pc(src) and pc(dst) and pc(ra) and u32(sp) and sp != 0 and sp % 16 == 0
                     and u32(a0) and (tag == "tail" or ra - src in (2, 4)),
                     "invalid taken call/entry registers")
        return c

    def ret(self, call, keep=True):
        src, dst, sp, a0 = r = self.take("ret", 4, keep)
        self.require(pc(src) and pc(dst) and src not in (call[0], dst) and dst == call[2]
                     and u32(sp) and sp == call[3] and u32(a0),
                     "no valid retired return to the sampled link with restored SP")
        return r

    def jump(self):
        src, dst = self.take("jump", 2, False)
        self.require(pc(src) and pc(dst), "invalid retired transition")
        return src, dst

    def store(self, site, addr, width, val):
        p, a, w, v = self.take("w", 4)
        self.require(pc(p) and (p == site if type(site) is int else within(p, site))
                     and u32(a) and (a == addr if type(addr) is int else a in addr)
                     and type(w) is int and w == width and u32(v) and v == val,
                     "unexpected descriptor, pointer, or cursor store")
        return a

    def native_call(self, target, site, *, arg=None, link=None, sp=None, keep=True):
        c = self.call(keep=keep)
        self.require(c[1] == target and (c[0] == site if type(site) is int else within(c[0], site))
                     and (arg is None or c[4] == arg) and (link is None or c[2] == link)
                     and (sp is None or c[3] == sp), "unexpected native call/argument/link")
        r = self.ret(c, keep=keep)
        self.require(not REINIT <= r[0] <= BOOT_RET, "helper return credited from inside an initializer")
        return c, r


def table(t, phase, linked, base):
    site, join, branch, n = PHASES[phase]
    impl = {"kind": "native", "entry_pc": site}
    if linked is not None:
        adapter, body = linked[phase]["adapter"], linked[phase]["body"]
        t.require(t.jump() == (site, adapter[0]), "missing executed patch-to-adapter edge")
        c = t.call(keep=False)
        t.require(within(c[0], adapter) and c[1] == body[0] and within(c[2], adapter),
                  "missing executed adapter-to-linked-body call")
        impl = dict(kind="linked", entry_pc=c[1], adapter_pc=adapter[0])
    ordered = hashlib.sha256()
    ram = bytearray(2 * n)
    for i in range(n):
        p, a, w, v = t.take("w", 4, False)
        t.require(pc(p) and (p == site if linked is None else within(p, body)),
                  "table store lacks executed native/linked body provenance")
        if i == 0:
            impl["first_store_pc"] = p
            if base is None:  # the scratch read channel may not have been captured
                base = a
            t.require(u32(base) and base != 0 and base % 2 == 0 and base + 2*n <= U32,
                      "invalid table extent")
        value = 0 if phase == "scratch" else i
        t.require(u32(a) and a == base + 2*i and type(w) is int and w == 2
                  and u32(v) and v == value, "wrong ordered halfword store")
        ordered.update(STORE.pack(a, w, v))
        struct.pack_into("<H", ram, 2*i, value)
    if linked is not None:
        r = t.ret(c, keep=False)
        t.require(within(r[0], body), "no executed linked-body return")
        impl["return_pc"] = r[0]
    src, dst = t.jump()
    valid_src = (within(src, adapter) if linked is not None else
                 (src == branch if branch is not None else site + 4 <= src < join))
    t.require(dst == join and valid_src, "no executed rejoin at the original PC")
    sample_pc, a, size, sha = t.take("ram", 4, False)
    t.require(pc(sample_pc) and sample_pc == join and u32(a) and a == base
              and type(size) is int and size == 2*n and digest(sha)
              and sha == hashlib.sha256(ram).hexdigest(), "bad or missing scoped RAM digest")
    sha_order = ordered.hexdigest()
    # Only the four loop bodies/edges have replaceable PCs. For the unspecified
    # native reinit branch validate its range above, rather than invent its PC.
    t.comparable.append(["table", phase, base, n, sha_order, sha])
    t.tables[phase] = dict(impl, base=base, stores=n, ordered_sha256=sha_order,
                           ram_sha256=sha, exit_pc=src, rejoin_pc=join)
    return base, base + 2*n


def getter(t, site, selector, sp):
    c, r = t.native_call(GETTER, site, arg=selector, link=site + 2, sp=sp)
    t.getters.append(dict(caller_pc=c[0], entry_pc=c[1], selector=c[4],
                          return_pc=r[0], continuation=r[1], result=r[3]))
    return r[3]


def resident(t, sp):
    if t.next_is("wait-unobserved"):
        t.take("wait-unobserved", 0, False)
        return None
    t.wait = []
    for retries in range(MAX_DELAYS + 1):
        row = t.take("r", 4, False)
        p, a, w, v = row
        t.require(pc(p) and p == (0x84004f0a if retries == 0 else 0x84004f16)
                  and u32(a) and a == SLOT and type(w) is int and w == 4 and u32(v),
                  "missing/wrong retired resident-slot load")
        t.wait.append(row)
        if v:
            return v
        t.require(retries < MAX_DELAYS, "wait retry budget exceeded")
        c, r = t.native_call(DELAY, 0x84004f12, arg=100, link=0x84004f16, sp=sp, keep=False)
        t.wait.extend((c, r))


def boot(t, call, gp, linked):
    sp = call[3] - 16
    for site, addr, value in DESCRIPTORS:
        t.store(site, addr, 4, value)
    secondary = getter(t, 0x84004ec8, 0x8a, sp)
    t.store(0x84004eca, gp + 0x7e0, 4, secondary)
    s = table(t, "secondary", linked, secondary)
    t.store(0x84004ee4, 0x3e901ba4, 2, 0)
    t.store(0x84004ee8, gp + 0x7d8, 2, 0)
    regular = getter(t, 0x84004eec, 0x12, sp)
    t.store(0x84004eee, gp + 0x7dc, 4, regular)
    r = table(t, "regular", linked, regular)
    z = table(t, "scratch", linked, resident(t, sp))
    t.require(not (overlaps(s, r) or overlaps(s, z) or overlaps(r, z)), "pool regions alias")
    tail = getter(t, 0x84004f2a, 0x1d, sp)
    t.store(0x84004f34, 0x3e901bc0, 4, tail)
    t.store(0x84004f3c, 0x3e901bb4, 2, 0)
    t.store(0x84004f40, gp + 0x7ec, 2, 0)
    ret = t.ret(call)
    t.require(ret[0] == BOOT_RET and ret[3] == 0, "wrong observed boot return")
    return ret


def reinit(t, call, gp, linked):
    site, join, _, _ = PHASES["reinit"]
    t.native_call(ACQUIRE, (REINIT, site))
    t.native_call(ACQUIRE, (REINIT, site))
    addr, width, base = t.take("slot", 3)
    t.require(u32(addr) and addr == gp + 0x7e0 and type(width) is int and width == 4 and u32(base),
              "reinit does not use the secondary table slot")
    table(t, "reinit", linked, base)
    cursors = {0x3e901ba4, gp + 0x7d8}
    t.require(len(cursors) == 2, "aliased reinit cursors")
    for _ in range(2):
        cursors.remove(t.store((join, BOOT), cursors, 2, 0))
    t.native_call(RELEASE, (join, BOOT))
    tail = t.call("tail")
    t.require(within(tail[0], (join, BOOT)) and tail[1] == RELEASE and tail[2:4] == call[2:4],
              "missing original reinit tail release with caller context")
    ret = t.ret(tail)
    t.require(not REINIT <= ret[0] <= BOOT_RET, "missing return from real tail release")
    return ret


def invocation(item, routine, linked, where):
    keys(item, "gp events", where)
    gp, rows = item["gp"], item["events"]
    need(u32(gp) and gp > 0 and gp % 4 == 0 and gp + 0x7ef < U32, f"{where}: bad GP")
    need(type(rows) is list and len(rows) <= MAX_INVOCATION_ROWS, f"{where}: bad or oversized events")
    t = Trace(rows, where)
    call = t.call("tail" if t.next_is("tail") else "call")
    t.require(call[1] == (BOOT if routine == "boot" else REINIT), "wrong public entry")
    ret = (boot if routine == "boot" else reinit)(t, call, gp, linked)
    t.require(t.i == len(rows), "extra scoped events")
    semantic = [gp, t.comparable]
    summary = dict(caller_pc=call[0], entry_pc=call[1], return_pc=ret[0],
                   continuation=ret[1], returned=ret[3], getters=t.getters, tables=t.tables,
                   scope_sha256=hashlib.sha256(json.dumps(semantic, separators=(",", ":")).encode("ascii")).hexdigest())
    if routine == "boot":
        # Wait is a separate channel; an unarmed one is never an empty trace.
        summary["wait"] = None if t.wait is None else dict(
            reads=len(t.wait[::3]), delays=(len(t.wait)-1)//3,
            values=[row[3] for row in t.wait[::3]])
    return semantic, t.wait, summary


def capture(doc, side, pre, linked):
    keys(doc, "schema scope policy fixture pre inherited harts", side)
    need(doc["schema"] == CAPTURE_SCHEMA and doc["scope"] == SCOPE, f"{side}: wrong capture scope/schema")
    need(same(doc["policy"], POLICY), f"{side}: missing or unsafe passive-fixture attestations")
    need(type(doc["fixture"]) is str and 0 < len(doc["fixture"]) <= 128, f"{side}: invalid fixture name")
    need(same(doc["pre"], pre), f"{side}: observed reset code/data do not match their pins")
    ref = inherited_reference()
    keys(doc["inherited"], " ".join(ref), side + ".inherited")
    for k, v in ref.items():
        need(same(doc["inherited"][k], v), f"{side}.inherited.{k}: differs from s3 W25 child")
    keys(doc["harts"], " ".join(HARTS), side + ".harts")
    result, rows_seen = {}, 0
    for h, row in doc["harts"].items():
        keys(row, "boot reinit", f"{side}.hart{h}")
        result[h] = {}
        for routine in ROUTINES:
            calls = row[routine]
            where = f"{side}.hart{h}.{routine}"
            if calls is None:
                result[h][routine] = None
                continue
            need(type(calls) is list and len(calls) <= MAX_CALLS, f"{where}: invalid invocation list/budget")
            if routine == "reinit":
                inherited_counts = doc["inherited"]["site_counts_per_hart"][h]
                need(2*len(calls) <= min(inherited_counts["native_acquire"], inherited_counts["native_release"]),
                     f"{where}: reinit helper edges exceed inherited helper observations")
            parsed = []
            for i, entry in enumerate(calls):
                keys(entry, "gp events", where)
                need(type(entry["events"]) is list, f"{where}: events must be a list")
                rows_seen += len(entry["events"])
                need(rows_seen <= MAX_ROWS, f"{side}: reset event budget exceeded")
                parsed.append(invocation(entry, routine, linked, f"{where}[{i}]"))
            result[h][routine] = parsed
    return result


def summarize(calls):
    if calls is None:
        return None
    entries = [c[2] for c in calls]
    return dict(public_calls=len(entries), getter_calls=sum(len(e["getters"]) for e in entries),
                implementation_calls=sum(len(e["tables"]) for e in entries),
                table_stores=sum(t["stores"] for e in entries for t in e["tables"].values()),
                invocations=entries)


def check(w25, w26, layout):
    """Check decoded detailed captures, or the original bytes from actual_inputs()."""
    if type(layout) is bytes:
        from actual_cold import check_actual
        return check_actual(w25, w26, layout)
    check_layout(layout)
    left = capture(w25, "w25", w25_pre(), None)
    right = capture(w26, "w26", layout["pre"], layout["loops"])
    need(w25["fixture"] == w26["fixture"], "captures are not the same fixture recipe")
    harts = {}
    for hart in HARTS:
        harts[hart] = {}
        for routine in ROUTINES:
            a, b = left[hart][routine], right[hart][routine]
            paired = a is not None and b is not None
            row = dict(w25=summarize(a), w26=summarize(b), comparison="unobserved")
            if paired:
                where = f"hart{hart}.{routine}"
                need(len(a) == len(b), f"{where}: different observed public call counts")
                row["comparison"] = "matched" if a else "covered-zero"
                waits = []
                for i, ((events_a, wait_a, _), (events_b, wait_b, _)) in enumerate(zip(a, b)):
                    need(events_a == events_b, f"{where}[{i}]: different scoped execution/effects")
                    if routine == "boot":
                        measured = wait_a is not None and wait_b is not None
                        need(not measured or wait_a == wait_b, f"{where}[{i}]: different observed wait")
                        waits.append("matched" if measured else "unobserved")
                if routine == "boot":
                    row["wait_comparison"] = waits
            harts[hart][routine] = row
    return dict(schema="w26-pool-result/v1", fixture=w25["fixture"],
                inherited="matched-s3-w25-child", harts=harts)


def read_json_bytes(path, limit=MAX_JSON):
    path = Path(path)
    need(stat.S_ISREG(path.stat().st_mode), "input must be a local regular JSON file")
    with path.open("rb") as f:
        data = f.read(limit + 1)
    need(len(data) <= limit, "JSON byte budget exceeded")
    return data


def load_json(path, limit=MAX_JSON):
    return decode_json(read_json_bytes(path, limit))


def decode_json(data):
    """Decode a caller-bounded UTF-8 JSON buffer without duplicate keys or floats."""
    def obj(pairs):
        row = {}
        for k, v in pairs:
            need(k not in row, "duplicate JSON key")
            row[k] = v
        return row

    def bad_num(_):
        raise EvidenceError("only integer JSON numbers are accepted")

    def bounded_int(text):
        need(len(text) <= 11, "JSON integer out of budget")
        return int(text)

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=obj, parse_float=bad_num,
                          parse_constant=bad_num, parse_int=bounded_int)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise EvidenceError("invalid or excessively nested UTF-8 JSON") from exc


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--w25", required=True, help="passive W25 capture JSON")
    ap.add_argument("--w26", required=True, help="passive W26 capture JSON")
    ap.add_argument("--layout", required=True, help="independently retained W26 publication/link pins JSON")
    a = ap.parse_args(argv)
    try:
        report = check(load_json(a.w25), load_json(a.w26), load_json(a.layout, 64 * 1024))
    except (EvidenceError, OSError) as exc:
        print(f"w26_boot: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
