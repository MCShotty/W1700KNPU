"""Pure verifier of two pinned, passive W27-scope captures. See README.md."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

BASE, RAM, PTR = 0x84000000, 0x3e900000, 0x3e901f08
N, R, MASK = 0x4000, 0x7000, 0xffffffff
PARENT = "633ffee99d979972924b0df35c8d41af48395c3f19cc79b1301bbed55740d91a"
SECONDARY = (0x84004d0e, 0x84004d1e, 0x84004d22, 0x84004d7c)
ACQUIRE, RELEASE = 0x840064b4, 0x8400651c
STATUS_PC, RELEASE_STORE_PC = 0x840064f4, 0x84006554
SELECT, BODY, WRAP, CURSOR_SH = 0x84059800, 0x8405981c, 0x84004d5a, 0x84004d6e


class Reject(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise Reject(message)


def shape(obj, keys, message):
    need(type(obj) is dict and obj.keys() == set(keys.split()), message)


def vector(obj, size, message):
    need(type(obj) is list and len(obj) == size, message)
    return obj


def u32(x):
    return type(x) is int and 0 <= x <= MASK


def words(obj, size, message):
    vector(obj, size, message)
    need(all(map(u32, obj)), message)
    return obj


def pc(x):
    return u32(x) and x > 0 and x % 2 == 0


def call_link(site, link):
    return pc(site) and pc(link) and link - site in (2, 4)


def sha_pin(x):
    return type(x) is str and len(x) == 64 and all(c in "0123456789abcdef" for c in x)


def digest(data):
    return sha256(data).hexdigest()


def exact(a, b):
    # JSON bool is not a register value or a sequence index.
    return type(a) is type(b) and (a == b if type(b) is not list else
                                 len(a) == len(b) and all(exact(x, y) for x, y in zip(a, b)))


def separated(regions):
    spans = sorted(regions)
    return all(a+n <= b for (a, n), (b, _) in zip(spans, spans[1:]))


@dataclass(frozen=True)
class Pool:
    cap: int
    tab: int                   # address of table pointer
    prod: int
    cons: int
    total: int
    lock: int
    slot: int
    stat: int                  # offset within the optional statistics object
    base: int                  # beginning of guarded allocation
    pcs: tuple                 # public, acquire site, acquire link, release tail
    ports: tuple               # request, matching status, release (observation only)


class Layout:
    def __init__(self, p):
        shape(p, "code path hart abi held tables stats sem ports regular runs", "pin schema")
        self.code, self.path, self.hart = p["code"], p["path"], p["hart"]
        need(sha_pin(self.code) and ((self.path == "native" and self.code == PARENT) or
                                     (self.path == "w27" and self.code != PARENT)), "image/path pin")
        need(u32(self.hart) and self.hart < 8, "hart pin")
        self.abi = words(p["abi"], 15, "ABI pin")  # sp, gp, tp, s0..s11
        sp, gp = self.abi[:2]
        need(sp != 0 and sp % 16 == 0 and gp % 4 == 0, "SP/GP alignment")
        s, r = words(p["held"], 2, "CPU-held fixture pins")
        need(s < N and r < R and s != r, "held IDs out of range or not distinct")
        self.held = {"S": s, "R": r}
        sb, rb = words(p["tables"], 2, "guarded allocation pins")
        self.stats, sem = p["stats"], p["sem"]
        need(u32(self.stats) and u32(sem), "stats/semaphore pins")
        self.regions = ((RAM, 0x5000), (sb, 0x9000), (rb, 0xf000))
        mappings = self.regions + ((sem, 0x1000),)
        need(all(a != 0 and a % 0x1000 == 0 and a+n <= MASK+1 for a, n in mappings)
             and separated(mappings), "overlapping or malformed mappings")
        ports = [tuple(words(x, 3, "ports")) for x in vector(p["ports"], 2, "port pairs")]
        need(all(sem <= a <= sem+0xffc and a % 4 == 0 for group in ports for a in group),
             "ports outside observational semaphore page")
        entry, site, link, tail, lock, cons = words(p["regular"], 6, "regular ABI pins")
        reg_pcs = (entry, site, link, tail)
        need(all(pc(x) and x >= BASE and x not in (ACQUIRE, RELEASE) and
                 not (SECONDARY[0] <= x <= 0x84004d80 or SELECT <= x < 0x84059c00) for x in reg_pcs) and
             len(set(reg_pcs)) == 4 and call_link(site, link), "regular public/lock PC pins")
        self.pools = {
            "S": Pool(N, gp+0x7e0, gp+0x7d8, 0x3e901ba4, gp+0x7e4, 0x3e901ba8,
                      0x1d, 0x18, sb, SECONDARY, ports[0]),
            "R": Pool(R, gp+0x7dc, gp+0x7ec, cons, 0x3e901bb0, lock,
                      0x14, 0x4c, rb, reg_pcs, ports[1]),
        }
        self.limit = gp-0x7e8
        fields = [(PTR, 4), (self.limit, 4), (0x3e901b9c, 8), (0x3e901bac, 4)]
        for x in self.pools.values():
            fields += [(x.tab, 4), (x.prod, 2), (x.cons, 2), (x.total, 4), (x.lock, 4)]
        if self.stats:
            fields.append((self.stats, 0x50))
        need(all(RAM <= a and a+n <= RAM+0x5000 and a % min(n, 4) == 0 for a, n in fields)
             and separated(fields), "aliased or out-of-RAM metadata/statistics object")
        self.runs = p["runs"]
        shape(self.runs, "SR RS", "both order pins required")
        for run in self.runs.values():
            shape(run, "guest run sha256 calls", "run pin schema")
            need(sha_pin(run["sha256"]) and all(type(run[k]) is str and run[k].strip()
                                                for k in ("guest", "run")), "run provenance pins")
            for call in vector(run["calls"], 2, "two caller links required"):
                need(call_link(*words(call, 2, "call pin")), "invalid caller link")
        need(self.runs["SR"]["run"] != self.runs["RS"]["run"], "orders must be separate runs")


class Memory:
    def __init__(self, regions, images):
        self.regions = regions
        self.images = [bytearray(buf) for buf in images]

    def locate(self, addr, size):
        for (base, _), buf in zip(self.regions, self.images):
            i = addr-base
            if 0 <= i <= len(buf)-size:
                return buf, i
        raise Reject(f"ordinary access outside pinned mappings: {addr:#x}")

    def read(self, addr, size):
        buf, i = self.locate(addr, size)
        return int.from_bytes(buf[i:i+size], "little")

    def write(self, addr, size, value):
        buf, i = self.locate(addr, size)
        buf[i:i+size] = value.to_bytes(size, "little")

    def freeze(self):
        return tuple(map(bytes, self.images))


@dataclass
class Step:
    rows: list
    after: tuple
    reads: set
    writes: set


def predict(layout, role, images, call):
    """Predict using entry bytes, not the observed memory rows or prior summaries."""
    m = Memory(layout.regions, images)
    x, raw = layout.pools[role], layout.held[role]
    rows, reads, writes = [], set(), set()

    def peek(a, n):
        reads.update(range(a, a+n))  # also include address/precondition dependencies
        return m.read(a, n)

    def rd(a, n, at=None):
        v = peek(a, n)
        rows.append(["r", at, a, n, v])
        return v

    def wr(a, n, v, at=None):
        rows.append(["w", at, a, n, v])
        writes.update(range(a, a+n))
        m.write(a, n, v)

    secondary = role == "S"
    table, prod, cons = peek(x.tab, 4), peek(x.prod, 2), peek(x.cons, 2)
    need(table == x.base+0x100 and prod < x.cap and cons < x.cap, "table/cursor precondition")
    if not secondary:
        need(peek(layout.limit, 4) == x.cap, "regular limit precondition")
    used = (prod-cons) % x.cap
    need(0 < used < x.cap-1, "resident arc ambiguous or does not have room")
    resident = set()
    for i in range(used):
        v = peek(table+2*((cons+i) % x.cap), 2)
        need(v < x.cap and v not in resident and v not in layout.held.values(),
             "bad resident token or held ID is already resident")
        resident.add(v)
    stats = peek(PTR, 4)
    need(stats == layout.stats, "shared stats pointer differs from fixture")

    entry, acq, acquired, tail = x.pcs
    caller_site, caller_link = call
    req, status, release = x.ports
    owner = layout.hart << 8
    rows += [["enter", caller_site, entry, caller_link, raw, layout.abi],
             ["acquire", acq, ACQUIRE, acquired, x.lock]]
    need(rd(x.lock, 4) == x.slot, "wrong lock descriptor slot")
    # Compare native lock traffic; do not read, mutate or simulate a semaphore image.
    rows += [["w", None, req, 4, owner|0x40], ["r", STATUS_PC, status, 4, 0x10000|owner],
             ["acquired", acquired, acquired, 0] + ([raw] if secondary else [])]

    def native(at):
        return at if secondary and layout.path == "native" else None

    if secondary:
        if layout.path == "w27":
            rows += [["select", SELECT, 0, raw], ["body", BODY, raw]]
        rd(x.tab, 4, native(0x84004d26))
        rd(x.prod, 2, native(0x84004d2c))
    else:
        rd(x.prod, 2)
        rd(layout.limit, 4)
        rd(x.tab, 4)
    total = rd(x.total, 4, native(0x84004d30))
    rd(PTR, 4, native(0x84004d40))
    wr(table+2*prod, 2, raw, native(0x84004d44))
    wr(x.total, 4, (total+1)&MASK, native(0x84004d4c))
    prewrap = (prod+1)&0xffff
    nxt = 0 if prewrap == x.cap else prewrap

    def bump_stat():
        if stats:
            a = stats+x.stat
            wr(a, 4, (rd(a, 4, native(0x84004d54))+1)&MASK, native(0x84004d58))

    if secondary:
        bump_stat()
        rows.append(["wrap", WRAP, prewrap])
        wr(x.prod, 2, nxt, CURSOR_SH)
    else:
        wr(x.prod, 2, nxt)
        bump_stat()
    rows.append(["release", tail, RELEASE, caller_link, x.lock, layout.abi])
    rd(x.lock, 4)
    rows += [["w", RELEASE_STORE_PC, release, 4, owner], ["return", caller_link, caller_link, 0, layout.abi]]
    return Step(rows, m.freeze(), reads, writes)


def cut(layout, provenance, row):
    index, guest, run, enc = vector(row, 4, "cut schema")
    need(u32(index) and [guest, run] == provenance, "cut not from pinned guest/run")
    imgs = []
    for (_, size), text in zip(layout.regions, vector(enc, 3, "full cut mappings required")):
        need(type(text) is str and len(text) == 2*size, "cut byte length")
        try:
            buf = bytes.fromhex(text)
        except ValueError as exc:
            raise Reject("cut is not hex bytes") from exc
        need(len(buf) == size, "cut byte length")
        imgs.append(buf)
    return index, tuple(imgs)


def check_run(layout, order, doc):
    shape(doc, "code order guest run hart rows cuts", "capture schema")
    pin = layout.runs[order]
    provenance = [pin["guest"], pin["run"]]
    need(exact([doc["code"], doc["order"], doc["hart"], doc["guest"], doc["run"]],
               [layout.code, order, layout.hart]+provenance), "capture identity/order/owner differs")
    c = [cut(layout, provenance, x) for x in vector(doc["cuts"], 4, "four observed cuts required")]
    need(c[1][1] == c[2][1], f"{order}: interstage bytes changed")
    rows = doc["rows"]
    need(type(rows) is list, "ordered observer ledger required")
    cursor, steps = 0, {}
    for i, role in enumerate(order):
        start, before = c[2*i]
        end, after = c[2*i+1]
        step = predict(layout, role, before, pin["calls"][i])
        need(start == cursor and end == start+len(step.rows)-1 and end < len(rows),
             f"{order}/{role}: missing phase or misanchored cut")
        for j, want in enumerate(step.rows, start):
            got = vector(rows[j], len(want)+1, f"{order}/{role}: malformed row {j}")
            if want[0] in ("r", "w"):
                need(pc(got[2]) and got[2] >= BASE, f"bad access PC at row {j}")
                if want[1] is None:  # no PC pin in scoped sources for this access
                    want = [want[0], got[2], *want[2:]]
            need(exact(got, [j, *want]), f"{order}/{role}: unexpected {want[0]} row {j}")
        need(after == step.after, f"{order}/{role}: full postimage mismatch")
        cursor, steps[role] = end+1, step
    need(cursor == len(rows), f"{order}: extra observations")
    return [imgs for _, imgs in c], steps


def disjoint(a, b):
    need(not (a.writes & b.writes), "overlapping ordinary byte writes")
    need(not (a.writes & b.reads or b.writes & a.reads), "cross-stage read dependency")


def parse(data):
    def unique(items):
        obj = dict(items)
        need(len(obj) == len(items), "duplicate JSON member")
        return obj
    return json.loads(data, object_pairs_hook=unique)


def verify_pair(trusted_pins, sr_bytes, rs_bytes):
    """Receipt pins must be obtained independently of the submitted receipt files."""
    layout = Layout(trusted_pins)
    checked = []
    for order, data in zip(("SR", "RS"), (sr_bytes, rs_bytes)):
        need(type(data) is bytes and digest(data) == layout.runs[order]["sha256"],
             f"{order}: receipt bytes not pinned by trusted observer")
        checked.append(check_run(layout, order, parse(data)))
    (sr, a), (rs, b) = checked
    need(sr[0] == rs[0], "different initial bytes across orders")
    disjoint(a["S"], a["R"])
    for role in "SR":
        need((a[role].reads, a[role].writes) == (b[role].reads, b[role].writes),
             "ordinary footprint changed with order")
    need(sr[-1] == rs[-1], "ordinary final bytes differ across orders")
    return {"code": layout.code, "scope": "scoped ordinary bytes; semaphore observations only",
            "write_bytes": {k: len(v.writes) for k, v in a.items()},
            "mid_sha256": {"SR": digest(b"".join(sr[1])), "RS": digest(b"".join(rs[1]))},
            "final_sha256": digest(b"".join(sr[-1]))}


def main(argv):
    if len(argv) != 3:
        print("usage: dual_return.py TRUSTED_PINS.json SR.json RS.json", file=sys.stderr)
        return 2
    try:
        pins, sr, rs = (Path(name).read_bytes() for name in argv)
        print(json.dumps(verify_pair(parse(pins), sr, rs), sort_keys=True))
    except (OSError, ValueError) as exc:
        print(f"rejected: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
