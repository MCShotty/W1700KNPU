"""Check the recorded W29 wrapper executions. Reads DELIVERY, PAIR and W29_REGISTERS only."""

from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct


SIDES = ("parent", "child")
CUTS = ("wrapper", "implementation", "implementation-link", "wrapper-ret", "binding-link")
INNER = ("implementation", "implementation-link")
SAVED = (3, 4, 8, 9, *range(18, 28))  # gp, tp and s0-s11
BASE = 0x84000000
ISLAND = (0x8405C000, 0x8405C800)
PARENT_CODE_SHA = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
TABLE_PC, DISPATCH_PC, REPLY_PC = 2214873764, 2214873774, 2214873022
DISPATCH_WORD = 0x9582  # RV32 c.jalr a1; writes x1, not its target operand
DIAG_CALL, DIAG_LINK = 0x8400FBA0, 0x8400FBA4
RESIDENT_STORE = 0x8400E320
CUT_BYTES = struct.Struct("<32I")


@dataclass(frozen=True)
class _Wrapper:
    api: int
    name: str
    entry: int
    span: int
    width: int
    call: int
    native: int

    @property
    def link(self):
        return self.call + 4

    @property
    def ret(self):
        return self.entry + self.span - 2


# INTERFACES.md: ordered successful SETs, public spans and native call sites.
WRAPPERS = (
    _Wrapper(18, "band0", 0x8400FF88, 20, 1, 0x8400FF90, 0x8400DCC0),
    _Wrapper(32, "txcheck", 0x8400FB84, 48, 4, 0x8400FBA6, 0x8400E30E),
    _Wrapper(8, "pkt", 0x8400FEBE, 18, 4, 0x8400FEC4, 0x8400DBBE),
    _Wrapper(23, "txpkt", 0x8400FB2E, 18, 4, 0x8400FB34, 0x8400E2BC),
    _Wrapper(7, "ba", 0x8400FEAC, 18, 4, 0x8400FEB2, 0x8400DC0E),
    _Wrapper(12, "force", 0x8400FF0C, 20, 1, 0x8400FF14, 0x8400DACE),
)
NAMES = tuple(w.name for w in WRAPPERS)


class VerificationError(ValueError):
    pass


def _need(ok, where):
    if not ok:
        raise VerificationError(where)


def _sha(data):
    return sha256(data).hexdigest()


def _digest(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _u32(value):
    return type(value) is int and 0 <= value < (1 << 32)


def _obj(value, at, keys=None):
    _need(type(value) is dict and (keys is None or value.keys() == set(keys)), at)
    return value


def _array(value, at, size=None):
    _need(type(value) is list and (size is None or len(value) == size), at)
    return value


def _json(raw, at):
    def unique(pairs):
        result = dict(pairs)
        _need(len(result) == len(pairs), f"{at}: duplicate JSON key")
        return result

    def non_json(_):
        raise VerificationError(f"{at}: non-JSON number")

    return _obj(json.loads(raw, object_pairs_hook=unique, parse_constant=non_json), at)


def _path(name):
    value = os.environ.get(name)
    _need(bool(value), f"missing required environment variable {name}")
    return Path(value)


def _reader_sites(build):
    symbols = _obj(build["symbols"], "PAIR symbols")
    spans = []

    def site(name):
        sym = _obj(symbols[name], f"PAIR {name}")
        pc, size = sym["pc"], sym["bytes"]
        _need(_u32(pc) and _u32(size) and pc % 2 == size % 2 == 0 and size > 0
              and ISLAND[0] <= pc < pc + size <= ISLAND[1], f"PAIR {name}: island span")
        spans.append((pc, pc + size))
        return pc, size

    readers = {1: site("w29_read_byte")[0], 4: site("w29_read_word")[0]}
    sites = {}
    for w in WRAPPERS:
        route, size = site(f"w29_{w.name}_route")
        _need(size > 12, f"PAIR {w.name}: reader link outside route")
        sites[w.name] = (readers[w.width], route + 12)  # call in route at +8
    spans.sort()
    _need(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "PAIR: aliased island symbols")
    return sites


def _bind_vectors(row, samples, at):
    _obj(samples, f"{at}: private cuts", CUTS)
    projections = _obj(row["cuts"], f"{at}: DELIVERY cuts", CUTS)
    for cut in CUTS:
        where = f"{at}/{cut}"
        g = _array(samples[cut], f"{where}: 32 RV32 registers", 32)
        _need(all(_u32(v) for v in g) and g[0] == 0, f"{where}: invalid RV32 vector")
        p = _obj(projections[cut], f"{where}: projection", ("gpr", "ra", "sp"))
        _need(_u32(p["ra"]) and _u32(p["sp"])
              and (p["ra"], p["sp"], p["gpr"]) == (g[1], g[2], _sha(CUT_BYTES.pack(*g))),
              f"{where}: private vector disagrees with DELIVERY")


def _check_return_cuts(cuts, caller_link, native_link, sp, at):
    """Return contract on already validated vectors, independent of pair equality."""
    _need(sp >= 16 and sp % 16 == 0, f"{at}: dispatch stack alignment")
    for cut in CUTS:
        ra_sp = (native_link, sp - 16) if cut in INNER else (caller_link, sp)
        _need(tuple(cuts[cut][1:3]) == ra_sp, f"{at}/{cut}: exact RA/SP")
    ret, resume = cuts["wrapper-ret"], cuts["binding-link"]
    _need(ret[10] == resume[10] == 1, f"{at}: handled a0 at wrapper RET and binding resume")
    _need(ret == resume, f"{at}: registers changed on wrapper RET")


def _matches(event, want):
    return (type(event) is list and len(event) == len(want)
            and all(_digest(got) if item is _digest else type(got) is type(item) and got == item
                    for got, item in zip(event, want)))


def _events(row, w, d, load_pc, reader_link, at):
    events = iter(_array(row["events"], f"{at}: events"))

    def take(tag, *operands):
        event = next(events, None)
        _need(_matches(event, (tag, *operands)), f"{at}: expected {tag} in observed sequence")
        return event

    take("public-irq", 2214604978, 2216689664)
    take("binding", 2214873658, 2214872936)
    take("npu_bootstrap_begin", 2214857486, 2214873736)
    take("table-read", TABLE_PC, w.entry)
    take("dispatch", d["pc"], d["link"])
    take("wrapper", w.entry, d["link"])
    if w.api == 32:
        take("pre-diagnostic-call", DIAG_CALL, DIAG_LINK)
        take("pre-diagnostic-link", DIAG_LINK, DIAG_LINK)
    c_reads = 0
    if reader_link is not None:
        take("C-reader", load_pc, reader_link)
        c_reads += 1
    take("value-read", load_pc, w.width)
    take("implementation", w.native, w.link)
    token = take("resident-store", RESIDENT_STORE, _digest)[2] if w.api == 32 else None
    take("implementation-link", w.link, w.link)
    take("wrapper-ret", w.ret, d["link"])
    take("binding-link", d["link"], d["link"], 1)
    take("npu_bootstrap_finish", 2214857744, 2214873804)
    take("reply-store", REPLY_PC, 4, 7)
    take("mailbox-return", 7)
    end = object()
    _need(next(events, end) is end, f"{at}: extra event after mailbox return")
    return c_reads, token


def _row(side, w, serial, row, frame, g, table, c_site):
    at = f"{side}/{w.name}"
    _obj(row, at)
    _obj(frame, f"{at}: host frame")
    _need(row["name"] == w.name, f"{at}: request order/name")
    for key, expected in (("api", w.api), ("bytes", 12), ("serial", serial), ("flags", 7)):
        _need(_u32(row[key]) and _u32(frame[key]) and row[key] == frame[key] == expected,
              f"{at}: request/frame {key}")
    digest = row["request"]
    _need(_digest(digest) and digest == row["snapshot"] == row["reply"]
          == frame["request"] == frame["reply"], f"{at}: request/snapshot/reply join")
    _need(_u32(frame["header"]), f"{at}: host frame header")
    _need(table == {"initial": "wrapper", "writes": []}, f"{at}: installed table entry/writes")

    d = _obj(row["dispatch"], f"{at}: dispatch", ("pc", "word", "size", "target", "link", "sp"))
    _need(all(_u32(v) for v in d.values())
          and (d["pc"], d["word"], d["size"]) == (DISPATCH_PC, DISPATCH_WORD, 2),
          f"{at}: dispatch instruction/site/size")
    _need(_u32(row["ret_target"]) and row["ret_target"] == d["link"] == d["pc"] + d["size"],
          f"{at}: exact dispatch return target")
    _bind_vectors(row, g, at)
    rs1 = (d["word"] >> 7) & 31
    entry, impl, inner_return, ret, resume = (g[cut] for cut in CUTS)
    _need(d["target"] == w.entry == (entry[rs1] & ~1), f"{at}: indirect dispatch target")
    _check_return_cuts(g, d["link"], w.link, d["sp"], at)

    ptr, arg = entry[10], impl[10]
    _need(0 < ptr <= (1 << 32) - 12 and ptr % 4 == 0, f"{at}: local snapshot pointer")
    _need(all(impl[i] == (ptr if i == 8 and w.api == 32 else entry[i]) for i in SAVED)
          and all(inner_return[i] == impl[i] and ret[i] == resume[i] == entry[i] for i in SAVED),
          f"{at}: native saved-register contract")
    load_pc, reader_link = c_site if side == "child" else (DIAG_LINK if w.api == 32 else w.entry, None)
    load, = _array(row["loads"], f"{at}: exactly one payload read", 1)
    _obj(load, f"{at}: read", ("pc", "offset", "width", "value_sha256"))
    _need(all(_u32(load[k]) for k in ("pc", "offset", "width"))
          and (load["pc"], load["offset"], load["width"]) == (load_pc, 8, w.width),
          f"{at}: payload read PC/offset/width")
    _need(arg < (1 << (8 * w.width)) and _sha(arg.to_bytes(w.width, "little")) == load["value_sha256"],
          f"{at}: loaded bytes do not match native a0")
    if w.width == 4:  # No private packet input: don't guess the upper bytes of byte reads.
        _need(_sha(struct.pack("<3I", frame["header"], w.api, arg)) == row["snapshot"],
              f"{at}: native word does not match the captured snapshot hash")
    return _events(row, w, d, load_pc, reader_link, at)


def _timeline(cohort, token, at):
    # Join the per-row terminal observations to the ordered transfers. This is
    # not a check of the wait duration or any physical completion.
    transfers = {"submit", "guest-reply", "mailbox-return", "reply"}
    seen = []
    for event in _array(cohort["timeline"], f"{at}: timeline"):
        _need(type(event) is list and event and type(event[0]) is str, f"{at}: timeline event")
        if event[0] in transfers or event[:2] == ["store", RESIDENT_STORE]:
            seen.append(event)
    want = []
    for serial, w in enumerate(WRAPPERS, 2):
        want.append(("submit", w.api, serial))
        if w.api == 32:
            want.append(("store", RESIDENT_STORE, token))
        want.extend((("guest-reply", w.api, REPLY_PC), ("mailbox-return", w.api, 7),
                     ("reply", w.api, serial)))
    _need(len(seen) == len(want) and all(_matches(e, v) for e, v in zip(seen, want)),
          f"{at}: timeline submit/guest-reply/mailbox/host-reply join")


def check():
    """Check the supplied read-only artifacts; return counts, not captured values."""
    here = _path("W29_HERE")
    report = _json((here / "DELIVERY.json").read_bytes(), "DELIVERY")
    _need(report.get("schema") == "w29-provider/v1"
          and report.get("scope") == "normal-only/relocated-provider/checked-RV32/six-SET-replies"
          and report.get("physical") is False, "DELIVERY schema/scope")
    raw = _path("W29_REGISTERS").read_bytes()
    _need("samples" not in report and _sha(raw) == report["register_capture"],
          "W29_REGISTERS does not match DELIVERY's exact-byte digest")
    samples = _obj(_json(raw, "W29_REGISTERS"), "private cohorts", SIDES)
    pair_raw = (here / "PAIR.json").read_bytes()
    _need(_sha(pair_raw) == report["pair"], "PAIR does not match DELIVERY")
    build = _obj(_json(pair_raw, "PAIR")["build"], "PAIR build")
    _need(_digest(build["source_lock"]) and build["source_lock"] == report["source_lock"],
          "PAIR/DELIVERY source lock")
    _need(build["parent_code"] == PARENT_CODE_SHA and _digest(build["code"])
          and build["code"] != PARENT_CODE_SHA, "PAIR: expected distinct direct parent and child CODE pins")
    c_sites = _reader_sites(build)
    cohorts = _obj(report["cohorts"], "DELIVERY cohorts", SIDES)

    verified = {side: {} for side in SIDES}
    c_reads = dict.fromkeys(SIDES, 0)
    for side in SIDES:
        cohort = _obj(cohorts[side], side)
        code = cohort["pre"]["code"]
        _need(code["base"] == BASE and code["sha256"] == build["parent_code" if side == "parent" else "code"],
              f"{side}: DELIVERY/PAIR CODE identity")
        rows = _array(cohort["requests"], f"{side}: requests", len(WRAPPERS))
        frames = _array(cohort["host"]["frames"], f"{side}: host frames", len(WRAPPERS))
        table = _obj(cohort["table"], f"{side}: cohort table", NAMES)
        vectors = _obj(samples[side], f"{side}: private wrappers", NAMES)
        tx_token = None
        for serial, (w, row, frame) in enumerate(zip(WRAPPERS, rows, frames), 2):
            hits, token = _row(side, w, serial, row, frame, vectors[w.name], table[w.name], c_sites[w.name])
            c_reads[side] += hits
            if w.api == 32:
                tx_token = token
            verified[side][w.name] = (row["dispatch"], frame, token)
        _timeline(cohort, tx_token, side)

    paired_cuts = 0
    for w in WRAPPERS:
        _need(verified["parent"][w.name] == verified["child"][w.name],
              f"{w.name}: paired dispatch, host frame or store token differs")
        for cut in CUTS:
            _need(samples["parent"][w.name][cut] == samples["child"][w.name][cut],
                  f"{w.name}/{cut}: paired RV32 vectors differ")
            paired_cuts += 1
    return {"requests": sum(map(len, verified.values())), "paired_cuts": paired_cuts, "c_reads": c_reads}


if __name__ == "__main__":
    print(json.dumps(check(), separators=(",", ":")))
