"""Read-only verifier for the six W29 wrapper observations. No runner or sender."""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import struct

BASE = 0x84000000
ISLAND = (0x8405C000, 0x8405C800)
PARENT_SHA256 = "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c"
SCHEMA = "w29-provider/v1"
SCOPE = "normal-only/relocated-provider/checked-RV32/six-SET-replies"
SIDES = ("parent", "child")
CUTS = ("wrapper", "implementation", "implementation-link", "wrapper-ret", "binding-link")
SAVED = (3, 4, 8, 9, *range(18, 28))  # gp, tp and s0–s11
DIAG_CALL, DIAG_TARGET, DIAG_LINK = 0x8400FBA0, 0x840048F4, 0x8400FBA4
MASK = 0xffffffff


@dataclass(frozen=True)
class Wrapper:
    api: int
    name: str
    entry: int
    size: int
    width: int
    call: int
    impl: int

    @property
    def link(self):
        return self.call + 4

    @property
    def ret(self):
        return self.entry + self.size - 2

    @property
    def reader(self):
        return "w29_read_byte" if self.width == 1 else "w29_read_word"

    @property
    def route(self):
        return f"w29_{self.name}_route"


SPECS = (
    Wrapper(18, "band0", 0x8400FF88, 20, 1, 0x8400FF90, 0x8400DCC0),
    Wrapper(32, "txcheck", 0x8400FB84, 48, 4, 0x8400FBA6, 0x8400E30E),
    Wrapper(8, "pkt", 0x8400FEBE, 18, 4, 0x8400FEC4, 0x8400DBBE),
    Wrapper(23, "txpkt", 0x8400FB2E, 18, 4, 0x8400FB34, 0x8400E2BC),
    Wrapper(7, "ba", 0x8400FEAC, 18, 4, 0x8400FEB2, 0x8400DC0E),
    Wrapper(12, "force", 0x8400FF0C, 20, 1, 0x8400FF14, 0x8400DACE),
)


class VerificationError(ValueError):
    pass


def need(ok, where):
    if not ok:
        raise VerificationError(where)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def uint(value, bits=32):
    return type(value) is int and 0 <= value < 1 << bits


def obj(value, where, keys=None):
    need(isinstance(value, dict) and (keys is None or set(value) == set(keys)), where)
    return value


def array(value, where, size=None):
    need(isinstance(value, list) and (size is None or len(value) == size), where)
    return value


def json_object(raw, where):
    def unique(pairs):
        result = dict(pairs)
        need(len(result) == len(pairs), f"{where}: duplicate JSON key")
        return result

    def bad_constant(_):
        raise VerificationError(f"{where}: non-JSON number")

    return obj(json.loads(raw, object_pairs_hook=unique, parse_constant=bad_constant), where)


def symbol_pcs(pair):
    symbols = obj(obj(pair.get("build"), "PAIR build").get("symbols"), "PAIR symbols")
    pcs = {}
    for name in ("w29_read_byte", "w29_read_word", *(w.route for w in SPECS)):
        pc = obj(symbols.get(name), name).get("pc")
        need(uint(pc) and ISLAND[0] <= pc < ISLAND[1] and pc % 2 == 0, name)
        pcs[name] = pc
    need(len(set(pcs.values())) == len(pcs), "aliased reader or route symbols")
    return pcs


def instruction(code, pc, size):
    off = pc - BASE
    need(0 <= off and off + size <= len(code), f"CODE extent at {pc:#x}")
    return int.from_bytes(code[off:off + size], "little")


def signed(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def jal_target(pc, word, rd):
    if word & 0xfff != (rd << 7) | 0x6f:
        return None
    imm = ((word >> 31) << 20 | ((word >> 12) & 0xff) << 12
           | ((word >> 20) & 1) << 11 | ((word >> 21) & 0x3ff) << 1)
    return (pc + signed(imm, 21)) & MASK


def dispatch_call(pc, word, size):
    """Return (direct target, rs1, displacement); JALR needs a source register."""
    if size == 4:
        if (target := jal_target(pc, word, 1)) is not None:
            return target, None, 0
        if word & 0x7fff == 0x00e7:  # jalr ra,imm(rs1)
            return None, (word >> 15) & 31, signed(word >> 20, 12)
    if size == 2:
        if word & 0xe003 == 0x2001:  # RV32 c.jal
            imm = (((word >> 12) & 1) << 11 | ((word >> 11) & 1) << 4
                   | ((word >> 9) & 3) << 8 | ((word >> 8) & 1) << 10
                   | ((word >> 7) & 1) << 6 | ((word >> 6) & 1) << 7
                   | ((word >> 3) & 7) << 1 | ((word >> 2) & 1) << 5)
            return (pc + signed(imm, 12)) & MASK, None, 0
        if word & 0xf07f == 0x9002 and (word >> 7) & 31:  # c.jalr, not ebreak
            return None, (word >> 7) & 31, 0
    raise VerificationError("dispatch is not a linking RV32 call")


def check_code(parent, child, pcs):
    """Check the fixed-site instructions, independently of the execution report."""
    def op(code, pc, size, value):
        need(instruction(code, pc, size) == value, f"unexpected instruction at {pc:#x}")

    def ops(code, pc, *words):
        for size, word in words:
            op(code, pc, size, word)
            pc += size

    def jal(code, pc, rd, target):
        need(jal_target(pc, instruction(code, pc, 4), rd) == target, f"unexpected JAL at {pc:#x}")

    for w in SPECS:
        route, reader = pcs[w.route], pcs[w.reader]
        # The captured load must be the first instruction at the C reader symbol.
        first = instruction(child, reader, 2)
        if w.width == 4 and first == 0x4508:  # c.lw a0,8(a0)
            pass
        else:
            op(child, reader, 4, 0x00854503 if w.width == 1 else 0x00852503)
        need(route + 12 <= ISLAND[1], f"{w.name}: C call outside island")
        jal(child, route + 8, 1, reader)  # reader RA recorded as route+12
        if w.api == 32:
            for code in (parent, child):
                ops(code, w.entry, (2, 0x1141), (2, 0xc422), (4, 0x0be00613),
                    (2, 0x842a), (4, 0x0000d597), (4, 0x52658593),
                    (4, 0x0000d517), (4, 0x6ae50513), (2, 0xc606))
                jal(code, DIAG_CALL, 1, DIAG_TARGET)
            op(parent, DIAG_LINK, 2, 0x4408)  # c.lw a0,8(s0)
            op(child, DIAG_LINK, 2, 0x8522)   # c.mv a0,s0; don't split the JAL
            jal(child, w.call, 1, route)     # not a direct JAL to the old target
        else:
            if w.width == 1:
                op(parent, w.entry, 4, 0x00854503)  # lbu a0,8(a0)
                op(child, w.entry + 4, 2, 0x1141)  # byte: frame decrement stays native
            else:
                ops(parent, w.entry, (2, 0x4508), (2, 0x1141))
            jal(child, w.entry, 0, route)
            jal(child, w.call, 1, w.impl)
        jal(parent, w.call, 1, w.impl)
        for code in (parent, child):
            op(code, w.call - (8 if w.api == 32 else 2), 2, 0xc606)  # save ra
            s0_restore = ((2, 0x4422),) if w.api == 32 else ()
            ops(code, w.link, (2, 0x40b2), *s0_restore,
                (2, 0x4505), (2, 0x0141), (2, 0x8082))


AUX = {"npu_bootstrap_begin", "npu_bootstrap_finish", "public-irq", "retail-isr", "retail-wifi"}


def check_observations(report, pcs, images=None):
    """Validate the six ordered chains without needing raw register vectors."""
    need(report.get("schema") == SCHEMA and report.get("scope") == SCOPE, "capture schema/scope")
    need(digest(report.get("pair")) and digest(report.get("source_lock")), "capture identity fields")
    for flag in ("physical", "observer_writes", "fixture_sequence_sent"):
        need(report.get(flag) is False, f"capture must declare {flag}=false")
    cohorts = obj(report.get("cohorts"), "cohorts", SIDES)
    pairs = {}
    for side in SIDES:
        c = obj(cohorts[side], side)
        host = obj(c.get("host"), f"{side}: host")
        need(host.get("host_entry") == "airoha_npu_wlan_init_session"
             and host.get("endpoint_entered") is False
             and host.get("simulated_kernel_services") is True, f"{side}: host scope")
        frames = array(host.get("frames"), f"{side}: host frames", len(SPECS))
        rows = array(c.get("requests"), f"{side}: requests", len(SPECS))
        timeline = array(c.get("timeline"), f"{side}: timeline")
        transfers = []
        for item in timeline:
            array(item, f"{side}: timeline item")
            need(bool(item) and isinstance(item[0], str), f"{side}: timeline item")
            if item[0] in ("submit", "reply"):
                need(len(item) == 3 and all(uint(v) for v in item[1:]), f"{side}: timeline transfer")
                transfers.append(item)
        need(transfers == [[tag, w.api, serial] for serial, w in enumerate(SPECS, 2)
                           for tag in ("submit", "reply")], f"{side}: submit/reply order")
        for serial, (w, r, frame) in enumerate(zip(SPECS, rows, frames), 2):
            at = f"{side}/{w.name}"
            obj(r, at)
            obj(frame, f"{at}: host frame")
            for key, val in (("api", w.api), ("serial", serial), ("bytes", 12), ("flags", 7)):
                need(uint(r.get(key)) and r[key] == val and uint(frame.get(key))
                     and frame[key] == val, f"{at}: {key}")
            need(r.get("name") == w.name and uint(frame.get("header"))
                 and uint(frame.get("host_service_link"), 64), f"{at}: identity")
            req = r.get("request")
            need(digest(req) and req == r.get("snapshot") == r.get("reply")
                 == frame.get("request") == frame.get("reply"), f"{at}: snapshot/frame/reply join")
            d = obj(r.get("dispatch"), f"{at}: dispatch", ("pc", "word", "size", "target", "link", "sp"))
            need(all(uint(v) for v in d.values()) and d["size"] in (2, 4)
                 and uint(d["word"], 8 * d["size"]) and d["pc"] >= BASE and d["pc"] % 2 == 0
                 and d["target"] == w.entry and d["link"] == d["pc"] + d["size"], f"{at}: dispatch")
            target, _, _ = dispatch_call(d["pc"], d["word"], d["size"])
            need(target in (None, w.entry), f"{at}: encoded dispatch target")
            if images is not None:
                need(instruction(images[side], d["pc"], d["size"]) == d["word"], f"{at}: dispatch CODE")
            need(uint(r.get("ret_target")) and r["ret_target"] == d["link"], f"{at}: return target")
            cuts = obj(r.get("cuts"), f"{at}: cuts", CUTS)
            for name, cut in cuts.items():
                obj(cut, f"{at}/{name}", ("gpr", "ra", "sp"))
                need(digest(cut["gpr"]) and uint(cut["ra"]) and uint(cut["sp"]), f"{at}/{name}: projection")

            load_pc = pcs[w.reader] if side == "child" else DIAG_LINK if w.api == 32 else w.entry
            load, = array(r.get("loads"), f"{at}: exactly one load", 1)
            obj(load, f"{at}: load", ("pc", "offset", "width", "value_sha256"))
            need(all(uint(load[k]) for k in ("pc", "offset", "width"))
                 and (load["pc"], load["offset"], load["width"]) == (load_pc, 8, w.width)
                 and digest(load["value_sha256"]), f"{at}: payload load")
            chain = []
            for e in array(r.get("events"), f"{at}: events"):
                array(e, f"{at}: event")
                need(len(e) >= 3 and isinstance(e[0], str) and uint(e[1]), f"{at}: event format")
                if e[0] == "resident-store":
                    need(len(e) == 3 and (e[2] == "zero" or digest(e[2])), f"{at}: store token")
                else:
                    need(all(uint(v) for v in e[1:]) and len(e) == (4 if e[0] == "binding-link" else 3),
                         f"{at}: event operands")
                if e[0] not in AUX:
                    chain.append(e)
            need(bool(chain) and chain[0][0] == "binding" and BASE <= chain[0][1] <= d["pc"], f"{at}: binding entry")
            expected = [chain[0], ["dispatch", d["pc"], d["link"]], ["wrapper", w.entry, d["link"]]]
            if w.api == 32:
                expected += [["pre-diagnostic-call", DIAG_CALL, DIAG_LINK],
                             ["pre-diagnostic-link", DIAG_LINK, DIAG_LINK]]
            if side == "child":
                expected.append(["C-reader", load_pc, pcs[w.route] + 12])
            expected += [["value-read", load_pc, w.width], ["implementation", w.impl, w.link]]
            if w.api == 32:
                stores = [e for e in chain if e[0] == "resident-store"]
                need(len(stores) == 1 and stores[0][1] == 0x8400E320, f"{at}: observed resident store")
                expected += stores
            expected += [["implementation-link", w.link, w.link], ["wrapper-ret", w.ret, d["link"]],
                         ["binding-link", d["link"], d["link"], 1]]
            need(chain == expected, f"{at}: wrapper event order/PC/link")
            join = (d, frame, load["value_sha256"])
            if side == "parent":
                pairs[w.name] = join
            else:
                need(join == pairs[w.name], f"{w.name}: parent/child dispatch, frame or loaded value differs")


def compare_registers(report, samples):
    """Compare paired cuts. With no samples, compare only published projections."""
    if samples is not None:
        obj(samples, "sample cohorts", SIDES)
    for side in SIDES:
        if samples is None:
            continue
        vectors = obj(samples[side], f"{side}: sample wrappers", (w.name for w in SPECS))
        for w, r in zip(SPECS, report["cohorts"][side]["requests"]):
            cuts = obj(vectors[w.name], f"{side}/{w.name}: sample cuts", CUTS)
            for cut in CUTS:
                at = f"{side}/{w.name}/{cut}"
                g = array(cuts[cut], f"{at}: GPR vector", 32)
                need(all(uint(v) for v in g) and g[0] == 0, f"{at}: RV32 vector")
                need(r["cuts"][cut] == dict(gpr=sha(struct.pack("<32I", *g)), ra=g[1], sp=g[2]),
                     f"{at}: vector does not bind to cut")
    for i, w in enumerate(SPECS):
        for cut in CUTS:
            if samples is not None:
                p, c = (samples[s][w.name][cut] for s in SIDES)
                diff = [j for j, (a, b) in enumerate(zip(p, c)) if a != b]
                need(not diff, f"{w.name}/{cut}: different GPRs at indices {diff}")
            else:
                p, c = (report["cohorts"][s]["requests"][i]["cuts"][cut] for s in SIDES)
                need(p == c, f"{w.name}/{cut}: different register projections")


def check_public_abi(report, samples):
    """Check ABI facts per image, not equality of the two images' registers."""
    for side in SIDES:
        c = report["cohorts"][side]
        local = None
        for w, r, frame in zip(SPECS, c["requests"], c["host"]["frames"]):
            at = f"{side}/{w.name}"
            d, cuts = r["dispatch"], r["cuts"]
            sp, ra = d["sp"], d["link"]
            need(sp >= 16 and sp % 16 == 0, f"{at}: dispatch stack alignment")
            for cut in CUTS:
                inner = cut in ("implementation", "implementation-link")
                need((cuts[cut]["ra"], cuts[cut]["sp"]) == ((w.link, sp - 16) if inner else (ra, sp)),
                     f"{at}/{cut}: RA/SP")
            if samples is None:
                continue  # no a0/s0 (or other register values) in these projections
            entry, impl, link, ret, resume = (samples[side][w.name][cut] for cut in CUTS)
            ptr, value = entry[10], impl[10]
            need(0 < ptr <= MASK - 11 and ptr % 4 == 0 and local in (None, ptr), f"{at}: snapshot pointer")
            local = ptr
            _, rs1, disp = dispatch_call(d["pc"], d["word"], d["size"])
            if rs1 not in (None, 1):  # ra itself, if used as source, isn't captured before dispatch
                need(((entry[rs1] + disp) & (MASK - 1)) == w.entry, f"{at}: indirect dispatch operand")
            need(value < 1 << (8 * w.width) and sha(value.to_bytes(w.width, "little"))
                 == r["loads"][0]["value_sha256"], f"{at}: native a0 / loaded value")
            if w.width == 4:
                need(sha(struct.pack("<3I", frame["header"], w.api, value)) == r["snapshot"],
                     f"{at}: native word does not match snapshot digest")
            need(all(impl[i] == (ptr if i == 8 and w.api == 32 else entry[i]) for i in SAVED),
                 f"{at}: saved registers / TXcheck s0 source at implementation")
            need(all(link[i] == impl[i] and ret[i] == resume[i] == entry[i] for i in SAVED),
                 f"{at}: saved registers not restored")
            need(ret[10] == resume[10] == 1, f"{at}: handled a0")


def verify(delivery, pair, parent, child, *, registers=None, delivery_sha256=None):
    """Join local byte strings. This API checks layout, not full CODE provenance."""
    if delivery_sha256 is not None:
        need(digest(delivery_sha256) and sha(delivery) == delivery_sha256, "DELIVERY pin mismatch")
    # The inner runner prints a single prefixed JSON object; the file export is unprefixed.
    mark = b"W29_PROVIDER "
    report = json_object(delivery[len(mark):] if delivery.startswith(mark) else delivery, "DELIVERY")
    need(report.get("pair") == sha(pair), "DELIVERY does not join this PAIR")
    pcs = symbol_pcs(json_object(pair, "PAIR"))
    if "samples" in report:
        need(registers is None and "register_capture" not in report, "ambiguous register evidence")
        samples = obj(report["samples"], "inline samples")
    else:
        need(digest(report.get("register_capture")), "missing register_capture digest")
        if registers is None:
            need(delivery_sha256 is not None, "projection-only mode requires an independent DELIVERY SHA-256 pin")
            samples = None
        else:
            samples = json_object(registers, "registers")
            canon = json.dumps(samples, sort_keys=True, separators=(",", ":")).encode()
            need(sha(canon) == report["register_capture"], "register_capture mismatch")
    check_code(parent, child, pcs)
    check_observations(report, pcs, dict(parent=parent, child=child))
    compare_registers(report, samples)
    check_public_abi(report, samples)
    return dict(wrappers=len(SPECS), register_comparison="full-vectors" if samples is not None else "pinned-projections",
                public_abi="captured-register-checks" if samples is not None else "observable-links-stack-and-result-only",
                observer_writes="declared-false; not audited", txcheck_diagnostic="call site and resume; body not classified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("delivery", "pair", "parent_code", "child_code"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--registers", type=Path, help="local callback-registers.json export")
    parser.add_argument("--delivery-sha256", help="independent pin; required with no register vectors")
    parser.add_argument("--child-sha256", help="optional independent pin for the whole child CODE")
    a = parser.parse_args()
    try:
        parent, child = a.parent_code.read_bytes(), a.child_code.read_bytes()
        need(sha(parent) == PARENT_SHA256, "parent CODE is not the pinned direct W28 parent")
        if a.child_sha256 is not None:
            need(digest(a.child_sha256) and sha(child) == a.child_sha256, "child CODE pin mismatch")
        result = verify(a.delivery.read_bytes(), a.pair.read_bytes(), parent, child,
                        registers=a.registers.read_bytes() if a.registers else None,
                        delivery_sha256=a.delivery_sha256)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"verification failed: {exc}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
