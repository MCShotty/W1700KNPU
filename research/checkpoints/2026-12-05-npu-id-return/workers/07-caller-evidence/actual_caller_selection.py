"""Read-only caller checks on the three pinned, loader-published CODE files."""

from dataclasses import dataclass, replace
from hashlib import sha256
import json
import os
from pathlib import Path

import w25_callers as w

BASE = 0x84000000  # s4 static.parent.guest_base
AFTER_ACQUIRE, PUT_SELECTOR = 0x84004baa, 0x84058c00
C_SIZE, C_PUT, C_FORWARD = 490, 0x8405893e, 0x84058902
CONT = 0x46510008  # s9 local caller continuation, not a firmware callsite

# s12: loader.rows.parent.copied, build.parent_code, loader.rows.candidate.copied.
_IMAGES = {
    "selected": ("W25_SELECTED_CODE", "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"),
    "w24": ("W25_PARENT_CODE", "493f96396713f8d23fd77ad17dc2e40a56a23624f64b88642cc1c4ea784123ab"),
    "w25": ("W25_CHILD_CODE", "f1ea9aed72bee4f767030946a6c186f931f7e63993d513aff55117c226d150a1"),
}
_SITES = {"s2": (0x84009f6c,), "s3": (0x8400b308, 0x8400b342)}
_PREFIX = {  # s2:109–110 and s3:172–174, in little-endian encoding
    w.RX: bytes.fromhex("13172500 9387413d"),
    w.RETURN_CONSUMER: bytes.fromhex("5971 97978fba 9387c78c"),
}
_CALLER_SAVED = {1, *range(5, 8), *range(10, 18), *range(28, 32)}


def _sx(value, bits):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


def _direct_kind(rd):
    return {0: "jump", 1: "call"}.get(rd, "non-abi-link")


@dataclass(frozen=True)
class Word(w.Instruction):
    bits: int = 0
    rs1: int | None = None
    rs2: int | None = None
    imm: int | None = None

    @property
    def link(self):
        return None if self.kind in ("plain", "unknown") else super().link

    def evidence(self):
        out = super().evidence()
        out["bits"] = f"{self.bits:0{2 * self.width}x}"
        out.update((k, getattr(self, k)) for k in ("rs1", "rs2", "imm") if getattr(self, k) is not None)
        return out


def decode(code, pc, base=BASE):
    """Decode RV32IMC transfers and step over a bounded non-control subset.

    Unsupported 16/32-bit words are unknown (not NOPs). Unsupported framing,
    out-of-image and truncated words are evidence errors. No register values
    are read and a register-indirect target is not guessed.
    """
    offset = pc - base
    w._need(0 <= pc <= w.MASK and pc % 2 == 0 and 0 <= offset <= len(code) - 2,
            f"{w._hex(pc)}: missing or unaligned instruction parcel")
    b = int.from_bytes(code[offset:offset + 2], "little")
    width = 2 if b & 3 != 3 else 4
    w._need(b & 31 != 31 and offset + width <= len(code),
            f"{w._hex(pc)}: unsupported length or truncated instruction")
    if width == 4:
        b = int.from_bytes(code[offset:offset + 4], "little")

    def ins(form, kind="plain", **fields):
        return Word(pc, form, width, kind, bits=b, **fields)

    def direct(form, rd, imm):
        return ins(form, _direct_kind(rd), rd=rd, target=(pc + imm) & w.MASK)

    def branch(form, r1, r2, imm):
        return ins(form, "branch", rs1=r1, rs2=r2, target=(pc + imm) & w.MASK)

    def indirect(form, rd, rs, imm):
        kind = "return" if (rd, rs, imm) == (0, 1, 0) else "indirect"
        return ins(form, kind, rd=rd, rs1=rs, imm=imm)

    if width == 2:
        q, f, d, r2 = b & 3, b >> 13, b >> 7 & 31, b >> 2 & 31
        ci = _sx((b >> 12 & 1) << 5 | r2, 6)
        if q == 1 and f in (1, 5):
            imm = ((b >> 12 & 1) << 11 | (b >> 11 & 1) << 4 | (b >> 9 & 3) << 8
                   | (b >> 8 & 1) << 10 | (b >> 7 & 1) << 6 | (b >> 6 & 1) << 7
                   | (b >> 3 & 7) << 1 | (b >> 2 & 1) << 5)
            return direct("c.jal" if f == 1 else "c.j", int(f == 1), _sx(imm, 12))
        if q == 1 and f in (6, 7):
            imm = ((b >> 12 & 1) << 8 | (b >> 10 & 3) << 3 | (b >> 5 & 3) << 6
                   | (b >> 3 & 3) << 1 | (b >> 2 & 1) << 5)
            return branch("c.beqz" if f == 6 else "c.bnez", 8 + (d & 7), 0, _sx(imm, 9))
        if q == 2 and f == 4 and d:
            flag = b >> 12 & 1
            if r2 == 0:
                return indirect("c.jalr" if flag else "c.jr", flag, d, 0)
            return ins("c.add", rd=d) if flag else ins("c.mv", rd=d, rs1=r2, imm=0)
        if q == 0 and f in (0, 2, 6) and (f != 0 or b & 0x1fe0):
            return ins({0: "c.addi4spn", 2: "c.lw", 6: "c.sw"}[f], rd=8 + (r2 & 7) if f != 6 else None)
        if q == 1 and f in (0, 2):
            return ins("c.li" if f == 2 else "c.addi", rd=d, rs1=0 if f == 2 else d, imm=ci)
        if q == 1 and f == 3 and d and ci:
            if d != 2:
                return ins("c.lui", rd=d, imm=ci << 12)
            imm = ((b >> 12 & 1) << 9 | (b >> 6 & 1) << 4 | (b >> 5 & 1) << 6
                   | (b >> 3 & 3) << 7 | (b >> 2 & 1) << 5)
            return ins("c.addi16sp", rd=2, rs1=2, imm=_sx(imm, 10))
        if q == 1 and f == 4 and (not b & 0x1000 or (b >> 10 & 3) == 2):
            return ins("c.alu", rd=8 + (d & 7))
        if q == 2 and ((f == 0 and not b & 0x1000) or (f == 2 and d) or f == 6):
            return ins({0: "c.slli", 2: "c.lwsp", 6: "c.swsp"}[f], rd=d if f != 6 else None)
    else:
        op, f, d, r1, r2 = b & 127, b >> 12 & 7, b >> 7 & 31, b >> 15 & 31, b >> 20 & 31
        imm = _sx(b >> 20, 12)
        if op == 0x6f:
            j = (b >> 31) << 20 | (b >> 21 & 0x3ff) << 1 | (b >> 20 & 1) << 11 | b & 0xff000
            return direct("jal", d, _sx(j, 21))
        if op == 0x67 and f == 0:
            return indirect("jalr", d, r1, imm)
        branches = {0: "beq", 1: "bne", 4: "blt", 5: "bge", 6: "bltu", 7: "bgeu"}
        if op == 0x63 and f in branches:
            j = (b >> 31) << 12 | (b >> 7 & 1) << 11 | (b >> 25 & 63) << 5 | (b >> 8 & 15) << 1
            return branch(branches[f], r1, r2, _sx(j, 13))
        if op in (0x17, 0x37):
            return ins("auipc" if op == 0x17 else "lui", rd=d, imm=_sx(b & 0xfffff000, 32))
        if op == 0x13 and (f not in (1, 5) or b >> 25 == 0 or (f == 5 and b >> 25 == 0x20)):
            names = ("addi", "slli", "slti", "sltiu", "xori", "srai" if b >> 30 else "srli", "ori", "andi")
            return ins(names[f], rd=d, rs1=r1, imm=r2 if f in (1, 5) else imm)
        if op == 0x03 and f in (0, 1, 2, 4, 5):
            return ins({0: "lb", 1: "lh", 2: "lw", 4: "lbu", 5: "lhu"}[f], rd=d, rs1=r1, imm=imm)
        if op == 0x33 and (b >> 25 in (0, 1) or (b >> 25 == 0x20 and f in (0, 5))):
            return ins("alu", rd=d)
        if op == 0x23 and f in (0, 1, 2):
            return ins("store")
        if op == 0x0f and f in (0, 1) and d == r1 == 0:
            return ins("fence")
    return ins("unsupported", "unknown")


def _resolve(setup, edge):
    """Resolve upper-immediate [+ ADDI] + JALR on a checked straight-line path."""
    if edge.form not in ("jalr", "c.jalr", "c.jr") or not edge.rs1 or not setup:
        return edge
    last, bias = setup[-1], 0
    if last.next_pc != edge.pc or last.rd != edge.rs1 or last.kind != "plain":
        return edge
    if last.form in ("addi", "c.addi") and last.rs1 == last.rd and len(setup) >= 2:
        u = setup[-2]
        if u.rd != last.rd or u.next_pc != last.pc or u.kind != "plain":
            return edge
        last, bias = u, last.imm
    if last.form not in ("lui", "c.lui", "auipc"):
        return edge
    value = last.imm + (last.pc if last.form == "auipc" else 0)
    return replace(edge, target=(value + bias + edge.imm) & (w.MASK - 1), kind=_direct_kind(edge.rd))


def _entry(code, pc):
    # Actual control transfer in the first (up to three) contiguous instructions;
    # no name-based substitution of the original prologue.
    first, setup = decode(code, pc), []
    i = first
    for n in range(3):
        if i.kind != "plain":
            edge = _resolve(setup, i)
            out = dict(first=first.evidence(), edge=edge.evidence(), route={
                "jump": "redirect", "call": "linking-transfer", "non-abi-link": "linking-transfer",
                "branch": "conditional-transfer",
            }.get(edge.kind, "unknown"))
            if edge != i:
                out["setup"] = [op.evidence() for op in setup]
            return out
        setup.append(i)
        if n < 2:
            i = decode(code, i.next_pc)
    original = _PREFIX.get(pc)
    return dict(first=first.evidence(), edge=None, route=(
        "original-prefix" if original and code[pc - BASE:pc - BASE + len(original)] == original
        else "straight-line-prefix; remainder unknown"))


def _rows(code, lo, hi):
    rows = {}
    while lo < hi:
        i = decode(code, lo)
        rows[lo] = i
        lo += i.width
    w._need(lo == hi, "instruction crosses bounded CODE scope")
    return rows


def _is_call(i):
    return i.kind in ("call", "indirect") and i.rd == 1


def _successors(i):
    # Syntactic, intra-function graph. An ra-linking call can return to its
    # link; no helper is visited and no predicate or return value is supplied.
    if i.kind == "return":
        return ()
    if i.kind == "jump":
        return (i.target,)
    if i.kind == "branch":
        return (i.target, i.next_pc)
    return (i.next_pc,) if i.kind == "plain" or _is_call(i) else (None,)


def _walk(rows, start, omit=()):
    todo, seen, open_exit = [start], set(), False
    while todo:
        pc = todo.pop()
        if pc in omit or pc in seen:
            continue
        if pc not in rows:
            open_exit = True
            continue
        seen.add(pc)
        todo.extend(_successors(rows[pc]))
    return seen, open_exit


def _native_slots(code, source, route):
    entry, end = w.NATIVE_SCOPES[source]
    edge = route["edge"]
    redirected = edge is not None and route["route"] == "redirect" and not entry <= int(edge["target"], 16) < end
    if redirected:
        seen, open_exit = set(), True
    else:
        try:
            seen, open_exit = _walk(_rows(code, entry, end), entry)
        except w.EvidenceError:  # still check the bytes at the historical offsets
            seen, open_exit = set(), True
    out = {}
    for pc in _SITES[source]:
        try:
            i = decode(code, pc)
        except w.EvidenceError as exc:
            out[w._hex(pc)] = dict(bytes_match=None, local_cfg="unknown", reason=str(exc))
            continue
        match = (i.form, i.width, i.rd, i.target) == ("jal", 4, 1, w.PUT)
        state = ("entry-redirects-out-of-scope" if redirected else "path" if pc in seen
                 else "unknown" if open_exit else "no-local-path")
        out[w._hex(pc)] = dict(bytes_match=match if i.kind != "unknown" else None, local_cfg=state)
        if not match:
            out[w._hex(pc)]["decoded"] = i.evidence()
    return out


def _predecessors(rows, reachable):
    preds = {pc: [] for pc in reachable}
    for pc in reachable:
        for target in _successors(rows[pc]):
            if target in preds:
                preds[target].append(pc)
    return preds


def _constant_or_forward(rows, preds, entry, pc, reg, forward):
    # Narrow reaching-definitions query, NOT a guest interpreter. Unknown
    # definitions, inputs, loads and other callee results remain unknown.
    todo, seen, values = [(pc, reg)], set(), set()
    while todo:
        at, r = todo.pop()
        if (at, r) in seen:
            continue
        seen.add((at, r))
        if r == 0:
            values.add(0)
            continue
        if at == entry or not preds.get(at):
            values.add(None)
        for before in preds.get(at, ()):
            i = rows[before]
            if _is_call(i) and r in _CALLER_SAVED:
                values.add("forward-result" if before == forward and r == 10 else None)
            elif i.rd != r:
                todo.append((before, r))
            elif i.form in ("addi", "c.li", "c.addi") and i.rs1 == 0:
                values.add(i.imm & w.MASK)
            elif i.form in ("c.mv", "addi", "c.addi") and i.imm == 0:
                todo.append((before, i.rs1))
            elif i.form in ("lui", "c.lui"):
                values.add(i.imm & w.MASK)
            else:
                values.add(None)
    return next(iter(values)) if len(values) == 1 else None


def _conditional(rows, entry, put, forward):
    reachable, open_exit = _walk(rows, entry)
    bypass, bypass_open = _walk(rows, entry, {put.pc})
    returns = any(rows[p].kind == "return" for p in bypass)
    result = dict(path_to_call=True if put.pc in reachable else None if open_exit else False,
                  return_path_bypassing_call=True if returns else None if bypass_open else False,
                  branch=None, put_arm_predicate="unknown")
    preds = _predecessors(rows, reachable)
    after, _ = _walk(rows, forward.next_pc, {forward.pc, put.pc})
    for pc in sorted(after & reachable, key=lambda p: (abs(p - forward.next_pc), p)):
        b = rows[pc]
        if b.kind != "branch":
            continue
        arms = [_walk(rows, p, {pc, forward.pc}) for p in _successors(b)]
        reaches = [put.pc in seen for seen, _ in arms]
        if reaches.count(True) != 1 or arms[reaches.index(False)][1]:
            continue
        arm = "taken" if reaches[0] else "fallthrough"
        branch = dict(b.evidence(), arm_to_put=arm)
        if result["branch"] is None:
            result["branch"] = branch
        if b.form not in ("beq", "bne"):
            continue
        values = {_constant_or_forward(rows, preds, entry, pc, r, forward.pc) for r in (b.rs1, b.rs2)}
        if values == {"forward-result", w.MASK}:
            eq = (b.form == "beq") == reaches[0]
            result.update(branch=branch, put_arm_predicate="forward result " + ("==" if eq else "!=") + " -1")
            break
    return result


def _linked_call(rows, preds, pc, target):
    i = rows.get(pc)
    w._need(i is not None and i.form == "jalr", f"{w._hex(pc)}: missing compiled JALR")
    setup, edge, at = [], i, pc
    for _ in range(2):
        incoming = preds.get(at, ())
        if len(incoming) != 1:
            break  # a local path might skip address setup
        prev = rows[incoming[0]]
        if prev.kind != "plain" or prev.next_pc != at:
            break
        setup.insert(0, prev)
        edge, at = _resolve(setup, i), prev.pc
        if edge.target is not None:
            break
    w._need((edge.width, edge.rd, edge.target, edge.link) == (4, 1, target, pc + 4),
            f"{w._hex(pc)}: unresolved or wrong compiled call or true link")
    return setup[-1], edge


def _w24(code, images):
    rows = _rows(code, w.BODY, w.BODY + C_SIZE)
    preds = _predecessors(rows, _walk(rows, w.BODY)[0])
    setup, put = _linked_call(rows, preds, C_PUT, w.PUT)
    _, forward = _linked_call(rows, preds, C_FORWARD, 0x84057400)
    dispatch = _rows(code, w.DISPATCH, w.BODY)
    rx = decode(code, w.RX)
    hops = [dispatch[p] for p in sorted(_walk(dispatch, w.DISPATCH)[0]) if dispatch[p].kind == "jump"]
    w._need((rx.form, rx.width, rx.rd, rx.target) == ("jal", 4, 0, w.DISPATCH)
            and any(i.target == w.BODY for i in hops), "missing public RX to W24 C route")
    extents = ((w.RX, w.RX + 4), (w.DISPATCH, w.BODY + C_SIZE))
    copies = [key for key, image in images.items()
              if all(code[a - BASE:b - BASE] == image[a - BASE:b - BASE] for a, b in extents)]
    w._need("w25" in copies, "W25 did not retain the linked W24 entry/dispatch/body")
    return dict(identical_outer_bytes_in=copies, dispatch_transfers=[i.evidence() for i in dispatch.values()
                if i.kind != "plain"], address_setup=setup.evidence(), put=put.evidence(),
                after_forward_link=w._hex(forward.link), conditional=_conditional(rows, w.BODY, put, forward))


def _completed_row(row, child):
    required = [("public", w.PUT, CONT), ("acquire", 0x840064b4, AFTER_ACQUIRE),
                ("acquire-return", AFTER_ACQUIRE, AFTER_ACQUIRE)]
    if child:
        required += [("select", PUT_SELECTOR, AFTER_ACQUIRE), ("source", PUT_SELECTOR + 24, PUT_SELECTOR + 12),
                     ("source-return", PUT_SELECTOR + 12, PUT_SELECTOR + 12),
                     ("epilogue", 0x84004c04, PUT_SELECTOR + 12)]
    required += [("release", 0x8400651c, CONT), ("caller", CONT, CONT)]
    marks = row["marks"]
    w._need(type(marks) is list and all(type(m) is list and len(m) == 5 and type(m[0]) is str
            and all(type(v) is int and 0 <= v <= w.MASK for v in m[1:]) for m in marks), "malformed public marks")
    seq = [tuple(m[:3]) for m in marks]
    if not child and len(seq) == len(required) + 1 and seq[3][:2] == ("epilogue", 0x84004c04):
        del seq[3]
    w._need(seq == required and row["halt"] is None and marks[2][4] == 0
            and type(row["return_word"]) is int and marks[-1][4] == row["return_word"],
            "not a completed normal public put receipt")
    return row["return_word"]


def _runtime(receipt, pair_sha, digests):
    try:
        w._need(receipt["pair"] == pair_sha and receipt["parent"] == digests["w24"]
                and receipt["child"] == digests["w25"] and receipt["physical"] is False
                and receipt["engine_retirement_observed"] is False and receipt["modeled_callees"] == [],
                "RETURN.json does not describe the checked offline W24/W25 pair")
        cases = receipt["cases"]
        names = {f"h{h}:{name}" for h in (0, 1, 2, 3, 4, 7) for name in ("empty", "middle", "wrap", "last-room")}
        w._need(type(cases) is dict and set(cases) == names, "incomplete normal public fixture cases")
        for case in cases.values():
            w._need(_completed_row(case["parent"], False) == _completed_row(case["child"], True),
                    "parent/child public return mismatch")
    except (KeyError, TypeError) as exc:
        raise w.EvidenceError("malformed RETURN.json fixture receipt") from exc
    return dict(basis="existing s13 receipt, tied to s12 and CODE digests; not rerun", normal_put_pairs=len(cases),
                normal_put_invocations=2 * len(cases), public=w._hex(w.PUT), continuation=w._hex(CONT),
                via_listed_sites=False, outer_rx="s4/s6 report local public RX fixtures; incoming worker edges static only")


def _path(env):
    value = os.environ.get(env)
    w._need(value, f"missing local path in {env}")
    return Path(value)


def _read(path):
    w._need(path.is_file(), f"expected a local regular file: {path.name}")
    return path.read_bytes()


def actual_inputs():
    """Return a JSON-compatible summary. Reads only the pinned CODE and local receipts."""
    images, digests = {}, {}
    for key, (env, expected) in _IMAGES.items():
        images[key] = _read(_path(env))
        digests[key] = sha256(images[key]).hexdigest()
        w._need(digests[key] == expected, f"{env}: wrong published CODE digest")
    per_image = {}
    for key, code in images.items():
        rx, consumer, put = (_entry(code, pc) for pc in (w.RX, w.RETURN_CONSUMER, w.PUT))
        hook = decode(code, AFTER_ACQUIRE)
        per_image[key] = dict(outer_rx=rx, return_consumer=consumer, public_put=put, post_acquire=hook.evidence(),
                              original_slots={**_native_slots(code, "s2", rx), **_native_slots(code, "s3", consumer)})
    site = per_image["w25"]["post_acquire"]
    w._need((site["form"], site["width"], site["rd"], site["target"]) == ("jal", 4, 0, w._hex(PUT_SELECTOR))
            and decode(images["w24"], AFTER_ACQUIRE).bits == 0x7ec1d683, "unexpected W24/W25 post-acquire word")
    put_prefix = slice(w.PUT - BASE, AFTER_ACQUIRE - BASE)
    w._need(images["w25"][put_prefix] == images["w24"][put_prefix], "changed public put prefix before W25 hook")
    here = _path("W25_HERE")
    receipt = w._load(_read(here / "RETURN.json").decode("utf-8"), "s13")
    return dict(verified_code_images=len(images), original_listings={s: [w.Instruction(pc, "jal", 4, "call", w.PUT, 1).evidence()
                for pc in pcs] for s, pcs in _SITES.items()}, images=per_image, w24_c=_w24(images["w24"], images),
                w25_public_prefix_matches_w24=True,
                runtime=_runtime(receipt, sha256(_read(here / "PAIR.json")).hexdigest(), digests),
                limits="Local CFG only; no worker or device execution. No natural caller selection or external retirement inferred.")


if __name__ == "__main__":
    try:
        print(json.dumps(actual_inputs(), sort_keys=True, separators=(",", ":")))
    except (OSError, UnicodeError, w.EvidenceError) as exc:
        raise SystemExit(f"invalid actual caller evidence: {exc}") from exc
