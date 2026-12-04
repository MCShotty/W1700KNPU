"""Static preservation audit of the three existing checked-loader views.

Run: python audit_primary_order.py --repo /path/to/checkout [--cache CACHE]
Import: audit(views) binds the exact three (CODE, published DATA) byte pairs.
The individual instruction checkers are also usable on *unqualified* fixtures.
"""
import argparse
import hashlib
import importlib
import json
from pathlib import Path
import sys
from dataclasses import dataclass

from primary_order_rv import AuditError, CODE_BASE, Image, Insn, need


# s7 table / s6 build.parent; s5 and s3 loader.rows.candidate (copied, runtime_data).
# These are published DATA hashes, not build DATA hashes.
PINS = (
    ("selected", "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
     "63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6"),
    ("reader", "c01c1eb471632fbdee86dab5ebaa1798ea7e715cdd651a4d3c19444c73e1d0a8",
     "5cae8ff9094845aba869bcd9ca505e8e8195c3e0f07abb57f4f0b708047a0a43"),
    ("consumer", "bbc22f7d427f8503bbfbe7013500ed22992658b7cdc8b442d4878b6aa4e093ad",
     "700feb335103c7e7029cc544986cc22b540d7f805141a7531ecf0140a0253c8a"),
)
STAGE = Path("research/checkpoints/2026-12-04-npu-stage-consumer")  # s4

# s7: entry splice, replay extent, resume. s8: known next poll entry.
HOOK, STUB, RESUME, POLL = 0x8400F5FE, 0x8405402C, 0x8400F602, 0x8400F638
STUB_END = STUB + 16
# s2, s8: instruction-bounded native primary worker and its caller window.
WORKER = (0x8400A3F6, 0x8400A5FA)
CALLER = (0x8400E4DE, 0x8400E51E)
# s2/s6: scheduler public entry, optional checked scheduler body and extents.
PUBLISH, SCHEDULE, FREE = 0x8400F8BE, STUB_END, 0x84004D0E
STORE_OPS = {"sw", "sh", "sb", "c.sw", "c.swsp", "other-store"}


def sha(buf):
    return hashlib.sha256(buf).hexdigest()


def _bind(views, pins):
    need(isinstance(views, (list, tuple)) and len(views) == len(pins),
         "wrong number of checked-loader views")
    for (name, expected_code, expected_data), pair in zip(pins, views, strict=True):
        need(isinstance(pair, (list, tuple)) and len(pair) == 2 and
             all(type(buf) is bytes for buf in pair), f"{name}: expected immutable CODE, DATA bytes")
        code, data = pair
        need(sha(code) == expected_code, f"{name}: unrecognized loader CODE")
        need(sha(data) == expected_data, f"{name}: unrecognized published DATA (mixed, raw or changed)")
    return tuple((name, pair[0]) for (name, _, _), pair in zip(pins, views, strict=True))


def load_views(repo, cache=None):
    """Use the project's real checked-loader provider; no raw-pair fallback."""
    directory = (Path(repo) / STAGE).resolve()
    source = directory / "stage_views.py"
    need(source.is_file(), f"missing checked-loader provider {source}")
    sys.path.insert(0, str(directory))
    try:
        provider = importlib.import_module("stage_views")
        need(Path(provider.__file__).resolve() == source,
             "stage_views imported from a different checkout")
        return provider.inputs(cache=cache)
    finally:
        sys.path.pop(0)


def hx(n):
    return f"0x{n:08x}"


def expect(insn, op, *args):
    need(insn.op == op and insn.args == args,
         f"{hx(insn.pc)}: expected {op}{args}, decoded {insn.op}{insn.args} ({insn.hexword()})")
    return insn


def jal(image, pc, rd, target):
    i = expect(image.at(pc), "jal", rd, target)
    image.at(target)  # Must also be file-backed under this CODE mapping.
    return i


def no_barrier(i):
    need(not i.barrier, f"{hx(i.pc)}: misplaced MISC-MEM ({i.hexword()})")


def decode_order(image):
    """Check the local hook/replay shape and return actual decoded instructions."""
    hook = jal(image, HOOK, 0, STUB)
    body = tuple(image.walk(STUB, STUB_END))
    need(len(body) == 5, f"{hx(STUB)}: replay must be five instructions in 16 bytes")
    fences = tuple(i for i in body if i.op == "fence")
    need(len(fences) == 2, f"{hx(STUB)}: replay needs exactly two FENCEs")
    for f in fences:
        fm, pred, succ, rs1, rd = f.args
        need(fm == 0 and pred != 0 and succ != 0 and rs1 == rd == 0,
             f"{hx(f.pc)}: expected ordinary FENCE with nonempty pred/succ, rs1=rd=x0")
    loads = tuple(i for i in body if i.op == "c.lwsp")
    owners = tuple(i for i in body if i.op == "c.sw")
    need(len(loads) == len(owners) == 1,
         f"{hx(STUB)}: expected one stack load and one compressed owner word store")
    load, owner = loads[0], owners[0]
    need(load.args[0] == owner.args[0] and owner.args[2] == 0 and
         load.pc < owner.pc and fences[0].pc < owner.pc < fences[1].pc,
         f"{hx(owner.pc)}: owner at offset 0 must use the reloaded word between the fences")
    end = jal(image, body[-1].pc, 0, RESUME)
    need(fences[1].end == end.pc, f"{hx(end.pc)}: second FENCE must precede the resume jump")
    return hook, body, fences, load, owner, end


def preserve(image, insns, what):
    for original in insns:
        got = image.at(original.pc)
        need(got == original, f"{what} at {hx(original.pc)}: {original.hexword()} -> {got.hexword()}")


def native_abi(image):
    """Decode the two gated lane calls and the native worker ABI, not Ghidra C."""
    caller, worker = ({i.pc: i for i in image.walk(*span)} for span in (CALLER, WORKER))
    for i in (*caller.values(), *worker.values()):
        no_barrier(i)
    for pc, op, args in (
        (0x8400E4DE, "c.li", (10, 0)),
        (0x8400E4E0, "jal", (1, POLL)),
        (0x8400E4E6, "c.li", (10, 1)),
        (0x8400E4EA, "jal", (1, POLL)),
        (0x8400E4F0, "c.li", (14, 1)),
        (0x8400E4F6, "lbu", (15, 21, 0)),
        (0x8400E4FA, "branch", (1, 14, 15, 0x8400E504)),
        (0x8400E4FE, "c.li", (10, 0)),
        (0x8400E500, "jal", (1, WORKER[0])),
        (0x8400E504, "lbu", (15, 21, 0)),
        (0x8400E508, "c.li", (14, 1)),
        (0x8400E50A, "branch", (1, 14, 15, 0x8400E514)),
        (0x8400E50E, "c.li", (10, 1)),
        (0x8400E510, "jal", (1, WORKER[0])),
        (0x8400E514, "lbu", (15, 21, 0)),
        (0x8400E518, "c.li", (14, 1)),
        (0x8400E51A, "branch", (1, 14, 15, 0x8400E636)),
    ):
        need(pc in caller, f"{hx(pc)}: not a native caller instruction boundary")
        expect(caller[pc], op, *args)
    for pc, op, args in (
        (WORKER[0], "c.addi16sp", (2, -0x50)),
        (0x8400A3FA, "c.swsp", (1, 2, 0x4C)),
        (0x8400A412, "c.mv", (25, 10)),
        (0x8400A4FA, "c.lwsp", (1, 2, 0x4C)),
        (0x8400A514, "c.addi16sp", (2, 0x50)),
        (0x8400A516, "c.jr", (1,)),
        (0x8400A542, "lw", (28, 17, 0)),
        (0x8400A562, "c.swsp", (28, 2, 0)),  # ninth uint32_t at 0(sp)
        (0x8400A56A, "c.mv", (12, 25)),
        (0x8400A570, "jal", (1, PUBLISH)),
        (0x8400A574, "c.bnez", (10, 0x8400A5B2)),
        (0x8400A584, "lhu", (10, 8, 0)),
        (0x8400A58C, "jal", (1, FREE)),
        (0x8400A590, "c.j", (0x8400A490,)),
    ):
        need(pc in worker, f"{hx(pc)}: not a native worker instruction boundary")
        expect(worker[pc], op, *args)
    for target in (POLL, WORKER[0], PUBLISH, FREE, 0x8400E636):
        image.at(target)
    return tuple(caller.values()), tuple(worker.values())


def scheduler_entry(image, name):
    """The s6 scheduler is not a fourth view; recognize its splice if present."""
    first = image.at(PUBLISH)
    if name != "selected" and first.op == "jal":
        return jal(image, PUBLISH, 0, SCHEDULE), (SCHEDULE, SCHEDULE + 308)
    expect(first, "c.addi", 2, -32)  # s6 native preimage 01 11 06 ce.
    expect(image.at(first.end), "c.swsp", 1, 2, 28)
    return first, (PUBLISH, PUBLISH + 500)


def _is_return(i):
    return (i.op, i.args) in (("c.jr", (1,)), ("jalr", (0, 1, 0)))


def _linked_target(i):
    if i.op == "jal" and i.args[0] == 1:
        return i.args[1]
    if i.op == "c.jal":
        return i.args[0]
    return None


def _successors(i, *, call_fallthrough=False):
    if i.op in {"branch", "c.beqz", "c.bnez"}:
        return i.end, i.args[-1]
    if i.op == "c.j" or (i.op == "jal" and i.args[0] == 0):
        return (i.args[-1],)
    if not i.control or (call_fallthrough and _linked_target(i) is not None):
        return (i.end,)
    return ()


def _graph(image, start, limit, goal=None):
    # A bounded direct CFG, with ordinary call-return edges for call discovery
    # only. This is not a path feasibility or liveness analysis.
    todo, seen = [start], {}
    while todo:
        pc = todo.pop()
        if pc not in seen and start <= pc < limit:
            i = image.at(pc)
            need(i.end <= limit, f"{hx(pc)}: crosses discovery window end")
            seen[pc] = i
            if pc != goal:
                todo.extend(_successors(i, call_fallthrough=True))
    return seen


@dataclass(frozen=True)
class Effect:
    store: Insn | None
    returns: bool
    inspected: tuple[Insn, ...]


def _first_effect(image, start, bounds):
    """Follow bounded continuations to the first non-stack integer store or ret.

    A branch is not guessed: follow both direct edges and reject distinct
    first stores. No calls/indirect jumps are silently stepped over here.
    """
    todo, seen, stores, returned = [start], {}, {}, False
    lo, hi = bounds
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        need(lo <= pc < hi, f"{hx(pc)}: left producer continuation bounds")
        i = image.at(pc)
        need(i.end <= hi, f"{hx(pc)}: crosses producer continuation bound")
        no_barrier(i)
        seen[pc] = i
        if i.op in STORE_OPS and i.args[1] != 2:
            need(i.op in {"c.sw", "sw"} and i.args[1] != 0,
                 f"{hx(pc)}: first non-stack store is not a register-based word store")
            stores[pc] = i
        elif _is_return(i):
            returned = True
        else:
            edges = _successors(i)
            need(edges, f"{hx(pc)}: cannot resolve continuation past {i.op}")
            todo.extend(edges)
    need(len(stores) <= 1, f"{hx(start)}: ambiguous first producer-store PC(s)")
    need(stores or returned, f"{hx(start)}: neither a store nor return found")
    return Effect(next(iter(stores.values()), None), returned, tuple(seen[p] for p in sorted(seen)))


def producer(image, scheduler):
    # s7 identifies the ordered producer event but does not supply its PC.
    # Start at the actual resume, NOT the next occurrence of a store pattern.
    after = _first_effect(image, RESUME, (RESUME, POLL))
    if after.store is not None:
        return after, ((None, after),)
    # A producing caller can do the store after the writer returns. Restrict
    # discovery to the two evidenced dispatch entries (s8 poll, s2/s6 publish).
    # A linked call must have a local direct CFG to the actual writer hook.
    routes = []
    for lo, hi in ((POLL, PUBLISH), scheduler):
        for i in sorted(_graph(image, lo, hi).values(), key=lambda x: x.pc):
            target = _linked_target(i)
            if target is None or not 0x8400E7F0 <= target < HOOK:  # after s8's worker
                continue
            if HOOK not in _graph(image, target, RESUME, goal=HOOK):
                continue
            tail = _first_effect(image, i.end, (lo, hi))
            if tail.store is not None:
                routes.append((i, tail))
    need(routes, "no unambiguous word store after the writer on an evidenced dispatch route")
    return after, tuple(routes)


def instruction(i):
    r = {"pc": hx(i.pc), "size": i.size, "word": i.hexword(), "op": i.op, "args": i.args}
    if i.op == "fence":
        fm, pred, succ, rs1, rd = i.args
        def mask(v):
            return "".join(ch for bit, ch in ((8, "i"), (4, "o"), (2, "r"), (1, "w")) if v & bit)
        r.update(fm=fm, pred=pred, succ=succ, predecessor=mask(pred), successor=mask(succ), rs1=rs1, rd=rd)
    elif i.op == "jal":
        rd, target = i.args
        r.update(rd=rd, target=hx(target), link=hx(i.end) if rd else None)
    elif i.op in ("sw", "c.sw", "c.swsp", "c.lwsp"):
        reg, base, offset = i.args
        r.update(register=reg, base_register=base, offset=offset, width_bytes=4)
    return r


def audit(views):
    """Return a static receipt, or raise AuditError; no alternate pins or base."""
    bound = _bind(views, PINS)  # Bind all pairs before any instruction evidence.
    reference = reader_scheduler = None
    result = []
    for (name, code), (_, code_sha, data_sha) in zip(bound, PINS, strict=True):
        try:
            image = Image(code)
            hook, body, fences, load, owner, end = decode_order(image)
            caller, worker = native_abi(image)
            dispatch, sched_range = scheduler_entry(image, name)
            if name == "reader":
                reader_scheduler = dispatch
            if name == "consumer":
                need(dispatch == reader_scheduler, "scheduler entry changed from reader")
            reader_hook = jal(image, 0x8400C284, 0, 0x84054400) if name != "selected" else None
            if name == "consumer":  # s3: separate stage site, after both lane calls.
                stage_hook = jal(image, CALLER[1], 0, 0x84054B00)
            else:
                stage_hook = None
                need(image.at(CALLER[1]).word == 0xBA8F4B17, "native post-ABI AUIPC changed")
            after, routes = producer(image, sched_range)
            if reference is None:
                reference = (hook, *body, *after.inspected, *caller, *worker,
                             *(i for call, effect in routes for i in effect.inspected))
                ref_producers = tuple(effect.store for _, effect in routes)
            preserve(image, reference, "selected instruction changed")
            # If a producing dispatch call exists, retain that native call site
            # as well as its producer bytes. A scheduler entry detour can have
            # its own separately reported continuation, not the old entry path.
            if name == "selected":
                ref_calls = tuple(call for call, _ in routes if call is not None)
            preserve(image, ref_calls, "selected writer-call site changed")
            result.append({
                "name": name, "code_sha256": code_sha, "published_data_sha256": data_sha,
                "hook": instruction(hook), "reload": instruction(load),
                "fences": list(map(instruction, fences)), "owner": instruction(owner),
                "resume": instruction(end),
                "producer_routes": [{"writer_call": instruction(call) if call else None,
                                     "store": instruction(effect.store)} for call, effect in routes],
                "retained_selected_producer_sites": [hx(i.pc) for i in ref_producers],
                "public_lane_calls": [{"lane": lane, **instruction(image.at(pc))}
                                      for lane, pc in enumerate((0x8400E500, 0x8400E510))],
                "ninth_argument": instruction(image.at(0x8400A562)),
                "publish_call": instruction(image.at(0x8400A570)),
                "free_call": instruction(image.at(0x8400A58C)),
                "scheduler_entry": instruction(dispatch),
                "reader_hook": instruction(reader_hook) if reader_hook else None,
                "stage_hook": instruction(stage_hook) if stage_hook else None,
            })
        except AuditError as exc:
            raise AuditError(f"{name}: {exc}") from exc
    return {
        "scope": "static instruction and continuation preservation in identified loader windows",
        "code_base": hx(CODE_BASE),
        "no_extra_misc_mem_scope": {"replay": [hx(STUB), hx(STUB_END)],
                                    "native_abi": [[hx(lo), hx(hi)] for lo, hi in (WORKER, CALLER)],
                                    "producer": "inspected prefixes to first store or return"},
        "limits": ["No whole-image fence census, dynamic path feasibility, or physical ordering proof.",
                   "Producer register identity in the handoff is from s7; static stores report encoded operands, not effective bus addresses.",
                   "s7 observed Linux consuming with owner set and producer unchanged in modeled phase snapshots.",
                   "No new ordering policy, cold-boot test, hardware test, or primary replacement pair."],
        "views": result,
    }


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo", required=True, type=Path)
    p.add_argument("--cache", type=Path, help="provider cache (selected/reader/consumer each with CODE, DATA)")
    args = p.parse_args(argv)
    try:
        receipt = audit(load_views(args.repo, args.cache))
    except (AuditError, OSError, ImportError) as exc:
        print(f"RX ordering audit failed: {exc}", file=sys.stderr)
        return 1
    receipt["loader_input"] = ("cache matched to existing published windows" if args.cache is not None else
                               "stage_views.inputs(): checked publication validated against its existing receipt")
    print(json.dumps(receipt, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
