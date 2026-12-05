#!/usr/bin/env python3
"""Read-only reconciliation of the W29 provider's six nominal observations."""
import argparse
import hashlib
import json
import os
import re
import struct

SCHEMA = "w29-provider/v1"
SCOPE = "normal-only/relocated-provider/checked-RV32/six-SET-replies"
RECEIPT = "w29-reconcile-receipt/v1"  # local trust record, not a producer schema
SIDES = ("parent", "child")
MT, SESSION, MEM, RETRY = FUNCTIONS = (
    "mt76_npu_init", "airoha_npu_wlan_init_session",
    "airoha_npu_wlan_init_memory", "airoha_npu_wlan_cmd_with_retry",
)
# API, name, wrapper entry, span, load width, original call, implementation
SPEC = (
    (18, "band0",   0x8400ff88, 20, 1, 0x8400ff90, 0x8400dcc0),
    (32, "txcheck", 0x8400fb84, 48, 4, 0x8400fba6, 0x8400e30e),
    (8,  "pkt",     0x8400febe, 18, 4, 0x8400fec4, 0x8400dbbe),
    (23, "txpkt",   0x8400fb2e, 18, 4, 0x8400fb34, 0x8400e2bc),
    (7,  "ba",      0x8400feac, 18, 4, 0x8400feb2, 0x8400dc0e),
    (12, "force",   0x8400ff0c, 20, 1, 0x8400ff14, 0x8400dace),
)
ORDER = [s[0] for s in SPEC]
CUTS = ("wrapper", "implementation", "implementation-link", "wrapper-ret", "binding-link")
DELAY, STORE = 0x8400420a, 0x8400e320
ZERO_STORE, FIRST_READ, RE_READ = 0x84000096, 0x84004f0a, 0x84004f16
AUX = {"public-irq": 0x840030b2, "retail-isr": 0x84003cd6,
       "retail-wifi": 0x84003a9c, "npu_bootstrap_begin": None, "npu_bootstrap_finish": None}
MAX_BYTES = 16 * 1024 * 1024


class Invalid(ValueError):
    pass


class Missing(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Invalid(reason)


def require(value, what):
    if value is None:
        raise Missing(what)
    return value


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def equal(actual, expected, what):
    # JSON equality here is type-sensitive (in particular, 0 is not false).
    need(canonical(actual) == canonical(expected), what)


def hexhash(value, what):
    need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value), what)
    return value


def uint(value, bits, what):
    need(type(value) is int and 0 <= value < (1 << bits), what)
    return value


def obj(value, what):
    need(type(value) is dict, what)
    return value


def keys(value, names, what):
    value = obj(value, what)
    if missing := set(names) - value.keys():
        raise Missing(f"{what}: {', '.join(sorted(missing))}")
    need(value.keys() == set(names), f"{what}: unexpected keys")
    return value


def seq(value, what, size=None):
    need(type(value) is list, what)
    if size is not None:
        if len(value) < size:
            raise Missing(f"{what}: have {len(value)}, need {size}")
        need(len(value) == size, f"{what}: unexpected extra observations")
    return value


def fields(value, what, **expected):
    for name, want in expected.items():
        equal(obj(value, what)[name], want, f"{what}: {name}")


def document(raw, what):
    def unique(pairs):
        out = {}
        for k, v in pairs:
            need(k not in out, f"{what}: duplicate JSON key {k!r}")
            out[k] = v
        return out

    def bad_number(_):
        raise Invalid(f"{what}: non-finite number")

    raw = require(raw, what)
    need(type(raw) is bytes and len(raw) <= MAX_BYTES, f"{what}: expected bounded file bytes")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=bad_number)
        canonical(value)  # also rejects float overflow and bounds recursion before cross-checks
    except (ValueError, RecursionError) as exc:
        raise Invalid(f"{what}: {exc}") from exc
    return obj(value, what)


def authenticate(capture, receipt, receipt_sha256):
    require(capture, "provider capture")
    require(receipt, "independent receipt")
    pin = hexhash(require(receipt_sha256, "trusted receipt SHA-256"), "receipt SHA-256")
    need(sha(receipt) == pin, "receipt SHA-256 mismatch")
    r = document(receipt, "receipt")
    fields(r, "receipt", schema=RECEIPT)
    need(sha(capture) == hexhash(r["capture_sha256"], "capture pin"), "capture SHA-256 mismatch")
    c = document(capture, "provider capture")
    fields(c, "provider capture", schema=SCHEMA, scope=SCOPE, physical=False,
           observer_writes=False, pair=hexhash(r["pair"], "pair pin"),
           source_lock=hexhash(r["source_lock"], "source-lock pin"))
    keys(c["cohorts"], SIDES, "cohorts")
    return r, c


def module_provenance(r, c):
    pins = obj(r["module_pins"], "module pins")
    if not pins:
        raise Missing("retained module pins")
    for v in pins.values():
        hexhash(v, "module pin")
    parts = keys(r["functions"], FUNCTIONS, "relocated function pins")
    for name, part in parts.items():
        keys(part, ("pc", "bytes", "elf", "module", "sha256"), name)
        pc = uint(part["pc"], 64, name)
        size = uint(part["bytes"], 64, name)
        need(pc and not pc % 4 and size and pc + size <= (1 << 64), f"{name}: body extent")
        hexhash(part["elf"], f"{name}: relocated ELF")
        hexhash(part["sha256"], f"{name}: relocated body")
        need(hexhash(part["module"], name) in pins.values(), f"{name}: unknown source module")
    for side in SIDES:
        fields(obj(c["cohorts"][side], side)["host"], f"{side} host provenance",
               module_pins=pins, functions=parts)
    return {"module_count": len(pins), "pinned_bodies": list(FUNCTIONS), "mt76_presence_is_not_execution": True}


def nominal(r):
    fixed = seq(r["nominal"], "independent nominal fingerprints", 6)
    for row, api in zip(fixed, ORDER):
        fields(row, "nominal pin", api=api)
        uint(row["header"], 32, "nominal header")
        hexhash(row["request"], "nominal frame digest")
        hexhash(row["value_sha256"], "nominal load digest")
    need(len({v["request"] for v in fixed}) == 6, "nominal request pins must be distinct")
    return fixed


def host_boundary(host, label):
    fields(host, label, host_entry=SESSION, software_delays=60, outer_probe_returned=False,
           endpoint_entered=False, mt76_probe_executed=False, simulated_kernel_services=True)
    parts = host["functions"]
    call = obj(host["provider_call"], "observed provider call")
    pc, link, sp = (uint(call[k], 64, k) for k in ("call_pc", "link", "sp"))
    word = uint(call["call_word"], 32, "provider BL word")
    sess = parts[SESSION]
    need(sess["pc"] <= pc < link < sess["pc"] + sess["bytes"] and link == pc + 4 and not pc % 4,
         "provider BL and resume must lie in init_session")
    disp = word & 0x3ffffff
    need(word >> 26 == 0x25 and pc + ((disp ^ 0x2000000) - 0x2000000) * 4 == parts[MEM]["pc"],
         "provider call is not a BL to pinned init_memory")
    entries = seq(host["entries"], "host entries")
    for entry in entries:
        name, at, ra, stack = seq(entry, "host entry", 4)
        need(name in (SESSION, MEM, RETRY), "entry outside provider scope")
        equal(at, parts[name]["pc"], "host body entry PC")
        uint(ra, 64, "host entry LR")
        uint(stack, 64, "host entry SP")
    names = [row[0] for row in entries]
    if SESSION not in names or MEM not in names:
        raise Missing("session or init_memory entry")
    need(names[0] == SESSION and names.count(SESSION) == names.count(MEM) == 1, "provider re-entry")
    equal(entries[names.index(MEM)], [MEM, parts[MEM]["pc"], link, sp], "init_memory entry context")
    ret, at, ra, stack, result = seq(host["provider_ret"], "provider RET observation", 5)
    need(ret in (MEM, RETRY), "RET is outside qualified provider bodies")
    at = uint(at, 64, "provider RET PC")
    need(parts[ret]["pc"] <= at < parts[ret]["pc"] + parts[ret]["bytes"] and not at % 4,
         "provider RET outside body extent")
    uint(ra, 64, "provider RET LR")
    equal([stack, result], [sp, 0], "provider RET SP/result")
    equal(host["caller_resume"], [link, ra, sp, 0], "real caller resume context")


def linux_requests(r, c):
    fields(c, "compiled-host origin (not a fixture send)", fixture_sequence_sent=False)
    for side in SIDES:
        host = c["cohorts"][side]["host"]
        host_boundary(host, side)
        d, = seq(host["discovery"], f"{side}: discovery prefix", 1)
        fields(d, "discovery", serial=1)
        for k in ("request", "reply"):
            hexhash(d[k], f"discovery {k} digest")
        for serial, (frame, pin) in enumerate(zip(seq(host["frames"], f"{side}: Linux frames", 6), nominal(r)), 2):
            fields(frame, f"{side} Linux submission {serial}", api=pin["api"], serial=serial,
                   bytes=12, header=pin["header"], request=pin["request"])
            uint(frame["host_service_link"], 64, "observed host service LR")
    return {"origin": "compiled AArch64 provider", "apis": ORDER, "serials": list(range(2, 8)),
            "stopped_at": "init_session resume after init_memory"}


def read_symbols(pair, pin):
    pair = require(pair, "local PAIR.json metadata")
    need(sha(pair) == pin, "PAIR.json SHA-256 mismatch")
    symbols = document(pair, "PAIR.json")["build"]["symbols"]
    names = [f"w29_{s[1]}_route" for s in SPEC] + ["w29_read_byte", "w29_read_word"]
    pcs = {k: uint(symbols[k]["pc"], 32, k) for k in names}
    need(len(set(pcs.values())) == len(pcs) and all(0x8405c000 <= v < 0x8405c800 and not v % 2
                                                    for v in pcs.values()), "W29 island symbol PCs")
    return pcs


def one(events, tag):
    hits = [e for e in events if e[0] == tag]
    hit, = seq(hits, tag, 1)
    return hit


def tagged(value, label):
    for e in seq(value, label):
        need(type(e) is list and e and type(e[0]) is str, f"{label}: untagged event")
        yield e


def guest_row(side, row, spec, serial, pin, symbols):
    api, name, entry, span, width, call, inner = spec
    label = f"{side}/{name}"
    h = pin["request"]
    fields(row, label, api=api, name=name, serial=serial, bytes=12, request=h, snapshot=h, reply=h, flags=7)
    disp = obj(row["dispatch"], f"{label}: checked dispatch")
    pc, size = uint(disp["pc"], 32, label), disp["size"]
    need(type(size) is int and size in (2, 4) and not pc % 2, f"{label}: dispatch instruction extent")
    uint(disp["word"], size * 8, "observed dispatch word")
    sp, link = uint(disp["sp"], 32, label), pc + size
    fields(disp, label, link=link, target=entry)
    fields(row, label, ret_target=link)
    core = []
    for e in tagged(row["events"], label):
        if e[0] in AUX:
            _, aux_pc, aux_ra = seq(e, e[0], 3)
            uint(aux_pc, 32, e[0]); uint(aux_ra, 32, e[0])
            if AUX[e[0]] is not None:
                equal(aux_pc, AUX[e[0]], f"{label}: auxiliary CPU visit")
        else:
            core.append(e)
    binding = one(core, "binding")
    for v in seq(binding, "binding entry", 3)[1:]:
        uint(v, 32, "binding entry context")
    expected = [binding, ["dispatch", pc, link], ["wrapper", entry, link]]
    load_pc = 0x8400fba4 if api == 32 else entry
    if api == 32:
        expected += [["pre-diagnostic-call", 0x8400fba0, 0x8400fba4],
                     ["pre-diagnostic-link", 0x8400fba4, 0x8400fba4]]
    if side == "child":
        load_pc = symbols["w29_read_byte" if width == 1 else "w29_read_word"]
        expected.append(["C-reader", load_pc, symbols[f"w29_{name}_route"] + 12])
    load, = seq(row["loads"], f"{label}: snapshot reads", 1)
    fields(load, label, pc=load_pc, offset=8, width=width, value_sha256=pin["value_sha256"])
    expected += [["value-read", load_pc, width], ["implementation", inner, call + 4]]
    if api == 32 and any(e[0] == "resident-store" for e in core):
        _, site, token = seq(one(core, "resident-store"), "resident store", 3)
        equal(site, STORE, "resident writer PC")
        need(hexhash(token, "recorded nonzero pointer token") != sha(bytes(4)), "zero pointer token")
        expected.append(["resident-store", STORE, token])
    expected += [["implementation-link", call + 4, call + 4], ["wrapper-ret", entry + span - 2, link],
                 ["binding-link", link, link, 1]]
    # A missing expected visit differs from a present visit with a wrong context/order.
    for e in expected:
        one(core, e[0])
    equal(core, expected, f"{label}: ordered wrapper/return path")
    cuts = keys(row["cuts"], CUTS, f"{label}: GPR cutpoints")
    for cut in CUTS:
        q = obj(cuts[cut], cut)
        hexhash(q["gpr"], f"{label}/{cut}: GPR digest")
        uint(q["sp"], 32, f"{label}/{cut}: SP")
        native = cut in ("implementation", "implementation-link")
        fields(q, f"{label}/{cut}", ra=call + 4 if native else link)
        if not native:
            fields(q, f"{label}/{cut}", sp=sp)


def rv32_results(r, c, pair):
    sy = read_symbols(pair, r["pair"])
    fixed = nominal(r)
    for side in SIDES:
        g = obj(c["cohorts"][side], side)
        fields(g, side, reset_stop=DELAY, clear_halfwords=0x7000)
        g["pre"]  # producer's opaque initial-copy field; not a new loader proof
        for serial, (row, spec, pin) in enumerate(zip(seq(g["requests"], f"{side}: RV32 requests", 6), SPEC, fixed), 2):
            guest_row(side, row, spec, serial, pin, sy)
    return {"requests_per_side": 6, "handled_at_binding_resume": 1, "internal_transport_flags": 7}


def frame_timeline(g):
    timeline = list(tagged(g["timeline"], "guest timeline"))
    for e in timeline:
        need(e[0] in ("submit", "reply", "store", "wait", "builder-read"), "unknown timeline event")
        seq(e, f"timeline {e[0]}", 3)
    expected = [[tag, api, serial] for serial, api in enumerate(ORDER, 2) for tag in ("submit", "reply")]
    frames = [e for e in timeline if e[0] in ("submit", "reply")]
    equal(seq(frames, "synchronous frame boundaries", 12), expected, "synchronous frame order")
    return timeline


def continuous_delivery(c):
    for side in SIDES:
        g = c["cohorts"][side]
        frame_timeline(g)
        for host, guest in zip(g["host"]["frames"], g["requests"]):
            fields(host, f"{side} host/RV32 handoff", **{k: guest[k] for k in
                   ("serial", "api", "bytes", "request", "reply", "flags")})
    return {"boundary": "synchronous modeled service per side, reset stop to host caller resume",
            "fixture_sequence_sent": False, "capture_replay_used_as_proof": False}


def effect_before_delay(c):
    for side in SIDES:
        g = c["cohorts"][side]
        events = g["requests"][1]["events"]  # the fixed TXcheck row
        _, _, token = one(events, "resident-store")
        timeline = frame_timeline(g)
        effect = [e for e in timeline if e[0] not in ("submit", "reply")]
        expected = [["store", ZERO_STORE, "zero"], ["builder-read", FIRST_READ, "zero"],
                    ["store", STORE, token], ["wait", DELAY, 100], ["builder-read", RE_READ, token]]
        equal(seq(effect, f"{side} resident/delay landmarks", 5), expected,
              f"{side}: zero read, actual store, native wait, and matching re-read")
        need(timeline.index(["submit", 32, 3]) < timeline.index(expected[2]) < timeline.index(["reply", 32, 3]),
             f"{side}: resident store did not occur within TXcheck delivery")
    return {"writer_pc": STORE, "native_delay_pc": DELAY, "argument": 100,
            "scope": "observed guest CPU store/read ordering, not device completion"}


def comparison(c):
    a, b = (c["cohorts"][side] for side in SIDES)
    for what in ("host", "timeline"):
        equal(a[what], b[what], f"parent/child {what} changed")
    for left, right in zip(a["requests"], b["requests"]):
        for what in ("dispatch", "cuts"):
            equal(left[what], right[what], f"parent/child {left['name']} {what} changed")
    return {"scope": "direct W28 parent vs experimental W29 child, captured host/timeline/dispatch/cut digests only",
            "shipping_comparator": "not observed", "general_equivalence": "not established"}


def register_samples(c, registers):
    if "samples" in c:
        need("register_capture" not in c and registers is None, "ambiguous register evidence")
        samples = c["samples"]
    else:
        pin = hexhash(c["register_capture"], "register export digest")
        raw = require(registers, "callback-registers.json export (cut digests alone are not raw samples)")
        need(sha(raw) == pin, "register export SHA-256 mismatch")
        samples = document(raw, "register export")
        need(raw == canonical(samples), "register export is not the producer's canonical JSON")
    keys(samples, SIDES, "register cohorts")
    for side in SIDES:
        names = keys(samples[side], [s[1] for s in SPEC], f"{side} register rows")
        local = None
        for spec, row in zip(SPEC, c["cohorts"][side]["requests"]):
            name, width = spec[1], spec[4]
            for cut, g in keys(names[name], CUTS, f"{side}/{name} raw cuts").items():
                seq(g, f"{side}/{name}/{cut} raw GPRs", 32)
                for v in g:
                    uint(v, 32, "RV32 GPR")
                need(g[0] == 0, "RV32 x0 changed")
                fields(row["cuts"][cut], f"{side}/{name}/{cut} raw attribution",
                       ra=g[1], sp=g[2], gpr=sha(struct.pack("<32I", *g)))
                if cut == "wrapper":
                    need(g[10] != 0 and local in (None, g[10]), "inconsistent local snapshot argument")
                    local = g[10]
                elif cut == "implementation":
                    v = uint(g[10], 8 * width, "observed implementation argument")
                    fields(row["loads"][0], f"{side}/{name} load vs a0", value_sha256=sha(v.to_bytes(width, "little")))
                elif cut in ("wrapper-ret", "binding-link"):
                    need(g[10] == 1, "unhandled callback in raw cut")
    equal(samples["parent"], samples["child"], "parent/child raw register samples changed")
    return {"scope": "all 32 RV32 GPRs at five recorded cuts per request, not between the cuts"}


def verify(capture=None, receipt=None, receipt_sha256=None, pair=None, registers=None):
    """Check local bytes; return a verdict and separate evidence/limitation records."""
    checks = {}

    def check(name, deps, fn):
        blocked = [d for d in deps if checks[d]["status"] != "verified"]
        if blocked:
            checks[name] = {"status": "blocked", "reason": ", ".join(blocked)}
            return None
        try:
            result = fn()
        except (Missing, KeyError) as exc:
            checks[name] = {"status": "missing", "reason": str(exc)}
            return None
        except (Invalid, TypeError, IndexError, AttributeError) as exc:
            checks[name] = {"status": "invalid", "reason": str(exc)}
            return None
        checks[name] = {"status": "verified"}
        if isinstance(result, dict):
            checks[name]["detail"] = result
        return result

    joined = check("receipt", (), lambda: authenticate(capture, receipt, receipt_sha256))
    r, c = joined if joined is not None else (None, None)
    check("module_provenance", ("receipt",), lambda: module_provenance(r, c))
    check("linux_requests", ("module_provenance",), lambda: linux_requests(r, c))
    check("rv32_results", ("receipt",), lambda: rv32_results(r, c, pair))
    check("continuous_delivery", ("linux_requests", "rv32_results"), lambda: continuous_delivery(c))
    check("effect_before_delay", ("rv32_results",), lambda: effect_before_delay(c))
    check("a_b_observations", ("continuous_delivery",), lambda: comparison(c))
    check("register_samples", ("rv32_results",), lambda: register_samples(c, registers))
    return {"ok": all(q["status"] == "verified" for q in checks.values()), "checks": checks,
            "device_ownership": {"status": "not_observed", "reason":
                "handled return and modeled mailbox completion are not a device ACK, DMA drain, or retirement"},
            "history_not_joined": {
                "TX5P1/W28": "six fixture-supplied deliveries, not six compiled Linux init_memory sends",
                "W28 WAIT": "separate CPU store/wait/read evidence, not Linux sender provenance",
                "tx6 cold probe": "older compiled provider path, not this W29 capture",
            }}


def read(path):
    if path is None:
        return None
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_BYTES + 1)
    except FileNotFoundError as exc:
        raise Missing(f"local file not found: {path}") from exc
    except OSError as exc:
        raise Invalid(str(exc)) from exc
    need(len(data) <= MAX_BYTES, f"file too large: {path}")
    return data


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--capture", default=os.environ.get("W29_CAPTURE"))
    p.add_argument("--receipt")
    p.add_argument("--receipt-sha256")
    p.add_argument("--pair")
    p.add_argument("--registers")
    a = p.parse_args(argv)
    inputs, errors = {}, {}
    for name in ("capture", "receipt", "pair", "registers"):
        try:
            inputs[name] = read(getattr(a, name))
        except (Missing, Invalid) as exc:
            errors[name] = {"status": "missing" if isinstance(exc, Missing) else "invalid", "reason": str(exc)}
    result = verify(receipt_sha256=a.receipt_sha256, **inputs)
    if errors:
        result.update(ok=False, file_errors=errors)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
