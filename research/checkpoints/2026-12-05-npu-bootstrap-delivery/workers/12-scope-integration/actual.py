#!/usr/bin/env python3
"""W29 acceptance checklist over local observations (stdlib, no execution).

DELIVERY records the provider/guest boundary, BOOT the separate reset fixture,
LOADER_OBS the checked loader observations, and PRODUCTION the shipping pins.
HOST_COMPLETION adds a bounded command receipt observation joined to the exact
original DELIVERY and PROVIDER files. Provider bodies, packet/load and GPR
digests, initialized DATA, and loader counters are recorded evidence, not a new
run or an independent check of role-private captures.
"""
import hashlib
import json
import os
import re
from pathlib import Path

import command_returns
from command_returns import EvidenceError, decode_report, read


SIDES = ("parent", "child")
REPORTS = ("DELIVERY", "BOOT", "LOADER_OBS", "PRODUCTION")
PAIR_PIN = "d636dac326ed37f108694b88454ed8cf5256a77feeba4c6a227d7449283b93d8"
LOCK = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"
CODE_BASE, DATA_BASE = 0x84000000, 1049624576
CODE_SIZE, DATA_SIZE = 1099244, 25728
CODE_PINS = {
    "parent": "7df47b312ca6b9a4eda29e0ee14325d269b01b1a8dcae332c8f82f138bc8181c",
    "child": "b1db7bdaff2a5ebbee1f2fde60571fc1030878cd58df1eb3d50c1025be177713",
    "shipping": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
}
RAW_DATA = {
    "parent": "06f00acbf4071c3318d8caab97a81d87f25b1bf90e69607e595be623fa631f5e",
    "child": "5e006c31bc77b2bafb29290d33c12d14fefc4444de2a290b989bc23e121781ee",
    "shipping": "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
}
RUNTIME = {
    "parent": "1a678283f1692cae8d11ea734b8093a232cdc65219879be3b69b31e5c34e0e47",
    "child": "1d2f7dd3803826cd61724e5b2a20309b68f3fd0a25ee7020d1d7295dc31f606e",
}
# API, wrapper, entry, span, width, true native call site, native implementation
SPEC = (
    (18, "band0",   0x8400ff88, 20, 1, 0x8400ff90, 0x8400dcc0),
    (32, "txcheck", 0x8400fb84, 48, 4, 0x8400fba6, 0x8400e30e),
    (8,  "pkt",     0x8400febe, 18, 4, 0x8400fec4, 0x8400dbbe),
    (23, "txpkt",   0x8400fb2e, 18, 4, 0x8400fb34, 0x8400e2bc),
    (7,  "ba",      0x8400feac, 18, 4, 0x8400feb2, 0x8400dc0e),
    (12, "force",   0x8400ff0c, 20, 1, 0x8400ff14, 0x8400dace),
)
FRAME_PINS = (
    "465096b47991ab6a9b3f5e27b35f5bea8c3150e2156be9690dc99683e6e9ecd8",
    "72740f761beeb3e33f8a2a46381744f1d6485493f2819136857687c72a8a11a8",
    "b883df7703600bb3a3d9b7a4a767625cb29d6eb641ef7fc493235af7a427d409",
    "956209b565946ada96dcca5f117d405fdd2863adb5c3f807809bdc5ff1c59741",
    "70d996fe692059c8afe7f76cb995fa648516c536f0b64cff0d52623c22f9637d",
    "77d9b2037709e0886a2debe79e68745400af630bd69f43d03be4b656124cc8e8",
)
SESSION, MEM, RETRY, MT = ("airoha_npu_wlan_init_session", "airoha_npu_wlan_init_memory",
                           "airoha_npu_wlan_cmd_with_retry", "mt76_npu_init")
MODULES = {
    "airoha_npu.ko": "b25e74a7abd43348317c1356d74d49fc26919f8a718bbec226470bfc6da20e29",
    "mt76-connac-lib.ko": "d31505522029992b45f9c553f6ad35bc2e61ef1a4f8e180b11ffb32bbb7e9118",
    "mt76.ko": "8a040f3bef89fcfe4863e5b643ff6358895e036d89765be0caca76421b571b62",
    "mt7996e.ko": "257f54d17723c75dd3508550e838f73b12e5459d9c5ef446a8fb0e693b2e525d",
}
PROVIDER_ELF = "c685325d9ea1eb74803b14f479c36c3176e7553c3361077842f6a87af80a367a"
BODIES = {
    SESSION: (302005072, 608, "e2b37fa27fe8ff4365776b14b88b0da7641fdc2659b3d80a29ad8baf6b615328"),
    MEM: (302004832, 240, "0afa183055f4372524797a4d2eee79c51842c20065e0f439b308db5ec5d94162"),
    RETRY: (302004008, 168, "f5d5cc68f5d8fb829c5f3d419eaa68d318bcc15cc3864e2f79ef86db622ecfc0"),
    MT: (285274372, 568, "fd639b620dd174052d4348dadbe4b0ab3ad9868bc21765e7670b4b2f1bc999fa"),
}
DISPATCH, BIND_LINK, REPLY_PC = 2214873774, 2214873776, 2214873022
DISPATCH_WORD, BIND_SP = 38274, 2214727056
DELAY, STORE = 2214609418, 2214650656
TX_TOKEN = "dc37ea2681293c2e9781da8029a9c2777c59f29f8028d48d5a2244ba26c66853"
CUTS = ("wrapper", "implementation", "implementation-link", "wrapper-ret", "binding-link")
READERS = {1: 2214969480, 4: 2214969476}


def need(ok, where):
    if not ok:
        raise EvidenceError(where)


def same(actual, want):
    """Strict JSON equality; 0 is not False and 7.0 is not 7."""
    if type(actual) is not type(want):
        return False
    if type(want) is dict:
        return actual.keys() == want.keys() and all(same(actual[k], v) for k, v in want.items())
    if type(want) is list:
        return len(actual) == len(want) and all(same(a, b) for a, b in zip(actual, want))
    return actual == want


def expect(actual, want, where):
    need(same(actual, want), where)


def keys(obj, names, where):
    if type(names) is str:
        names = names.split()
    need(type(obj) is dict and obj.keys() == set(names), f"{where}: keys")


def fields(obj, where, **want):
    need(type(obj) is dict, where)
    for k, v in want.items():
        need(k in obj and same(obj[k], v), f"{where}.{k}")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def is_digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def env_path(name):
    path = os.environ.get(name)
    need(bool(path), f"missing {name}")
    return Path(path)


def read_report(path, label):
    return decode_report(read(path, label), label)


def read_inputs(*, here=None, delivery_bytes=None):
    here = env_path("W29_HERE") if here is None else here
    reports = {
        name: (decode_report(delivery_bytes, name) if name == "DELIVERY" and delivery_bytes is not None
               else read_report(here / (name + ".json"), name))
        for name in REPORTS
    }
    images = {
        side: read(env_path(name), name)
        for side, name in (("parent", "W29_PARENT_CODE"), ("child", "W29_CHILD_CODE"),
                           ("shipping", "W29_SHIPPING_CODE"))
    }
    return reports, read(here / "PAIR.json", "PAIR"), images


def production(report, shipping):
    # Only the shipping pin projection gets credit, not an outer release claim.
    fields(report, "PRODUCTION", lock=LOCK, components=23, linked_tests=25,
           physical=False, production_selected=False,
           raw={"CODE.bin": shipping, "DATA.bin": RAW_DATA["shipping"],
                "manifest.json": "52d0b81ef8709eec0b7b8990a659ae3c6e0495661ed256e3e5ea199e2daf1f54"})


def loader(report, pair, code):
    keys(report, "cases device_io fixture observer pair physical previous production_selected "
                 "raw_data_descriptor_offset schema source", "LOADER_OBS")
    fields(report, "LOADER_OBS", pair=pair, schema="w29-loader-v1", physical=False,
           production_selected=False, fixture="healthy-initialized-cpu-owned",
           device_io="mocked by checked Linux C harness", raw_data_descriptor_offset=25600)
    for k in ("observer", "previous", "source"):
        need(is_digest(report[k]), f"LOADER_OBS.{k}")
    before_code = "f24e24803551a1a495ea0bb275f65ec3e816228309294920b00025d98e0a6279"
    before_data = "ca9861ac7e74993aa383813f229e545c71bfb289d7a21ed317d57fba59add033"
    corrupt_data = "ce40a62e485bc4f5792b4919c0c12c6a1aff8af612108c55332295506da26868"
    # Case name, CODE origin, raw DATA digest, admitted runtime DATA (or none).
    cases = (
        ("candidate", "child", RAW_DATA["child"], RUNTIME["child"]),
        ("corrupt-data-payload", "child", corrupt_data, None),
        ("mixed-code", "child", RAW_DATA["shipping"], None),
        ("mixed-data", "shipping", RAW_DATA["child"], None),
        ("new-code-parent-data", "child", RAW_DATA["parent"], None),
        ("parent-code-new-data", "parent", RAW_DATA["child"], None),
        ("previous", "parent", RAW_DATA["parent"], RUNTIME["parent"]),
        ("repeated", "child", RAW_DATA["child"], RUNTIME["child"]),
    )
    observations = report["cases"]
    keys(observations, (row[0] for row in cases), "LOADER_OBS.cases")
    lengths = {"before_code": CODE_SIZE, "copied": CODE_SIZE, "input_code": CODE_SIZE,
               "before_data": DATA_SIZE, "published_data": DATA_SIZE, "input_data": DATA_SIZE}
    for ix, (name, origin, raw, runtime) in enumerate(cases, 1):
        ok = runtime is not None
        expect(observations[name], dict(
            before_code=before_code, before_data=before_data, input_code=code[origin],
            input_data=raw, copied=code[origin] if ok else before_code,
            published_data=runtime if ok else before_data, lengths=lengths,
            run_id=f"w29-loader-{ix:02d}-{name}", measurements=dict(
                checked_pair=ok, exposed=ok, published=ok, copies=2 if ok else 0,
                io_reads=19 if ok else 0, io_writes=14 if ok else 0,
                module_pins=1 if ok else 0, random_calls=1 if ok else 0,
                requests=2, result=0 if ok else -22),
        ), f"LOADER_OBS.cases.{name}")
    pre = {}
    for side, name in (("parent", "previous"), ("child", "candidate")):
        row = observations[name]
        need(row["input_data"] != row["published_data"], f"LOADER_OBS.{name}: raw/runtime DATA")
        pre[side] = {
            "code": dict(base=CODE_BASE, bytes=row["lengths"]["copied"], sha256=row["copied"]),
            "runtime_data": dict(base=DATA_BASE, bytes=row["lengths"]["published_data"],
                                 sha256=row["published_data"]),
        }
    passed = sum(row["measurements"]["checked_pair"] for row in observations.values())
    return pre, passed, len(observations) - passed


def boot(report, pair, pre):
    keys(report, "cohorts denial_cases_run fixture_producer forced_ready pair physical previous schema scope", "BOOT")
    fields(report, "BOOT", pair=pair, schema="w29-nominal-cold/v1", fixture_producer=True,
           scope="nominal-fixture-full-reset/checked-W28-W29/no-denied-requests",
           physical=False, forced_ready=False, denial_cases_run=False)
    need(is_digest(report["previous"]), "BOOT.previous")
    sides = report["cohorts"]
    keys(sides, SIDES, "BOOT.cohorts")
    common = dict(ids=2048, limit_reads=2048, descriptor_events=8192,
                  samples=[{"admission": 0, "parked": [1] * 8}] * 2,
                  terminal={str(i): 2214884574 if i == 0 else 2214854834 for i in range(8)},
                  descriptor_hash="9477b5f7c46bb12bab59103ebc0d88f10748e583a55657bea52dfef5e2935c4b",
                  fields="a3d89fecf2c7f450232ce37cc691083812b8faae33a59ad4eb867d4a7f679717",
                  fills="362aa3d7ff53bd8a4f24cf4a269947d24e0a8c82aed7d8c2212a693269745a52",
                  id_order="cc76b029564c7257d6c27e130546ac40603f1e3ae5efc1106b2656294f599ec5",
                  l2_hash="76717ae9c218b9c0624320319f811670abe6e3961c3ee8021383fe5c384c6757",
                  nominal_events="bc1de2215612c5b5ae79bf9b5796266ae3437a61913edd05377e29e5ccb00bda",
                  workers="b911760c741abf6f705c64b959defea346b1d80130d0e8567b84359f1463f695")
    readers = [[0, "w29_read_byte" if spec[4] == 1 else "w29_read_word"] for spec in SPEC]
    for side in SIDES:
        expect(sides[side], dict(common, pre=pre[side], source=readers if side == "child" else []), f"BOOT.{side}")


def word(code, pc, size):
    offset = pc - CODE_BASE
    need(0 <= offset <= len(code) - size, "CODE: observation outside image")
    return int.from_bytes(code[offset:offset + size], "little")


def jal_target(insn, pc, rd, where):
    need(insn & 0x7f == 0x6f and (insn >> 7) & 31 == rd, where)
    imm = ((insn >> 31) << 20) | (((insn >> 12) & 255) << 12)
    imm |= (((insn >> 20) & 1) << 11) | (((insn >> 21) & 1023) << 1)
    return pc + imm - (2 * (imm & (1 << 20)))


def routes(parent, child):
    route = {}
    for api, name, entry, _, _, call, inner in SPEC:
        label = f"CODE.{name}"
        native = word(parent, call, 4)
        expect(jal_target(native, call, 1, label), inner, label + ": parent native target")
        if api == 32:
            expect(word(child, 0x8400fba0, 4), word(parent, 0x8400fba0, 4), label + ": diagnostic call")
            expect(word(child, 0x8400fba4, 2), 0x8522, label + ": c.mv a0,s0")
            route[name] = jal_target(word(child, call, 4), call, 1, label)
        else:
            expect(word(child, call, 4), native, label + ": native call bytes")
            route[name] = jal_target(word(child, entry, 4), entry, 0, label)
        need(0x8405c000 <= route[name] < 0x8405c800, label + ": child island target")
    need(len(set(route.values())) == len(SPEC), "CODE: overlapping route entries")
    return route


def host_path(host, where):
    keys(host, "caller_resume discovery endpoint_entered entries frames functions host_entry module_pins "
               "mt76_probe_executed outer_probe_returned provider_call provider_ret simulated_kernel_services "
               "software_delays", where)
    functions = {
        name: dict(pc=pc, bytes=n, sha256=h, module=MODULES["mt76.ko" if name == MT else "airoha_npu.ko"],
                   elf=("76831816a851f9d75c77025572343e10b1c2b90f364ce1e6b3741ffed7da8b56"
                        if name == MT else PROVIDER_ELF))
        for name, (pc, n, h) in BODIES.items()
    }
    fields(host, where, functions=functions, module_pins=MODULES, host_entry=SESSION,
           endpoint_entered=False, outer_probe_returned=False, mt76_probe_executed=False,
           simulated_kernel_services=True, software_delays=60)
    call_pc, link, sp = 302005468, 302005472, 1096871856
    call = host["provider_call"]
    keys(call, "call_pc call_word link sp", where + ".provider_call")
    fields(call, where + ".provider_call", call_pc=call_pc, link=link, sp=sp)
    op = call["call_word"]
    need(type(op) is int and op >> 26 == 0x25, where + ".provider_call: AArch64 BL")
    imm = op & 0x3ffffff
    target = call_pc + 4 * ((imm ^ 0x2000000) - 0x2000000)
    need(target == BODIES[MEM][0] and link == call_pc + 4
         and BODIES[SESSION][0] <= call_pc < link < sum(BODIES[SESSION][:2]),
         where + ".provider_call: target/link")
    entries = [[SESSION, BODIES[SESSION][0], 335544320, 1096871936], [MEM, target, link, sp]]
    entries += [[RETRY, BODIES[RETRY][0], lr, 1096871520]
                for lr in (302004908, 302004956, 302004956, 302004956, 302004956, 302004988)]
    fields(host, where, entries=entries, provider_ret=[MEM, 302005004, link, sp, 0],
           caller_resume=[link, link, sp, 0], discovery=[{
               "serial": 1,
               "reply": "66d3cd20b55f17e3c7a1cc931052a1a6ed67dede7ce868cc536cc16c225772f2",
               "request": "3c17e601d6aac74cf44130d7d02ab32be78253773982ed9c122d7717f4fdd259",
           }])
    expected_frames = [dict(api=spec[0], serial=serial, bytes=12, flags=7,
                            header=17 if serial == 2 else 16, host_service_link=301992108,
                            request=h, reply=h)
                       for serial, (spec, h) in enumerate(zip(SPEC, FRAME_PINS), 2)]
    expect(host["frames"], expected_frames, where + ".frames")
    return host["frames"]


def checked_row(row, frame, spec, side, code, route):
    api, name, entry, span, width, call, inner = spec
    at = f"DELIVERY.{side}.{name}"
    keys(row, "api bytes cuts dispatch events flags loads name reply request ret_target serial snapshot", at)
    fields(row, at, **{k: frame[k] for k in ("api", "serial", "bytes", "flags", "request", "reply")},
           name=name, snapshot=frame["request"], ret_target=BIND_LINK)
    op = word(code, DISPATCH, 2)
    expect(op, DISPATCH_WORD, at + ": binding instruction bytes")
    expect(row["dispatch"], dict(pc=DISPATCH, size=2, word=op, sp=BIND_SP,
                                 target=entry, link=DISPATCH + 2), at + ".dispatch")
    events = [["public-irq", 2214604978, 2216689664], ["binding", 2214873658, 2214872936],
              ["npu_bootstrap_begin", 2214857486, 2214873736], ["table-read", 2214873764, entry],
              ["dispatch", DISPATCH, BIND_LINK], ["wrapper", entry, BIND_LINK]]
    load_pc = entry
    if api == 32:
        load_pc = 0x8400fba4
        events += [["pre-diagnostic-call", 0x8400fba0, load_pc], ["pre-diagnostic-link", load_pc, load_pc]]
    if side == "child":
        load_pc = READERS[width]
        events += [["C-reader", load_pc, route[name] + 12]]
    native_link = call + 4
    events += [["value-read", load_pc, width], ["implementation", inner, native_link]]
    if api == 32:
        events += [["resident-store", STORE, TX_TOKEN]]
    events += [["implementation-link", native_link, native_link], ["wrapper-ret", entry + span - 2, BIND_LINK],
               ["binding-link", BIND_LINK, BIND_LINK, 1], ["npu_bootstrap_finish", 2214857744, 2214873804],
               ["reply-store", REPLY_PC, 4, 7], ["mailbox-return", 7]]
    expect(row["events"], events, at + ".events")
    loads = row["loads"]
    need(type(loads) is list and len(loads) == 1, at + ".loads: count")
    keys(loads[0], "pc offset width value_sha256", at + ".load")
    fields(loads[0], at + ".load", pc=load_pc, offset=8, width=width)
    need(is_digest(loads[0]["value_sha256"]), at + ".load: value digest")
    cuts = row["cuts"]
    keys(cuts, CUTS, at + ".cuts")
    for cut, info in cuts.items():
        where = at + "." + cut
        keys(info, "ra sp gpr", where)
        native = cut in ("implementation", "implementation-link")
        fields(info, where, ra=native_link if native else BIND_LINK)
        if native:
            need(type(info["sp"]) is int and 0 < info["sp"] < 2**32 and info["sp"] % 16 == 0, where + ".sp")
        else:
            expect(info["sp"], BIND_SP, where + ".sp")
        need(is_digest(info["gpr"]), where + ".gpr")
    expect(cuts["implementation-link"]["sp"], cuts["implementation"]["sp"], at + ": native return SP")
    return loads[0]["value_sha256"]


def txcheck_window(window, token, where="TXcheck window"):
    """Pure check of the archived metadata window, not a transport operation."""
    expect(window, [["submit", 32, 3], ["store", STORE, token], ["guest-reply", 32, REPLY_PC],
                    ["mailbox-return", 32, 7], ["wait", DELAY, 100], ["builder-read", 2214612758, token],
                    ["reply", 32, 3]], where)


def timeline(events, frames, where):
    need(type(events) is list and len(events) == 29, where + ": length")
    expect(events[:2], [["store", 2214592662, "zero"], ["builder-read", 2214612746, "zero"]], where + ": initial zero")
    pos = 2
    for frame in frames:
        api, serial = frame["api"], frame["serial"]
        at = f"{where}/{api}"
        if api == 32:
            txcheck_window(events[pos:pos + 7], TX_TOKEN, at)
            pos += 7
        else:
            expect(events[pos:pos + 4], [["submit", api, serial], ["guest-reply", api, REPLY_PC],
                                         ["mailbox-return", api, frame["flags"]], ["reply", api, serial]], at)
            pos += 4
    expect(pos, len(events), where + ": exhaustive")


def delivery(report, pair, pre, images):
    keys(report, "cohorts fixture_sequence_sent notes observer_writes packet_capture pair physical register_capture "
                 "schema scope source_lock", "DELIVERY")
    fields(report, "DELIVERY", pair=pair, source_lock=LOCK, schema="w29-provider/v1",
           scope="normal-only/relocated-provider/checked-RV32/six-SET-replies",
           fixture_sequence_sent=False, observer_writes=False, physical=False,
           notes="The existing register service models transportation and IRQ8 delivery, not a physical interrupt. "
                 "The AArch64 caller is paused after the real init_memory return.",
           packet_capture="eac26d88dad959de5e88dcca96f7196ca4970647c849d38769f9e510a14000b9",
           register_capture="089f191b27a6590a17ce73ae3716d611bced979664de2ab2526b489822a69e48")
    cohorts = report["cohorts"]
    keys(cohorts, SIDES, "DELIVERY.cohorts")
    route = routes(images["parent"], images["child"])
    fingerprints, counts = {}, {}
    for side, run in cohorts.items():
        at = f"DELIVERY.{side}"
        keys(run, "clear_halfwords host pre requests reset_stop table timeline", at)
        fields(run, at, pre=pre[side], reset_stop=DELAY, clear_halfwords=0x7000,
               table={spec[1]: {"initial": "wrapper", "writes": []} for spec in SPEC})
        frames = host_path(run["host"], at + ".host")
        rows = run["requests"]
        need(type(rows) is list and len(rows) == len(SPEC), at + ".requests: count")
        fingerprints[side] = [checked_row(row, frame, spec, side, images[side], route)
                              for row, frame, spec in zip(rows, frames, SPEC)]
        timeline(run["timeline"], frames, at + ".timeline")
        counts[side] = len(rows)
    expect(fingerprints["child"], fingerprints["parent"], "DELIVERY A/B: load digests")
    for p, c in zip(cohorts["parent"]["requests"], cohorts["child"]["requests"]):
        expect(c["cuts"], p["cuts"], f"DELIVERY A/B: {p['name']} cut digests/context")
    writes = sum(len(slot["writes"]) for run in cohorts.values() for slot in run["table"].values())
    return counts, writes


def classify(reports, pair_bytes, images):
    """Pure acceptance gate for parsed reports and immutable local file bytes."""
    keys(reports, REPORTS, "reports")
    keys(images, CODE_PINS, "CODE images")
    need(type(pair_bytes) is bytes and digest(pair_bytes) == PAIR_PIN, "PAIR: pin")
    code = {}
    for role, image in images.items():
        need(type(image) is bytes and len(image) == CODE_SIZE, f"CODE.{role}: extent")
        code[role] = digest(image)
        expect(code[role], CODE_PINS[role], f"CODE.{role}: pin")
    production(reports["PRODUCTION"], code["shipping"])
    pre, admitted, rejected = loader(reports["LOADER_OBS"], PAIR_PIN, code)
    boot(reports["BOOT"], PAIR_PIN, pre)
    counts, writes = delivery(reports["DELIVERY"], PAIR_PIN, pre, images)
    return {"accepted": True, "scope": "nominal offline software only", "checks": {
        "provider": ["compiled provider, contiguous modeled service through init_memory return", "DELIVERY host/timeline"],
        "dispatches": [counts, "DELIVERY table-read/dispatch/returns + CODE"],
        "txcheck": ["CPU store, mailbox return, wait, re-read, then Linux reply", "DELIVERY events/timeline"],
        "fresh_registration_writes": [writes, "DELIVERY six pre-existing slots per cohort"],
        "boot": ["separate reset fixture", "BOOT reset/samples + loader pre-images"],
        "loader": [{"checked": admitted, "rejected": rejected}, "LOADER_OBS copy/publish and no-effect rows"],
        "production": ["comparator only", "PRODUCTION + shipping CODE"],
        "physical_endpoint": ["not observed", "software boundary only"],
        "device_retirement": ["not established", "guest publication, modeled bus completion and host return are software evidence"],
    }}


def check():
    """Read the actual files; raise on disagreement rather than issue partial credit."""
    here = env_path("W29_HERE")
    # Both gates use the same DELIVERY snapshot; the new gate pins its exact bytes.
    delivery_bytes = read(here / "DELIVERY.json", "DELIVERY")
    summary = classify(*read_inputs(here=here, delivery_bytes=delivery_bytes))
    receipt = command_returns.check(here=here, delivery_bytes=delivery_bytes)
    summary["checks"]["command_returns"] = [receipt, "HOST_COMPLETION joined to original DELIVERY and PROVIDER"]
    return summary


if __name__ == "__main__":
    try:
        summary = check()
    except EvidenceError as exc:
        raise SystemExit(f"rejected: {exc}") from None
    print(json.dumps(summary, separators=(",", ":"), allow_nan=False))
