"""Checked field projections of the catalogue, not firmware or full receipt copies."""

import hashlib
import json
import os
from copy import deepcopy
from pathlib import Path

BASE = 0x84000000
CODE_SIZE = 1099244
CODE = {
    "w20": "9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e",
    "w22": "e9ca8ede0b929cd86617392c7fcecf0fddebf25596352abc0682759168069d54",
    "publisher": "58deefd74ad32a6773f271649ba55783431b2a318dd6fe264c464e0419706360",
    "forward": "55b5e9ad759c7b4b0b8af32e8ff560b41c0726207d06614baf92d5c4c13500ac",
    "tx7": "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b",
    "retail": "e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643",
}
ELF = {
    "publisher": "63d573073f8d3153f5c4d47698dcd7eb2ec5f01a10357e126b3fa811d4d8420a",
    "forward": "f9aceb0bcd40b19afa9bb52a0ad98f3bba58cdec3144f35fc8863dc040eaf62e",
}
DATA = {
    "w20": "8544957cbfb079b4e904a2dcfe7344cdf7f99b9fee62f0e817751752bf21adce",
    "w22": "136cc1902a30ada20774778e4c531d61b9e9e6c33ab117f4ef15545da9232325",
    "publisher": "04f5b19f05e4681ed90f0dc77ab4fe615a24082541d74bbaff1b908f5a8b68e0",
    "forward": "b7306eda09ed97eeeeaa40b52bc6790bf682e5595d87e6c7521a85df2a467125",
}
RUNTIME_DATA = {
    "w20": "0c631a0e0fd7e348c67438cb6a9b48904cd559f4615eec1a6087321bced062d8",
    "w22": "f2cd5a706a13867937d6b8b30f83f1c355b78cba562fe8338bf7ba6b6ccef06e",
    "publisher": "eb51e9fb15c8cd455bed824b305bbca950e288cc0470681bae9628a4464bf264",
    "forward": "a8ef028d1b41ed7a722d2bc8eaf95f5646c0fccc38904dd60503c2d45cf1ed15",
}
ID_W20 = "4dc9b2b9cc24e9d6e35dd2e0f511049621ce7df03281b5c4e58cddb56ddf0cc9"
ID_W22 = "21c919a4d1e60e1b8762c670875f88db784d1f3ed41cad29a9942625385253ae"
ID_PUBLISH = "745ec7e1f8b09ae0e7161049fb97019f5de97134d8b921575947d0cd4ce5b20a"
ID_FORWARD = "ef01e25143a354b15482e8a027e7eea12a6088ab24e59046d8a221ce86b30fe2"
ID_W22_BOOT = "079798a6a972da424c4a871cdc4e637edbd148fec433d42d1f8eaa81cacb78ca"
LOCK = "fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105"
W17_CODE = "27be42175bf845f0580f2897176a6b0712eed65ff91200ee1f42e5ec44ee701c"
W17_PAIR = "e2f3f9a36d2329b7d907d366920a648b57908ee8e7b4dfe66fda4f2106298d9c"

POP = 0x84004C16
POP_END = 0x84004CCC
SERVICE = 0x84009DA4
SERVICE_END = 0x84009FC8
STARTUP = (0x84055BF2, 0x84055C32, 0x84055C34, 0x84057000)
HOOKS = {
    "startup": (0x8400EC7E, 2214876996),
    "outer": (0x8400ECC2, 2214877304),
    "idle": (0x8400ECE6, 2214877604),
}
POLL = 0x840400B2
PUBLISHER = 0x84057200
FORWARD = 0x84057400
WRITER = 0x8400F1EA
PUBLISH_NATIVE = 0x8400F1B4
PUBLISH_CALLS = (0x84009F58, 0x84009F9E)
FORWARD_CALL = 0x84009EB6
RUNTIME_POP = 0x84009E74


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Refusal(ValueError):
    """An input cannot support the requested ledger."""


def require(condition, reason):
    if not condition:
        raise Refusal(reason)


def sec(pc, size, digest, stationary=None):
    row = {"pc": pc, "bytes": size, "sha256": digest}
    if stationary is not None:
        row["stationary"] = stationary
    return row


PUB_SECTIONS = {
    ".band_batch_call": sec(PUBLISH_CALLS[0], 4, "1fe6bc2246e32fd94e12f62b31064deb6b44f2cac0787f44f5d1639eb3abbdbf", False),
    ".band_partial_call": sec(PUBLISH_CALLS[1], 4, "68e2f2da52c0644d1127afd3e7a1244a12d92a5f4c99dc5aa0a0a2e917b2db9a", False),
    ".band_publish": sec(PUBLISHER, 48, "55fd8ef517d81ace825169f8dc2a8b3bb4189558a692bdc0fd2c0c5b6112058c", False),
    ".band_record": sec(0x8400F386, 94, "2190026e49d84e4a9aacef5bef00691c9ad2237638b4215ff3bf4c40ffa48c6c", True),
    ".band_special": sec(0x8400F508, 8, "dbda1fea90fc93c6413d5a6607b28e2337963425df744cdfcf0f78ce3f4d2c0a", True),
}
FWD_SECTIONS = {
    ".forward_call": sec(FORWARD_CALL, 4, "db0f81c817841e6f94e8990896bd9b05ffb60d52ccb2188db67a749121cc1e02"),
    ".forward_text": sec(FORWARD, 514, "731638c0390dbcb90779d3ebf1a59b2260e9e1fb07f4597f3365e32b679fb3ae"),
    ".forward_constants": sec(0x84057604, 56, "1f2b3613bbfd229818df17b36a58f4509d5e508d81a9e654d02b1e2eb0ec3793"),
}
W20_SECTIONS = {
    ".checked_base": (0x8400B928, 38, "b10dc830c76c42ec025c39d6cae8bae00190ec569ec04f0bc57f1973c24f5896"),
    ".checked_slots": (0x8400BAAE, 40, "04f08b9c2e841f1d73896264b4123ad0db80af5721f3658cca606a3719af7b75"),
    ".cold_leaf": (0x84055800, 536, "2c1944ff35e1cb949e14d652d8eae8ef7b6bed2450cb367eb705739da3396df7"),
    ".cold_prefix": (0x84055600, 194, "a04b1e6f8211b78859ec3c7c73b939deb8f1764bd9714b688c8f40d69b7866b3"),
    ".rx_startup": (0x84055B00, 696, "6ca652acf669a449bc662c125581f0944d63ce10df0ab4c44abd0da0240a2b62"),
}
W20_SYMBOLS = {
    "w19_b928": {"pc": 0x8400B928, "bytes": 38},
    "w19_baae": {"pc": 0x8400BAAE, "bytes": 40},
    "w19_id_ring_init": {"pc": 0x84055B00, "bytes": 70},
    "w19_rx_setup_9fc8": {"pc": 2214943558, "bytes": 416},
    "w19_ring_lookup": {"pc": 2214943974, "bytes": 108},
    "w19_memfill": {"pc": 2214944082, "bytes": 102},
}
W20_CALLS = [
    dict(auipc=a, jalr=a + 4, link=rd, new=target, old=old, section=section, symbol=symbol)
    for a, rd, target, old, section, symbol in (
        (2214942270, 1, 2214943974, 2214656690, ".cold_prefix", "w19_ring_lookup"),
        (2214942322, 1, 2214943974, 2214656690, ".cold_prefix", "w19_ring_lookup"),
        (2214942366, 1, 2214943488, 2214634428, ".cold_prefix", "w19_id_ring_init"),
        (2214942382, 1, 2214943558, 2214633416, ".cold_prefix", "w19_rx_setup_9fc8"),
        (2214942768, 0, 2214944082, 2214658986, ".cold_leaf", "w19_memfill"),
        (2214942930, 1, 2214639912, 2214639912, ".cold_leaf", "w19_b928"),
        (2214942970, 1, 2214640302, 2214640302, ".cold_leaf", "w19_baae"),
    )
]
RESERVATIONS = [
    ["0x8405403c", "0x84054170"], ["0x84054200", "0x84054366"],
    ["0x84054400", "0x84054a76"], ["0x84054b00", "0x84054e80"],
    ["0x84055200", "0x840553cc"],
]
W17_REGIONS = {
    label: {"interval": [hex(start), hex(end)], "owned_bytes": end-start}
    for label, start, end in (
        ("public.detour", 0x8400E336, 0x8400E33A), ("island.bridge", 0x84055600, 0x84055610),
        ("island.c_prefix", 0x84055610, 0x840556C2), ("leaf.l2", 0x84055800, 0x84055838),
        ("leaf.tables", 0x84055838, 0x8405591E), ("leaf.aux", 0x8405591E, 0x84055A18),
    )
}
RUNTIME = [SERVICE, RUNTIME_POP, POP, RUNTIME_POP + 4]
EQUAL_WINDOWS = {
    "caller": [SERVICE, SERVICE_END, "efa6050378dcba45d1eadd91b63a65f3de449177ce9d20c164c691688e5d0670"],
    "original_pop": [POP, POP_END, "09ee685408d9d21cdadfcfe40d7c7c6555f9e79c2489004a051761ae2953773b"],
    "source_start_c_jalr": [STARTUP[1], STARTUP[2], "c48349b1e4a8e7d3efb30b6a45a03956ca5d59cd8ab44c221cb5085ec4a5e567"],
}
POP_TRACE = "70ecf9bb93b688f5cc3aee1d3391b340b90f8d0a9bd4d170c26facb85d94a632"
DESC = "9477b5f7c46bb12bab59103ebc0d88f10748e583a55657bea52dfef5e2935c4b"
L2 = "76717ae9c218b9c0624320319f811670abe6e3961c3ee8021383fe5c384c6757"
PARKED = [{"admission": 0, "parked": [1]*8} for _ in range(5)]
GATE = [
    dict(label="public", pc=0x8400E330, ra=2214592884, sp=2214731216),
    dict(label="gate_call", pc=0x8400E37A, ra=2214942212, sp=2214731200),
    dict(label="gate", pc=0x84047000, ra=0x8400E37E, sp=2214731200),
]
FIRST = [[2, "hart2_entry", 0x8400EE0A], [2, "worker", 0x8400EC48],
         [2, "gate_core2_startup_site", HOOKS["startup"][0]],
         [2, "gate_core2_startup", HOOKS["startup"][1]]]
SITES = dict(hart2_entry=0x8400EE0A, worker=0x8400EC48, original_publish=PUBLISH_NATIVE,
             original_writer=WRITER, rx_service=SERVICE, source_publish=PUBLISHER, source_writer=FORWARD)
for _hook, (_site, _target) in HOOKS.items():
    SITES[f"gate_core2_{_hook}_site"] = _site
    SITES[f"gate_core2_{_hook}"] = _target
OBS = {label: int(label in {row[1] for row in FIRST}) for label in SITES}


def pre(tier):
    return {"code": dict(base=BASE, bytes=CODE_SIZE, sha256=CODE[tier]),
            "runtime_data": dict(base=1049624576, bytes=25728, sha256=RUNTIME_DATA[tier])}


def loader(tier):
    accepted = dict(checked_pair=True, code=CODE[tier], copied=CODE[tier], data=DATA[tier],
                    copies=2, exposed=True, published=True, result=0, runtime_data=RUNTIME_DATA[tier])
    refused = dict(checked_pair=False, exposed=False, published=False, copies=0, result=-22,
                   io_reads=0, io_writes=0, random_calls=0, module_pins=0, requests=2)
    return dict(production_selected=False,
                rows={"candidate": accepted, "repeated": accepted,
                      **{name: refused for name in ("corrupt-data-payload", "mixed-code", "mixed-data")}})


def runtime_cases():
    rows = {}
    nil = dict(pop_a0=None, pop_abi=None, pop_link=None)
    for ring, owned_id in ((0, 2051), (1, 2175)):
        rows[f"{ring}:diagnostic:boundary"] = dict(pc=0x8400BAD6, stop="helper-entry", **nil)
        rows[f"{ring}:no-descriptor:boundary"] = dict(pc=1179713536, stop="caller-return", **nil)
        for case, result in (("empty-pop", 0xFFFFFFFF), ("owned", owned_id)):
            pop = dict(pop_a0=result, pop_abi=True, pop_link=RUNTIME_POP + 4)
            rows[f"{ring}:{case}:call"] = dict(pc=RUNTIME_POP, stop="before-call", **nil)
            rows[f"{ring}:{case}:pop-return"] = dict(pc=RUNTIME_POP + 4, stop="at-pop-return", **pop)
            rows[f"{ring}:{case}:boundary"] = dict(
                pc=WRITER if case == "owned" else 1179713536,
                stop="helper-entry" if case == "owned" else "caller-return", **pop)
    return rows


def projection():
    redirects = [dict(site=pc, link=pc+4, original=PUBLISH_NATIVE, target=PUBLISHER) for pc in PUBLISH_CALLS]
    observed_reset = dict(first_site_per_hart=FIRST, observed_sites=OBS, parked_samples=PARKED,
                          terminal_pcs={"0": 2214884574, **{str(h): POLL for h in range(1, 8)}},
                          allocated_id_count=2048, descriptor_count=8192, descriptor_events=DESC,
                          l2=L2, pop_port_trace=POP_TRACE, gate=GATE)
    return deepcopy({
        "s8": dict(experimental=True, production_selected=False, hardware=False, loader=loader("w22"),
                   build=dict(code=CODE["w22"], data=DATA["w22"], parent_code=CODE["w20"],
                              parent_data=DATA["w20"], parent_receipt=ID_W20, source_lock=LOCK,
                              site=STARTUP[0], call=STARTUP[1], return_pc=STARTUP[2],
                              target=STARTUP[3], original=POP, bytes=144,
                              body_sha256="c204ef9345e3593a2e0f1599274c2ca2213b23f71c4c6e3dce8e3decbce4fbf2",
                              rejected_header_page=dict(at=2214944768, end=2214945214, component="headers"))),
        "s9": dict(pair=ID_W22, physical=False, device_irq=False, modeled_hart_id=True,
                   original_pop=POP, runtime_return=RUNTIME_POP+4, startup_return=STARTUP[2],
                   runtime=dict(cases=runtime_cases(), layout=dict(equal_windows=EQUAL_WINDOWS,
                       child_code=CODE["w22"], parent_code=CODE["w20"],
                       child=dict(pop_end=POP_END, runtime=RUNTIME,
                                  source_startup=[STARTUP[0], "lui", STARTUP[1], STARTUP[3], STARTUP[2]]),
                       parent=dict(pop_end=POP_END, runtime=RUNTIME,
                                   source_startup=[STARTUP[0], "addi", STARTUP[1], POP, STARTUP[2]])))),
        "s10": dict(physical=False, production_selected=False, previous=W17_PAIR, loader=loader("w20"),
                    build=dict(code=CODE["w20"], parent_code=W17_CODE, raw_data=DATA["w20"],
                               anchor_c_reference_only=True, production_lock=LOCK, calls=W20_CALLS,
                               symbols=W20_SYMBOLS, sections={name: dict(bytes=size, sha256=dg)
                                                        for name, (_, size, dg) in W20_SECTIONS.items()})),
        "s11": dict(full_claim_refused=True, hardware=False, report=dict(
            fully_reconstructed=False, regions=W17_REGIONS,
            image_lineage=dict(combined_pair_report_id=W17_PAIR, combined_raw=W17_CODE),
            exclusive_bytes=dict(linked_owned_union=734, linked_leaves=536,
                                 linked_wrapper_overlay_including_patch=198, isolated_leaf_text_not_added=540),
            excluded=dict(inherited_reservations=RESERVATIONS, disallowed_retail_gate_target="0x8400f832"))),
        "s12": dict(pair=ID_W22, physical=False, production_selected=False, schema="w22-buffer-cold/v1",
                    pops={cohort: dict(call=STARTUP[1], link=STARTUP[2], entry=target,
                                       counts=dict(call=2048, entry=2048, **{"return": 2048}),
                                       hardware_grant_observed=False, observer_writes=False,
                                       normalized=POP_TRACE, status_discarded=count, port_accesses=6144)
                          for cohort, target, count in (("parent", POP, 0), ("child", STARTUP[3], 2048))},
                    views={cohort: dict(pre=pre(tier), closed_samples=PARKED, physical=False,
                                        observer_writes=False, gate=GATE, ids_constructed=8192,
                                        descriptor_event_count=8192, descriptor_events_sha256=DESC, pops=2048)
                           for cohort, tier in (("parent", "w20"), ("child", "w22"))}),
        "s13": dict(physical=False, production_selected=False, loader=loader("publisher"),
                    build=dict(code=CODE["publisher"], data=DATA["publisher"], elf=ELF["publisher"],
                               parent=ID_W22, parent_code=CODE["w22"], parent_data=DATA["w22"],
                               source_lock=LOCK, sections=PUB_SECTIONS, calls=redirects)),
        "s14": dict(physical=False, production_selected=False, loader=loader("forward"),
                    build=dict(code=CODE["forward"], data=DATA["forward"], elf=ELF["forward"],
                               parent=ID_PUBLISH, parent_code=CODE["publisher"], parent_data=DATA["publisher"],
                               source_lock=LOCK, sections=FWD_SECTIONS, site=FORWARD_CALL,
                               link=FORWARD_CALL+4, original=WRITER, target=FORWARD, function_bytes=514)),
        "s15": dict(schema="w23-band-cold/v1", scope="three-loader-resets/closed-worker/normal-cpu-only",
                    forced_ready=False, observer_writes=False, physical=False, sites=SITES,
                    w22_boot=ID_W22_BOOT, full_pair=ID_FORWARD, publisher_pair=ID_PUBLISH,
                    cohorts={tier: dict(pre=pre(tier), **observed_reset)
                             for tier in ("w22", "publisher", "forward")}),
        "s16": dict(physical=False, engine_retirement_observed=False, irq_synthesized=False,
                    scope="Public service invoked on isolated, legitimately available ring fixtures; original pop and nested handoff/publisher execute. Synthetic storage/hart identity, not admission or packet delivery.",
                    pair=ID_PUBLISH, full_pair=ID_FORWARD,
                    cohorts=dict(w22=CODE["w22"], publisher=CODE["publisher"], full=CODE["forward"]),
                    cases={"idle": dict(pop_calls=0, forward_calls=0, publisher_arguments=[]),
                           "no-free": dict(pop_calls=1, forward_calls=0, refused=1, publisher_arguments=[]),
                           "exact-eight": dict(pop_calls=8, forwarded=8, publisher_arguments=[[0, 8]]),
                           "partial-seven": dict(pop_calls=7, forwarded=7, publisher_arguments=[[1, 7]]),
                           "one-after-batch": dict(pop_calls=9, forwarded=9, publisher_arguments=[[1, 8], [1, 1]]),
                           "two-batches": dict(pop_calls=16, forwarded=16, publisher_arguments=[[1, 8], [1, 8]]),
                           "capped-budget": dict(pop_calls=128, forward_calls=128, forwarded=128)}),
        "s17": dict(physical=False, pair=ID_PUBLISH, full_pair=ID_FORWARD,
                    scope="Modeled legal slot offers and posted readbacks; instruction entry stops an unresolved read. No device completion, TX token release or live admission.", cases={
            "0:both-offered": dict(record=dict(delay=dict(pending=False, full_countdowns=2,
                                      diagnostic_arguments=[[2214710900, 37, 77]], ownership_stores=1))),
            "0:current-pending": dict(pcs=dict(full=dict(pending_pc=2214950020),
                                                w22=dict(pending_pc=2214654604))),
            "0:next-pending": dict(pcs=dict(full=dict(pending_pc=2214950158),
                                             w22=dict(pending_pc=2214654798))),
            "1:readback-pending": dict(pcs=dict(full=dict(pending_pc=2214950284),
                                                 publisher=dict(pending_pc=2214654960), w22=dict(pending_pc=2214654960)),
                                       record=dict(delay=dict(pending=True, attempts=dict(readback=1),
                                                              retired=dict(current=1, next=1), ownership_stores=1),
                                                   partial=True, source_slot_rearmed=True, source_cursor_advanced=False,
                                                   indices=[])),
        }),
    })


def check_fields(actual, expected, where):
    """Validate *only* used fields, including types (e.g. false is not 0)."""
    require(type(actual) is type(expected), f"{where}: type mismatch")
    if isinstance(expected, dict):
        for key, value in expected.items():
            require(key in actual, f"{where}.{key}: missing")
            check_fields(actual[key], value, f"{where}.{key}")
    elif isinstance(expected, list):
        require(len(actual) == len(expected), f"{where}: sequence length")
        for i, value in enumerate(expected):
            check_fields(actual[i], value, f"{where}[{i}]")
    else:
        require(actual == expected, f"{where}: disagrees with catalogue")


def validate_receipts(receipts):
    check_fields(receipts, projection(), "catalogue")
    # Do not let an extra section/symbol buy space or an extra observation promote a state.
    for key, sections in (("s10", W20_SECTIONS), ("s13", PUB_SECTIONS), ("s14", FWD_SECTIONS)):
        require(set(receipts[key]["build"]["sections"]) == set(sections), f"{key}: unexpected section")
    require(set(receipts["s10"]["build"]["symbols"]) == set(W20_SYMBOLS), "s10: unexpected symbol")
    boot = receipts["s15"]
    require(set(boot["cohorts"]) == {"w22", "publisher", "forward"}, "s15: unexpected cohort")
    require(boot["sites"] == SITES, "s15: unexpected site")
    for name, row in boot["cohorts"].items():
        require(row["observed_sites"] == OBS, f"s15 {name}: boot promotion")
    require(receipts["s17"]["cases"]["1:readback-pending"]["record"]["delay"]["retired"] ==
            {"current": 1, "next": 1}, "s17: a pending read was promoted to retired")


RECEIPTS = {
    "s8": ("buffer-ownership", "PAIR.json"), "s9": ("buffer-ownership", "RUNTIME.json"),
    "s10": ("rx-startup-integration", "PAIR.json"), "s11": ("startup-workers", "COVERAGE.json"),
    "s12": ("buffer-ownership", "BOOT.json"), "s13": ("band-handoff", "PAIR.json"),
    "s14": ("band-handoff", "FULL_PAIR.json"), "s15": ("band-handoff", "BOOT.json"),
    "s16": ("band-handoff", "SERVICE.json"), "s17": ("band-handoff", "WAITS.json"),
}


def _unique_keys(items):
    result = {}
    for key, value in items:
        require(key not in result, f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_receipts(repo=None, band_dir=None, *, require_files=False):
    """Load real catalogue files when present. Never replace a bad file by a projection."""
    band_dir = band_dir or (os.environ.get("W23_RECEIPT_DIR") if repo is None else None)
    repo = repo or os.environ.get("W23_REPO")
    explicit_repo = repo is not None
    checkpoints = Path("research/checkpoints")
    if repo is None:
        for root in (Path.cwd(), *Path.cwd().parents, *Path(__file__).resolve().parents):
            if (root / checkpoints / "2026-12-05-npu-band-handoff" / "FULL_PAIR.json").is_file():
                repo = root
                break
    if band_dir is None and repo is None:
        peers = [Path(os.environ[k]).parent for k in ("W23_FULL", "W23_CHILD") if os.environ.get(k)]
        for root in (Path.cwd(), *peers):
            if all((root / fn).is_file() for fn in ("PAIR.json", "FULL_PAIR.json", "BOOT.json")):
                band_dir = root
                break
    receipts = projection()
    origin = {}
    for key, (component, fn) in RECEIPTS.items():
        rel = checkpoints / f"2026-12-05-npu-{component}" / fn
        override = band_dir and component == "band-handoff"
        path = Path(band_dir) / fn if override else Path(repo) / rel if repo is not None else None
        if path is not None and path.is_file():
            raw = path.read_bytes()
            receipts[key] = json.loads(raw, object_pairs_hook=_unique_keys)
            origin[key] = {"mode": "file/checked-fields", "name": str(rel), "file_sha256": sha(raw)}
        else:
            required = require_files or (override and key in ("s13", "s14", "s15"))
            # Explicit --repo promises a catalogue checkout, not a partial substitute.
            required = required or (repo is not None and not override)
            require(not required, f"{key}: missing receipt {rel}")
            origin[key] = {"mode": "catalogue-projection", "name": str(rel)}
    validate_receipts(receipts)
    return receipts, origin
