"""Reviewed field projections of s2 (cold), s3 (callable), and s4 (loader).

Pins below are pre-existing evidence, not supplied by a report being checked.
Unconsumed fields are ignored. A match authenticates the fields used by this
join relative to these pins, not the authorship of the entire JSON document.
"""
from collections.abc import Mapping
from hashlib import sha256
import json
from types import MappingProxyType

from rx_callers import BASE, CODE_SHA256, HART, HART2_ENTRY, RX, WORKER, ValidationError

# s2:680–694, s4:3–51, and s5:199,259,282.
NATIVE_FORWARD = 0x8400F1EA
NATIVE_PUBLISH = 0x8400F1B4
FORWARD_SITE, FORWARD_LINK = 0x84009EB6, 0x84009EBA
C_FORWARD, C_PUBLISH = 0x84057400, 0x84057200

COLD_ROLES = ("w22", "publisher", "forward")
COLD_RUNTIME = MappingProxyType({
    "w22": "f2cd5a706a13867937d6b8b30f83f1c355b78cba562fe8338bf7ba6b6ccef06e",
    "publisher": "eb51e9fb15c8cd455bed824b305bbca950e288cc0470681bae9628a4464bf264",
    "forward": "a8ef028d1b41ed7a722d2bc8eaf95f5646c0fccc38904dd60503c2d45cf1ed15",
})
PUBLISHER_PAIR = "745ec7e1f8b09ae0e7161049fb97019f5de97134d8b921575947d0cd4ce5b20a"
FORWARD_PACKAGE_DATA = "b7306eda09ed97eeeeaa40b52bc6790bf682e5595d87e6c7521a85df2a467125"


def _cold():
    # s2:120–214,343–437,566–660,673–695. Closed samples are recorded
    # observations, not operations or evidence of service reachability.
    sites = {
        "gate_core2_idle": 2214877604,
        "gate_core2_idle_site": 2214653158,
        "gate_core2_outer": 2214877304,
        "gate_core2_outer_site": 2214653122,
        "gate_core2_startup": 2214876996,
        "gate_core2_startup_site": 2214653054,
        "hart2_entry": HART2_ENTRY,
        "original_publish": NATIVE_PUBLISH,
        "original_writer": NATIVE_FORWARD,
        "rx_service": RX,
        "source_publish": C_PUBLISH,
        "source_writer": C_FORWARD,
        "worker": WORKER,
    }
    positives = ("hart2_entry", "worker", "gate_core2_startup_site", "gate_core2_startup")
    return {
        "schema": "w23-band-cold/v1",
        "scope": "three-loader-resets/closed-worker/normal-cpu-only",
        "forced_ready": False,
        "observer_writes": False,
        "physical": False,
        "full_pair": "ef01e25143a354b15482e8a027e7eea12a6088ab24e59046d8a221ce86b30fe2",
        "publisher_pair": PUBLISHER_PAIR,
        "w22_boot": "079798a6a972da424c4a871cdc4e637edbd148fec433d42d1f8eaa81cacb78ca",
        "sites": sites,
        "cohorts": {
            role: {
                "first_site_per_hart": [[HART, name, sites[name]] for name in positives],
                "observed_sites": {name: int(name in positives) for name in sites},
                "parked_samples": [{"admission": 0, "parked": [1] * 8} for _ in range(5)],
                "pre": {
                    "code": {"base": BASE, "bytes": 1099244, "sha256": CODE_SHA256[role]},
                    "runtime_data": {"base": 1049624576, "bytes": 25728,
                                     "sha256": COLD_RUNTIME[role]},
                },
            }
            for role in COLD_ROLES
        },
    }


# s3:48–364. The order digests are opaque attestations from the report;
# this join does not reconstruct the events. Ignore the hardware-state fields.
# name, events, returned, has_stack_output, ordered_sha256
OUTER_CASES = (
    ("budget-cap", 6373, 1, True, "f8dae9a66d9447498e664493754a9ecfd3d85173458b0cc085bdfb014fd0a30b"),
    ("eight-plus-partial-r0", 558, 1, True, "929def058ec65588721e0dea50e1ffe904d12f818d55a1daf65b8aa0da5a9502"),
    ("eight-plus-partial-r1", 458, 1, True, "3a60de9e5109b4e54e3ced1e0c635a16fa7894d91da51e43dd2ede9a206922f7"),
    ("eight-r0-wrap", 403, 1, True, "e7178463598dd455f6458537a523ffe45be1c5f6259d14d233eeff7348bc243f"),
    ("empty-after-eight", 429, 1, True, "3e3afae345a20df8ded99534c6c84864e21a893d5f794fef2e7c2bf437ce3aee"),
    ("empty-on-eighth", 379, 1, True, "36cfa8a1d0262fc1238217152b4f48708dbc81803c44d78521b3f00bff45660a"),
    ("empty-r0", 31, 1, False, "205e7c32df7c60e7e2f510e94ba2da708a4b6b7aff7023ffb3a6763ecac3c3fb"),
    ("empty-r1-wrap", 31, 1, False, "f86d1aa105cbc6260686a603fd1a9a189b4ba8cb4b1e1c5fb2c0c5a93cb2f470"),
    ("no-input-r0", 7, 0, False, "01645bac7435601cd3d4cdff04093f6105f37ae8f4977e1cba2d668ad552459a"),
    ("no-input-r1", 7, 0, False, "9b2db6f9767ad66113b432c765c03c7853b21792c7cde76bf53a9db9e8849a5e"),
    ("one-r0", 60, 1, True, "1011b20f7bf4d7eaaa15fb6534776562f71a1650f6586b7825fc282cf76fe8e5"),
    ("one-r1-wrap-cross", 60, 1, True, "fddcb8829a6f8ddcaf672f5038dd2060845fd4dfc8bda7c1be37569fd5a438e9"),
    ("partial-r0-cross", 207, 1, True, "10c7faa4d10b93205da4aa7b967c6d92fc407b7c0dabda5133ced2f661f9ab4f"),
    ("partial-r1-drain", 356, 1, True, "cea9e58d0c0184206749b7882ae16b1d6b74fd45d98d4b323db3f90850b97c67"),
    ("two-batches", 801, 1, True, "161caedda08cf1298c834751a286678151ee88419c40a8421df40b91a880e73d"),
)


def _outer():
    return {
        "active_outer": "native",
        "build": {
            "elf_sha256": "eba2db65afef9b304c3915af5f217315b9f642f94f42444e2d5211fd38e72f4e",
            "text_sha256": "1466d84dac4c7f9b9fd49d94064d5b255285fcaeb762eadf956a8f4668ac33db",
            "vma": "0x85280000",
            "input_section": ".text.w23_rx_service",
            "function_bytes": 522,
            "text_bytes": 522,
        },
        "cases": {
            name: {
                "events": events, "returned": status, "ordered": ordered,
                "stack_output": {"native": "0x46403dbb" if stack else None,
                                 "proposal": "0x46403dcb" if stack else None},
            }
            for name, events, status, stack, ordered in OUTER_CASES
        },
        "engine_retirement_observed": False,
        "irq_synthesized": False,
        "linked_into_candidate": False,
        "modeled_callees": [],
        "modeled_instruction_inputs": {"mhartid": HART},
        "parent": CODE_SHA256["w22"],
        "physical": False,
    }


def _loader_row(code, data, runtime):
    return {
        "checked_pair": True, "code": code, "data": data, "copied": code,
        "runtime_data": runtime, "copies": 2, "result": 0,
        "exposed": True, "published": True,
    }


def _pair():
    return {
        "build": {
            "code": CODE_SHA256["forward"],
            "data": FORWARD_PACKAGE_DATA,
            "elf": "f9aceb0bcd40b19afa9bb52a0ad98f3bba58cdec3144f35fc8863dc040eaf62e",
            "function_bytes": 514,
            "link": FORWARD_LINK,
            "original": NATIVE_FORWARD,
            "parent": PUBLISHER_PAIR,
            "parent_code": CODE_SHA256["publisher"],
            "parent_data": "04f5b19f05e4681ed90f0dc77ab4fe615a24082541d74bbaff1b908f5a8b68e0",
            "proposal": "1dd6009d8ba589172f670e64e66ffeb3bd2c42056e0be8d07ee5e5f9d9fbb36d",
            "sections": {
                ".forward_call": {
                    "bytes": 4, "pc": FORWARD_SITE,
                    "sha256": "db0f81c817841e6f94e8990896bd9b05ffb60d52ccb2188db67a749121cc1e02",
                },
                ".forward_text": {
                    "bytes": 514, "pc": C_FORWARD,
                    "sha256": "731638c0390dbcb90779d3ebf1a59b2260e9e1fb07f4597f3365e32b679fb3ae",
                },
            },
            "site": FORWARD_SITE,
            "target": C_FORWARD,
        },
        "loader": {
            "binary": "eb9044d145371fdc39b5e1d04ae9044a5052d50441028453b2453f66ec832878",
            "production_selected": False,
            "rows": {
                "candidate": _loader_row(CODE_SHA256["forward"], FORWARD_PACKAGE_DATA,
                                         COLD_RUNTIME["forward"]),
                "repeated": _loader_row(CODE_SHA256["forward"], FORWARD_PACKAGE_DATA,
                                        COLD_RUNTIME["forward"]),
                # This loader comparison row is TX7, not build.parent_code.
                "parent": _loader_row(
                    CODE_SHA256["tx7"],
                    "0d34c8c8107473ef747e31d0eae508bd509bdab2d5fde77657f52ab79ceb17cf",
                    "63629ad618cbadad12e7a83d1d10be31574d211f0e370224a3057191c44ab0d6",
                ),
            },
        },
        "physical": False,
        "production_selected": False,
    }


FACTS = MappingProxyType({"s2": _cold, "s3": _outer, "s4": _pair})


def reviewed_fields(source_id):
    """Return a fresh projection of the facts used, also usable as test data."""
    if source_id not in FACTS:
        raise ValidationError("unknown manifest source")
    return FACTS[source_id]()


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _non_json(token):
    raise ValidationError(f"non-JSON constant {token}")


def _parse(raw, source):
    if type(raw) is not bytes:
        raise ValidationError(f"{source}: expected UTF-8 JSON bytes")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_non_json)
    except (ValueError, RecursionError) as e:
        raise ValidationError(f"{source}: {e}") from e


def _project(actual, expected, path):
    if type(actual) is not type(expected):  # bool must not compare equal to int
        raise ValidationError(f"{path}: expected {type(expected).__name__}")
    if type(expected) is dict:
        result = {}
        for key, value in expected.items():
            if key not in actual:
                raise ValidationError(f"{path}.{key}: missing evidence")
            result[key] = _project(actual[key], value, f"{path}.{key}")
        return result
    if type(expected) is list:
        if len(actual) != len(expected):
            raise ValidationError(f"{path}: expected {len(expected)} elements")
        return [_project(a, b, f"{path}[{i}]") for i, (a, b) in enumerate(zip(actual, expected))]
    if actual != expected:
        raise ValidationError(f"{path}: expected {expected!r}, got {actual!r}")
    return actual


def _exact_keys(actual, expected, source, *path):
    for key in path:
        actual, expected = actual[key], expected[key]
    if actual.keys() != expected.keys():
        raise ValidationError(f"{source}.{'.'.join(path)}: unexpected indexed rows")


def read_manifests(documents=None):
    """Use reviewed fields, or validate supplied s2/s3/s4 bytes as one bundle.

    Returns (checked projections, input provenance). Supplied file names or
    freshly recomputed hashes alone are never evidence of their assigned role.
    """
    if documents is not None and (not isinstance(documents, Mapping) or documents.keys() != FACTS.keys()):
        raise ValidationError("provide exactly s2, s3 and s4, or none")
    projections, origins = {}, {}
    for source in FACTS:
        expected = reviewed_fields(source)
        raw = None
        if documents is None:
            projected = expected
        else:
            raw = documents[source]
            actual = _parse(raw, source)
            projected = _project(actual, expected, source)
            if source == "s2":
                _exact_keys(actual, expected, source, "sites")
                _exact_keys(actual, expected, source, "cohorts")
                for role in COLD_ROLES:
                    _exact_keys(actual, expected, source, "cohorts", role, "observed_sites")
            if source == "s3":
                _exact_keys(actual, expected, source, "cases")
                _exact_keys(actual, expected, source, "modeled_instruction_inputs")
        canonical = json.dumps(projected, sort_keys=True, separators=(",", ":")).encode("utf-8")
        projections[source] = projected
        origins[source] = {
            "mode": "reviewed-fields" if raw is None else "file-fields-validated",
            "file_sha256": None if raw is None else sha256(raw).hexdigest(),
            "projection_sha256": sha256(canonical).hexdigest(),
        }
    return projections, origins
