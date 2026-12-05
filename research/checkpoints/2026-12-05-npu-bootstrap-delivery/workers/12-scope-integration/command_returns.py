"""Qualify the recorded W29 command receipt window without replaying anything.

Only report bytes are independently hashed here. Function identities, observed
instructions and 12-byte frame digests are metadata from the captures, not a
new inspection of provider machine code or of raw frame bytes.
"""
import hashlib
import json
import os
from pathlib import Path


class EvidenceError(ValueError):
    """The supplied evidence does not qualify; no positive result is issued."""


SIDES = ("parent", "child")
APIS = (18, 32, 8, 23, 7, 12)
COMMAND = "airoha_npu_wlan_cmd_with_retry"
CALLER = "airoha_npu_wlan_init_memory"
SESSION = "airoha_npu_wlan_init_session"
RET_PC = 302004172
GUEST_REPLY_PC = 2214873022
EVENTS = ("bus-return", "regmap-status", "command-ret", "caller-resume")
SCOPE = "six-successful-provider-calls/host-side-receipt-observation"
READ_SCOPE = "CPU instructions in the 12-byte shared source after bus return until command caller resumes"
DELIVERY_PIN = "631c418038164c6c7c827d1caa0baace0ec9e25ab2f8045aad653adb15993961"
PROVIDER_PIN = "077128e0c761dd2cf1fe85fc7839b181ec3047ea69a18b5b0fe56e03bf6c9eca"
FILE_LIMIT = 16 * 1024 * 1024


def _need(ok, where):
    if not ok:
        raise EvidenceError(where)


def _same(actual, expected):
    if type(actual) is not type(expected):
        return False
    if type(expected) is list:
        return len(actual) == len(expected) and all(_same(a, b) for a, b in zip(actual, expected))
    if type(expected) is dict:
        return actual.keys() == expected.keys() and all(_same(actual[k], v) for k, v in expected.items())
    return actual == expected


def _fields(obj, where, **expected):
    _need(type(obj) is dict, where + ": expected object")
    for key, value in expected.items():
        _need(key in obj and _same(obj[key], value), f"{where}.{key}")


def read(path, label):
    """Read at most one bounded regular file from the local checkpoint."""
    try:
        _need(path.is_file(), f"{label}: expected local file")
        with path.open("rb") as stream:
            data = stream.read(FILE_LIMIT + 1)
    except OSError as exc:
        raise EvidenceError(f"{label}: read failed") from exc
    _need(0 < len(data) <= FILE_LIMIT, f"{label}: size")
    return data


def decode_report(data, label):
    _need(type(data) is bytes and 0 < len(data) <= FILE_LIMIT, f"{label}: size or type")

    def unique(pairs):
        obj = {}
        for key, value in pairs:
            _need(key not in obj, f"{label}: duplicate JSON key")
            obj[key] = value
        return obj

    def bad_number(_):
        raise EvidenceError(f"{label}: non-finite number")

    try:
        return json.loads(data, object_pairs_hook=unique, parse_constant=bad_number)
    except EvidenceError:
        raise
    except (ValueError, RecursionError) as exc:
        raise EvidenceError(f"{label}: invalid JSON") from exc


def _reference(data, label, pin):
    _need(type(data) is bytes and 0 < len(data) <= FILE_LIMIT, f"{label}: size or type")
    _need(hashlib.sha256(data).hexdigest() == pin, f"{label}: original SHA-256")
    return decode_report(data, label)


def check_window(row, *, api, context, reply_sha256, where="HOST_COMPLETION row"):
    """Validate one metadata window against an already joined command entry."""
    name, pc, link, sp = context
    _need(name == COMMAND, where + ": not the compiled command entry")
    expected = dict(
        api=api, entry=pc, link=link, sp=sp, phase="replied",
        events=list(EVENTS), bus_reply=reply_sha256,
        post_reply_flag_reads=[7], post_reply_source_reads=[],
        real_return=[RET_PC, link, sp, 0], resume=link, delay_entries=10,
    )
    # The two read lists must be present; only an explicit empty source-read
    # list qualifies for this window. A missing list is not an observation.
    _fields(row, where, **expected)
    _need(row.keys() == expected.keys(), where + ": unexpected keys")


def classify(completion, delivery_bytes, provider_bytes):
    """Pure gate over parsed completion metadata and two exact upstream files."""
    at = "HOST_COMPLETION"
    _fields(completion, at, schema="w29-host-completion/v1", scope=SCOPE,
            buffer_read_scope=READ_SCOPE, includes_modeled_kernel_memcpy=False,
            new_messages=False, physical=False, delivery=DELIVERY_PIN, provider=PROVIDER_PIN)
    _need(completion.keys() == set("schema scope buffer_read_scope includes_modeled_kernel_memcpy "
                                  "new_messages physical delivery provider cohorts".split()), at + ": keys")
    cohorts = completion["cohorts"]
    _need(type(cohorts) is dict and cohorts.keys() == set(SIDES), at + ".cohorts")

    delivery = _reference(delivery_bytes, "DELIVERY", completion["delivery"])
    provider = _reference(provider_bytes, "PROVIDER", completion["provider"])
    _fields(delivery, "DELIVERY", schema="w29-provider/v1", physical=False, fixture_sequence_sent=False)
    _fields(provider, "PROVIDER", delivery=completion["delivery"], physical=False,
            host_entry=SESSION, command_entries=len(APIS))
    command = provider["original_functions"][COMMAND]
    caller = provider["original_functions"][CALLER]
    _fields(command, "PROVIDER command", module=provider["module"], elf=provider["elf"])
    _need(RET_PC == command["pc"] + command["bytes"] - 4, "PROVIDER: recorded command return site")
    earlier = provider["earlier_frame_digests"]
    _need(type(earlier) is list and len(earlier) == len(APIS), "PROVIDER.earlier_frame_digests")

    counts, delays = {}, {}
    for side in SIDES:
        where = f"{at}.{side}"
        rows = cohorts[side]
        _need(type(rows) is list and len(rows) == len(APIS), where + ": operation count")
        run = delivery["cohorts"][side]
        host = run["host"]
        _fields(host, f"DELIVERY.{side}.host", host_entry=SESSION, simulated_kernel_services=True,
                endpoint_entered=False, outer_probe_returned=False, mt76_probe_executed=False)
        _fields(host["functions"], f"DELIVERY.{side}.host.functions", **{COMMAND: command, CALLER: caller})
        frames, guests, entries = host["frames"], run["requests"], host["entries"]
        _need(len(frames) == len(guests) == len(APIS), f"DELIVERY.{side}: frame/request count")
        _need([entry[0] for entry in entries] == [SESSION, CALLER] + [COMMAND] * len(APIS),
              f"DELIVERY.{side}: executed entries")

        for serial, (api, row, frame, guest, entry, sha) in enumerate(
                zip(APIS, rows, frames, guests, entries[2:], earlier), 2):
            label = f"{where}/{api}"
            payload = dict(api=api, serial=serial, bytes=12, flags=7, request=sha, reply=sha)
            _fields(frame, label + " DELIVERY frame", **payload)
            _fields(guest, label + " DELIVERY request", **payload)
            _need(_same(guest["events"][-2:], [["reply-store", GUEST_REPLY_PC, 4, 7], ["mailbox-return", 7]]),
                  label + ": guest reply publication")
            _need(entry[1] == command["pc"] and caller["pc"] <= entry[2] < caller["pc"] + caller["bytes"],
                  label + ": original command entry/caller link")
            check_window(row, api=api, context=entry, reply_sha256=frame["reply"], where=label)
        counts[side] = len(rows)
        delays[side] = sum(row["delay_entries"] for row in rows)
        _fields(host, f"DELIVERY.{side}.host", software_delays=delays[side])

    return {
        "scope": SCOPE,
        "new_messages": False,
        "commands_by_cohort": counts,
        "guest_reply_publication": "guest reply-store in DELIVERY, not a host return",
        "bus_completion": "observed modeled bus-return",
        "checked_status": {"command": COMMAND, "event": "regmap-status",
                           "flag_reads_per_command_after_bus_return": [7]},
        "host_return": {"command": COMMAND, "caller": CALLER, "status": 0,
                        "caller_resumed_at_link": True, "return_sp_matches_entry": True},
        "post_reply_source_reads": {"observed_count": 0, "scope": READ_SCOPE,
                                    "includes_modeled_kernel_memcpy": False},
        "returned_bytes": {"bytes": 12, "identical_by_recorded_sha256": True,
                           "compared": "bus replies, DELIVERY request/reply and earlier PROVIDER frames on both sides"},
        "delay_entries_by_cohort": delays,  # Delay-primitive entries, not retry counts.
        "physical_retirement": "not established",
    }


def read_inputs(*, here=None, delivery_bytes=None):
    if here is None:
        here = os.environ.get("W29_HERE")
        _need(bool(here), "missing W29_HERE")
    here = Path(here)
    _need(here.is_absolute(), "W29_HERE: expected absolute checkpoint directory")
    completion = decode_report(read(here / "HOST_COMPLETION.json", "HOST_COMPLETION"), "HOST_COMPLETION")
    if delivery_bytes is None:
        delivery_bytes = read(here / "DELIVERY.json", "DELIVERY")
    return completion, delivery_bytes, read(here / "PROVIDER.json", "PROVIDER")


def check(*, here=None, delivery_bytes=None):
    """Measure only the local reports; no capture fallback and no replay."""
    return classify(*read_inputs(here=here, delivery_bytes=delivery_bytes))
