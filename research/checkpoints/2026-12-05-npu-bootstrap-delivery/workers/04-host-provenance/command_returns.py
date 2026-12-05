"""Verify the recorded normal command completions against checked ELF text."""

import hashlib


MEMORY = "airoha_npu_wlan_init_memory"
COMMAND = "airoha_npu_wlan_cmd_with_retry"
SIDES = ("parent", "child")
RET_X30 = 0xd65f03c0

# HOST_COMPLETION binds the exact earlier reports, not reserialized JSON.
_DELIVERY_PIN = "631c418038164c6c7c827d1caa0baace0ec9e25ab2f8045aad653adb15993961"
_PROVIDER_REPORT_PIN = "077128e0c761dd2cf1fe85fc7839b181ec3047ea69a18b5b0fe56e03bf6c9eca"
_SCOPE = "six-successful-provider-calls/host-side-receipt-observation"
_BUFFER_SCOPE = "CPU instructions in the 12-byte shared source after bus return until command caller resumes"
_EVENTS = ["bus-return", "regmap-status", "command-ret", "caller-resume"]
_COMMAND_COUNT = 6


class CheckError(ValueError):
    """Missing, malformed or inconsistent local evidence."""


def _need(ok, where, why):
    if not ok:
        raise CheckError(f"{where}: {why}")


def _array(value, length, where):
    _need(type(value) is list and len(value) == length, where,
          f"expected {length} observations")
    return value


def _same(actual, expected, where):
    # JSON booleans are not register values or counters.
    _need(type(actual) is type(expected), where, "wrong observation type")
    if type(expected) is list:
        _array(actual, len(expected), where)
        for i, (item, want) in enumerate(zip(actual, expected)):
            _same(item, want, f"{where}[{i}]")
    else:
        _need(actual == expected, where, "observation disagrees")


def _uint(value, where, align=1):
    _need(type(value) is int and 0 <= value < (1 << 64) and value % align == 0,
          where, "expected an aligned unsigned integer")
    return value


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _bl_target(pc, word, where):
    _need(word & 0xfc000000 == 0x94000000, where, "call is not AArch64 BL")
    imm26 = word & 0x03ffffff
    if imm26 & (1 << 25):
        imm26 -= 1 << 26
    return pc + 4 * imm26  # BL is relative to its own PC, not the link.


def _check_command(row, entry, frame, caller, callee, where):
    _need(type(row) is dict, where, "missing command observation")
    _same(row.get("api"), frame["api"], where + ".api")
    _same(row.get("phase"), "replied", where + ".phase")
    _same(row.get("events"), _EVENTS, where + ".events")

    link = _uint(row.get("link"), where + ".link", 4)
    sp = _uint(row.get("sp"), where + ".sp", 16)
    _need(sp > 0, where, "null stack pointer")
    _same(row.get("entry"), callee.pc, where + ".entry")
    _same(entry, [COMMAND, callee.pc, link, sp], where + ".DELIVERY entry")
    ret_pc, x30, ret_sp, status = _array(row.get("real_return"), 4, where + ".real_return")
    _same([x30, ret_sp, status], [link, sp, 0], where + ".real_return[x30,sp,status]")
    resume = row.get("resume")
    _same(resume, link, where + ".resume")

    call_pc = resume - 4
    call_word = caller.word(call_pc, where + ".call instruction")
    _same(_bl_target(call_pc, call_word, where + ".call instruction"), callee.pc,
          where + ".signed BL target")
    caller.word(resume, where + ".resume instruction")
    _same(callee.word(ret_pc, where + ".return instruction"), RET_X30, where + ".RET x30")

    # This status observation is from the modeled register service, not a CPU
    # load from the shared reply source. The helper's observed return is zero.
    _same(frame["flags"], 7, where + ".frame.flags")
    _same(row.get("post_reply_flag_reads"), [frame["flags"]], where + ".post_reply_flag_reads")
    _same(row.get("post_reply_source_reads"), [], where + ".post_reply_source_reads")
    _same(row.get("bus_reply"), frame["reply"], where + ".bus_reply")
    _same(row.get("delay_entries"), 10, where + ".delay_entries")

    return {"api": frame["api"], "serial": frame["serial"], "entry_pc": hex(callee.pc),
            "call_pc": hex(call_pc), "call_word": hex(call_word), "ret_pc": hex(ret_pc),
            "resume_pc": hex(resume), "sp": hex(sp), "status": status,
            "bus_reply": row["bus_reply"], "post_reply_flag_reads": row["post_reply_flag_reads"],
            "post_reply_source_reads": row["post_reply_source_reads"],
            "delay_entries": row["delay_entries"]}


def measure(completion, provider, checked_hosts, *, delivery_sha256, provider_sha256):
    """Join each completion to a verified DELIVERY host and its ELF bodies.

    checked_hosts maps side to (host, bodies) after actual's ELF pin, body
    hashes, normal entry sequence and host-to-guest frame joins have passed.
    The report hashes are of the original bytes read by actual.check().
    """
    _need(type(completion) is dict, "HOST_COMPLETION", "expected an observation document")
    _need(type(provider) is dict, "PROVIDER", "expected a provider report")
    _same(delivery_sha256, _DELIVERY_PIN, "DELIVERY.json SHA-256")
    _same(provider_sha256, _PROVIDER_REPORT_PIN, "PROVIDER.json SHA-256")
    for key, expected in (
        ("schema", "w29-host-completion/v1"), ("scope", _SCOPE),
        ("delivery", delivery_sha256), ("provider", provider_sha256),
        ("physical", False), ("new_messages", False),
        ("buffer_read_scope", _BUFFER_SCOPE), ("includes_modeled_kernel_memcpy", False),
    ):
        _same(completion.get(key), expected, "HOST_COMPLETION." + key)
    _same(provider.get("delivery"), delivery_sha256, "PROVIDER.delivery")
    _same(provider.get("command_entries"), _COMMAND_COUNT, "PROVIDER.command_entries")
    earlier = _array(provider.get("earlier_frame_digests"), _COMMAND_COUNT,
                     "PROVIDER.earlier_frame_digests")
    cohorts = completion.get("cohorts")
    _need(type(cohorts) is dict and cohorts.keys() == set(SIDES), "HOST_COMPLETION.cohorts",
          "expected both cohorts")
    evidence = {}
    for side in SIDES:
        where = f"HOST_COMPLETION.{side}"
        rows = _array(cohorts[side], _COMMAND_COUNT, where)
        host, bodies = checked_hosts[side]
        functions = host["functions"]
        _same(provider["elf"], functions[COMMAND]["elf"], where + ".provider ELF pin")
        _same(provider["module"], functions[COMMAND]["module"], where + ".original module pin")
        for name in bodies:
            old = provider["original_functions"][name]
            for key in ("pc", "bytes", "elf", "module", "sha256"):
                _same(old[key], functions[name][key], f"{where}.PROVIDER.{name}.{key}")
        entries = _array(host["entries"], 2 + _COMMAND_COUNT, where + ".DELIVERY entries")[2:]
        frames = _array(host["frames"], _COMMAND_COUNT, where + ".DELIVERY frames")
        _same([frame["reply"] for frame in frames], earlier, where + ".earlier frame digests")

        # These are dynamic occurrences in SET order, not a set of distinct
        # PCs. Four successive operations revisit the same init_memory BL.
        commands = [
            _check_command(row, entry, frame, bodies[MEMORY], bodies[COMMAND], f"{where}[{i}]")
            for i, (row, entry, frame) in enumerate(zip(rows, entries, frames))
        ]
        delay_total = sum(command["delay_entries"] for command in commands)
        _same(delay_total, host["software_delays"], where + ".delay primitive total (not retries)")
        evidence[side] = {"ret_count": len(commands), "commands": commands,
                          "delay_primitive_entries": delay_total}

    return {"cohorts": evidence, "scope": completion["scope"],
            "buffer_read_scope": completion["buffer_read_scope"],
            "includes_modeled_kernel_memcpy": completion["includes_modeled_kernel_memcpy"],
            "service_copies": "not determined", "physical": completion["physical"],
            "new_messages": completion["new_messages"]}
