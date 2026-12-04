"""Reference values transcribed from the named text sources, not device inputs.

s2/s3/s7 are pinned by JSON value, with the larger matrices expressed compactly.
s5/s6 are inert source text pins. s1/s4 pins cover only the cited passages.
"""

PATHS = {
    "s1": "research/checkpoints/2026-12-05-npu-buffer-ownership/INTERFACES.md",
    "s2": "research/checkpoints/2026-09-06-npu-copy/known-gdma-owners.json",
    "s3": "research/checkpoints/2026-09-06-npu-copy/copy-guard-tests.json",
    "s4": "research/checkpoints/2026-09-06-npu-copy/REPORT.md",
    "s5": "firmware/npu/gdma.c",
    "s6": "firmware/npu/gdma.h",
    "s7": "research/checkpoints/2026-12-05-npu-ingress-workers/OWNERS.json",
}
RETAIL = "e743d1b59a9ca6d043e38ff71075e8d28702a104b94abb17a4035514efda4643"
GUARD_64 = "6cbaa3ba5a6113a19c45f0d0a68eece05dfbfc215fc1360bac06f13012773e63"
GUARD_DEFAULT = "6397a75c3ee80cac0a80de478eb9ac41dc4584c223c394deca0605b7dd6f8fa0"
HELPER = "0x840053a6"
PAIRS = ((2, 1), (3, 0), (3, 3))
CHANNEL_BY_SITE = {
    ("0x8400e87a", "0x8400eb32"): 1,
    ("0x8400f0c4", "0x8400f198"): 0,
    ("0x8400f528", "0x8400f58e"): 3,
}
BASE, DONE_OFFSET, ENABLE, STRIDE, CT0, CONTROL = 0x1fb30000, 0x204, 2, 16, 8, 0x23
RESULT = ("OK", "INVALID", "BUSY", "STALE_DONE", "TIMEOUT", "ACK_FAILED")
POLL_64 = 64

S1_BLOCKS = {
    3: (
        "Parent: the corrected experimental startup CODE "
        "`9c1b02d1576156746153e50198421a76d88f6e6bc7b424d76b41614374d5e22e`; "
        "production-selected TX7 CODE `3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b`; "
        f"retail CODE `{RETAIL}`. Only published decompilation excerpts and non-secret research sources are assigned. "
        "There is no physical board in this verification."
    ),
    7: (
        "Separate observed CPU port requests/read completion/release from hypothetical interconnect arbitration. "
        "Two normal concurrent callers can wait for exclusive grants in an explicitly modeled interconnect; "
        "comparison must leave a pending read unretired, never let an ungranted client enter the critical section or force release, "
        "and must not claim physical exclusion. Only well-formed descriptor/ring states, normal calls and ordinary ownership. "
        "No fault exploitation, bypasses, synthetic IRQ/READY or device contact. Stop, configuration, source return and reclaimable physical engine retirement are different claims."
    ),
}

S4_BLOCKS = {
    3: "Date: 2026-09-06. Status: **unpromoted source/ELF candidate; not a hardware drain**.",
    19: """Separate return codes identify invalid input, existing busy work, unsuccessful
preclear, incomplete completion and unsuccessful acknowledgement. Poll limits
count register observations, **not elapsed microseconds**. Length zero preserves
the original programmed control value; zero-length hardware behavior is not
established by these tests.""",
    25: """The test-only legacy binding detours `0x840053a6` to the new implementation. It
gates local MSTATUS.MIE, obtains the native hart identity, and restores incoming
MSTATUS only on success. Failure atomically latches the common barrier fault and
holds the context indefinitely, without returning to the legacy void caller,
acknowledging a worker stop, refreshing caches, or freeing anything. This
fail-stop hold intentionally needs independently proved containment/recovery;
it is not itself a working restart implementation.""",
    42: """The hash-bound 427-function firmware export has three immediate copy callers:

- Hart 2: root `0x840001a0` -> `0x8400ee0a` -> fast worker `0x8400ec48` ->
  `0x8400e87a` -> channel 1 at `0x8400eb32`.
- Hart 3: root `0x840009bc` -> slow worker `0x8400e3fc` -> `0x8400f638` ->
  `0x8400f0c4` -> channel 0 at `0x8400f198`.
- Hart 3: slow worker -> `0x8400f8be` -> `0x8400f528` -> channel 3 at
  `0x8400f58e`. The intermediate `0x8400a3f6` route is also in this worker.

The guard enforces only these owner/channel pairs. The route inventory follows
known direct calls and tail calls, not every indirect callback, missing function,
computed MMIO access, CPU module or independent bus master. It therefore does
not establish complete copy-engine ownership closure.""",
    58: """- 48 successful cases cover the three owner/channel pairs, old and early DONE,
  and lengths 0, 76, 1792 and 65535. Synthetic DMA writes copy actual buffer bytes
  inside emulator memory; the guard and caller instructions are native RV32.
- 65 invalid-owner/limit cases perform no MMIO. Nine failure/retention cases cover
  preexisting busy work, failed preclear, DONE while active, missing DONE, idle
  without DONE, failed postclear, wrong hart, an existing fault and a fault during
  copy. Late modeled completion cannot resume descriptor publication.
- The original `0x8400f0c4` caller reads stale `0xa5a5` metadata and publishes READY
  under the explicit stale/early-DONE model; the guarded caller waits and reads
  `0x3344`. Both `0x8400e87a` band branches and `0x8400f528` fragment/clamp paths
  also execute: 14 additional success/failure cases retain source/descriptor and
  producer-index ownership on failure. All three original caller paths have
  conditional early-completion counterexamples. Hardware start/visibility rules
  remain unverified, so these are **not proven live-device Wi-Fi root causes**.
- A stop injected after launch permits the already-admitted copy to finish but
  receives no premature hart ACK from the copy helper. Other-hart polls and the
  initial startup witnesses are modeled; the test does not invent a physical drain.""",
    85: """The 64-poll and default 65,536-poll ELFs each reproduce byte-for-byte. Two default
budget tests reach exactly 65,536 observations, hold the original caller and
remain held after late modeled completion.""",
    91: f"The default ELF SHA256 is\n`{GUARD_DEFAULT}`.",
    113: """No raw MMIO read was performed: the `devmem` command is absent. No workaround,
helper installation, radio/association/configuration change, module load or
flash was attempted. `router-readonly.json` records scope. A separate-client
failure reproduction was requested; no fresh client result is available here.""",
    131: """Do not advertise physical reclaim/restart or deploy this guard before complete
boot/placement/cache and all-producer/device drain closure. In particular, verify
that ENABLE clear implies completion visibility on the actual mapped memory and
close every other writer/reset domain. Implement the common Linux L1/full-reset,""",
}

GDMA_C = '''#include "gdma.h"

#define GDMA_BASE 0x1fb30000u
#define GDMA_DONE (GDMA_BASE + 0x204u)
#define GDMA_ENABLE 2u

static uint32_t read32(uint32_t address)
{
    return *(volatile uint32_t *)(uintptr_t)address;
}

static void write32(uint32_t address, uint32_t value)
{
    *(volatile uint32_t *)(uintptr_t)address = value;
}

static void io_fence(void)
{
#ifdef __riscv
    __asm__ volatile ("fence iorw, iorw" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

enum npu_gdma_result npu_gdma_copy(uint32_t hart, uint32_t channel,
                                   uint32_t source, uint32_t destination,
                                   uint32_t length, uint32_t poll_limit)
{
    uint32_t base, bit, left, done;

    if (!poll_limit || length > 0xffffu ||
        !((hart == 2 && channel == 1) || (hart == 3 && (channel == 0 || channel == 3))))
        return NPU_GDMA_INVALID;
    base = GDMA_BASE + channel * 16;
    bit = 1u << channel;
    for (left = poll_limit; left; left--)
        if (!(read32(base + 8) & GDMA_ENABLE))
            break;
    if (!left)
        return NPU_GDMA_BUSY;
    io_fence();
    write32(GDMA_DONE, bit);
    io_fence();
    if (read32(GDMA_DONE) & bit)
        return NPU_GDMA_STALE_DONE;
    io_fence();
    write32(base, source);
    write32(base + 4, destination);
    io_fence();
    write32(base + 8, length << 16 | 0x23u);
    io_fence();
    for (left = poll_limit; left; left--) {
        done = read32(GDMA_DONE);
        /* Stock WAIT uses ENABLE clear; DONE alone can be stale or early. */
        if ((done & bit) && !(read32(base + 8) & GDMA_ENABLE))
            break;
    }
    if (!left)
        return NPU_GDMA_TIMEOUT;
    io_fence();
    write32(GDMA_DONE, bit);
    io_fence();
    if (read32(GDMA_DONE) & bit)
        return NPU_GDMA_ACK_FAILED;
    return NPU_GDMA_OK;
}'''

GDMA_H = '''#ifndef W1700K_NPU_GDMA_H
#define W1700K_NPU_GDMA_H

#include <stdint.h>

enum npu_gdma_result {
''' + "".join(f"    NPU_GDMA_{code},\n" for code in RESULT) + '''};

/* Caller serializes the owning hart with IRQs gated. Failure must not return to
 * a legacy void caller that would publish/release the still-owned buffer.
 * Poll limits count observations, not microseconds. Not a full-domain drain. */
enum npu_gdma_result npu_gdma_copy(uint32_t hart, uint32_t channel,
                                   uint32_t source, uint32_t destination,
                                   uint32_t length, uint32_t poll_limit);

#endif'''


def owners_pin():
    # Each row is (function entry, call site); the last target is the copy helper.
    paths = (
        (2, (("0x840001a0", "0x840001b4"), ("0x8400ee0a", "0x8400ee0e"),
             ("0x8400ec48", "0x8400ed20"), ("0x8400e87a", "0x8400eb32"))),
        (3, (("0x840009bc", "0x84000a68"), ("0x8400e3fc", "0x8400e4e0"),
             ("0x8400f638", "0x8400f6cc"), ("0x8400f0c4", "0x8400f198"))),
        (3, (("0x840009bc", "0x84000a68"), ("0x8400e3fc", "0x8400e6fa"),
             ("0x8400f8be", "0x8400fa56"), ("0x8400f528", "0x8400f58e"))),
    )
    return {
        "passed": True,
        "code_sha256": RETAIL,
        "export_sha256": "1536a9972838ca7c02da77629e784b392af919c5d25368478aff4d0c2422e2ca",
        "immediate_callers": {steps[-1][0]: [steps[-1][1]] for _, steps in paths},
        "known_root_routes": [
            {"hart": hart, "immediate_caller": steps[-1][0], "route": [
                {"function": fn, "call": site, "target": steps[i+1][0] if i+1 < len(steps) else HELPER}
                for i, (fn, site) in enumerate(steps)
            ]} for hart, steps in paths
        ],
        "scope": "Direct calls/tail calls in 427 discovered functions only. Missing functions, computed MMIO, indirect callbacks and other masters are not excluded.",
    }


def _summary(channel=0, length=None, *, dst=0x82020000, pre=1, post=0, enabled=False,
             clear=False, ack=False):
    """Expected *receipt fields*. No MMIO or buffer operations are performed."""
    programmed = length is not None
    done_write = [hex(DONE_OFFSET), hex(1 << channel)]
    writes = [done_write] if clear or programmed else []
    if programmed:
        off = channel * STRIDE
        writes += [[hex(off), "0x82000010"], [hex(off+4), hex(dst)],
                   [hex(off+CT0), hex((length << 16) | CONTROL)]]
    if ack:
        writes.append(done_write)
    return {"launches": int(programmed), "copies": int(programmed),
            "post_done_reads": post, "pre_control_reads": pre, "enable": enabled,
            "irq_enabled_accesses": 0, "overwrote_busy": False, "writes": writes}


def _failure(device, result=None):
    row = {"retained_after_late_completion": True, "device": device}
    if result is not None:
        row["result"] = RESULT.index(result)
    return row


def guard_pin():
    other = [
        {"caller": "0x8400e87a", "band": band, "case": case,
         "device": _summary(1, 76, dst=0x82024000, post=post, ack=ack)}
        for band in (0, 1)
        for case, post, ack in (("early-done", 5, True), ("timeout", 64, False), ("ack-failure", 5, True))
    ] + [
        {"caller": "0x8400f528", "length": length, "fragment": frag, "case": case,
         "device": _summary(3, programmed, post=post, ack=ack)}
        for length, frag, programmed in ((0, 0, 0), (76, 76, 76), (1793, 291, 291), (16384, 2304, 1792))
        for case, post, ack in (("early-done", 5, True), ("timeout", 64, False))
    ]
    mutations = (
        ("done_only", "metadata published before copy completion", "19e465a1abefd089648739bbaf9e79f6e8d20906e760ac15cc0bc560b8789d0b"),
        ("skip_pre_idle", "busy channel overwritten", "e96d3831602f947914e3a10d7009b9cea47ad536d2ac79b169953abd7a631977"),
        ("ignore_owner", "foreign hart admitted", "7757594df7d1ef163cba8e1e2d7057348f12214459ccb96672a2ad7b2bd5d73f"),
        ("timeout_is_success", "done_while_active", "7000b0edf80b53c770e5b92a77723fc30091f9b759bf400285041e53a1824c8c"),
        ("no_fault_latch", "shared fault not latched", "50bfd25a8de32b521b27ab2ee4ecea2baa246e8a24102918051dc220dcaef906"),
        ("worker_writes_admission", "worker wrote coordinator admission state", "34935c836c2783cc96fa749c4f0127e93ca5a6f61c66f1939d9364c4f40cd2a8"),
        ("irq_not_gated", "copy MMIO with IRQ admission open", "90df667cc3a0c458e450a8ae4c3378a220690a265ed578ee352c27c3a25feb39"),
        ("fault_returns", "failed void copy returned to publisher", "a1249da5e399cb16df30b68712a3abeed35ab52a246244871492d857ced6fb22"),
    )
    return {
        "passed": True, "elf_sha256": GUARD_64, "poll_limit": POLL_64,
        "normal_cases": [
            {"hart": h, "channel": ch, "length": n, "initial_done": init, "early_done": early}
            for h, ch in PAIRS for init in (False, True) for early in (False, True)
            for n in (0, 76, 1792, 65535)
        ],
        "rejected_owners_and_limits": [
            [h, ch] for h in range(8) for ch in range(8) if (h, ch) not in PAIRS
        ] + [[3, 0, 65536, 8], [3, 0, 1, 0], [3, 32, 1, 8], [4294967295, 0, 1, 8]],
        "failure_retention": {
            "busy_before_start": _failure(_summary(pre=64, enabled=True), "BUSY"),
            "preclear_not_observed": _failure(_summary(clear=True), "STALE_DONE"),
            "done_while_active": _failure(_summary(length=76, post=64), "TIMEOUT"),
            "missing_completion": _failure(_summary(length=76, post=64), "TIMEOUT"),
            "idle_without_done": _failure(_summary(length=76, post=5), "TIMEOUT"),
            "postclear_not_observed": _failure(_summary(length=76, post=5, ack=True), "ACK_FAILED"),
            "wrong_hart": _failure(_summary(pre=0)),
            "already_faulted": _failure(_summary(pre=0)),
            "fault_during_copy": _failure(_summary(length=76, post=5, ack=True)),
        },
        "caller_counterexample": {
            "conditional_original_ready_before_copy": True,
            "original_sequence": "0xa5a5", "guarded_sequence": "0x3344",
            "guarded_device": _summary(length=76, post=5, ack=True),
        },
        "stop_inflight": {
            "completed_admitted_copy_after_stop": True, "no_ack_from_copy_helper": True,
            "other_hart_polls_and_initial_drain_witnesses_modeled": True,
        },
        "abi_cases": [{"hart": h, "channel": ch, "incoming_mie": mie}
                      for h, ch in PAIRS for mie in (0, 8)],
        "coordinator_fault_observation": {
            "status_reports_shared_fault": True, "reclaim_and_restart_caps_clear": True,
            "new_handler_denied": True, "coordinator_owned_state_unchanged_by_worker": True,
            "scope": "Native coordinator C functions with hart-zero fixture; not physical IRQ delivery.",
        },
        "other_native_callers": other,
        "mutation_controls": {name: {"rejected": True, "assertion": assertion, "elf_sha256": digest}
                              for name, assertion, digest in mutations},
        "scope": "Actual RV32 guard, legacy caller and failure park; GDMA completion/data writes and hart ID are modeled. Not a hardware drain, full boot or production host recovery proof.",
    }


# These are s7 edge names, not asserted drain-ABI bit names or assignments.
RETIRE_EDGES = ("adapter_retire", "copy_retire", "ppe_tunnel_retire", "qdma_retire", "wfdma_retire")


def ingress_pin():
    return {
        "control_checks": {
            str(serial): {
                "closed_active_zero_at_both_samples": True,
                "compatible_worker_park_progress_not_attributed_to_control": [],
                "drain_fields_reached_by_model": ["INGRESS"] if parked else [],
                "effect": {8: "bind-session", 9: "idempotent-stop-already-closed"}.get(serial, "snapshot-only"),
                "epoch_argument": 1, "reclaimable_by_words": False, "workers_parked_by_words": parked,
            } for serial, parked in ((1, False), (8, False), (9, False), (10, True), (13, True),
                                      (23, True), (24, True), (31, True))
        },
        "coverage": {
            "envelope_counts": {"cold-setup": 55, "control-v2": 8, "native-bootstrap": 6, "rro": 270},
            "envelope_only_rows": 331, "semantic_v2_serials": [1, 8, 9, 10, 13, 23, 24, 31],
        },
        "full_owner": "ce7fe3dc3996ffb359b8cd4628f77d58efb755238f225b347f05c879d8fb3740",
        "lineage": {
            "boot_linked_to_discovery": True, "checked_v2_sequences_strictly_increasing_after_discovery": True,
            "discover_nonce_equals_bind_nonce": True, "nonce_linked_to_bind": True,
        },
        "mailbox": {
            "api": 0, "authorizes_reclaim_or_restart": False, "caps": 39,
            "cpu_packet_span": [1124073472, 1124073552], "function": 0,
            "gate_a3": 1124073472, "gate_a4": 80, "gate_pc": 2214870802,
            "host_packet_span": [2197815296, 2197815376], "incoming_flags": 1,
            "mailbox_base": 515948544, "outgoing_flags": 7, "packet_bytes": 80, "plan_bytes": 256,
            "reply_magic": 844255566, "request_magic": 843272526, "serial": 9, "status": 0, "version": 2,
            "wire_sha256": "fef062c77a8b40dfd78c51b2546fe6103c6c7feaadf7caf65c9a5634948558f5",
        },
        "mutations": ["wrong-physical-base", "wrong-destination", "unknown-bus-load", "missing-retired-register", "wrong-flags"],
        "ownership_graph": {
            "edge_platform_retirement": {edge: "unproven" for edge in RETIRE_EDGES + (
                "cpu_admission", "host_irq_join", "irq_publication", "mac_ingress", "worker_park")},
            "pending_tx_owner": "retain", "platform_retirement_proven": False, "reclaimable_proven": False,
            "sources": [f"s{i}" for i in range(1, 9)], "verification": "named_receipt_consistency_only",
            "worker_probe": {"epoch": 1, "first_drain_read": "INGRESS", "first_drain_value": 0,
                             "parked_predicate": 1, "reclaimable_predicate": 0},
        },
        "scope": "Same-owner mailbox/STOP capture and separately pinned host, PPE and radio observations. No independent engine drain was seen.",
        "stop_prefix": "56f0e77eb1536354ea2f61d43ed896298e406136fae9ab0ee626a4623a6debfe",
    }
