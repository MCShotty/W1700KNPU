"""Read-only audit of the W1700K November Linux Ethernet QDMA owner candidate."""
from __future__ import annotations

import argparse
from dataclasses import dataclass, fields
import hashlib
import json
from pathlib import Path

from qdma_patch import BASES, CheckError, check_postimage, require


SOURCES = {
    "s1": "research/checkpoints/2026-12-05-npu-buffer-ownership/INTERFACES.md",
    "s2": "research/checkpoints/2026-11-18-npu-qdma-owner/REPORT.md",
    "s3": "research/checkpoints/2026-11-18-npu-qdma-owner/airoha-qdma-owner.patch",
    "s4": "research/checkpoints/2026-11-18-npu-qdma-owner/EVIDENCE.json",
    "s5": "research/checkpoints/2026-12-05-npu-ingress-workers/OWNERS.json",
    "s6": "research/checkpoints/2026-12-05-npu-rx-startup-integration/STOP_OWNER.json",
}
PATCH_PIN = "af37a9452873d9e3f03a63c8e8854b4dbc3bab3e4fddd7d3c5d57dd6030755bf"
TX7 = "3b28d3f2e7886e6e6bf1d74efb83b80958ab255d244d1f5be150a9d940f4882b"
OWNER = "ce7fe3dc3996ffb359b8cd4628f77d58efb755238f225b347f05c879d8fb3740"
WIRE = "fef062c77a8b40dfd78c51b2546fe6103c6c7feaadf7caf65c9a5634948558f5"
CONTRACTS = """
    bounded_host_idle_before_forced_cleanup close_keeps_packet_data_and_disarms_bql
    exclusive_skb_header_at_map hardware_forwarding_has_own_base
    migration_joins_old_tx_before_bql_reset no_zero_register_as_idle
    parked_engine_cannot_restart_or_accept_tx probe_owns_before_reset
    probe_unwinds_with_owner publish_before_queue_access published_port_pages_owned
    remove_parks_before_unregister
""".split()
CONTROLS = """
    release-published-engine bypass-owner-guard publish-before-mark allow-unknown-readback
    forced-cleanup-after-timeout release-published-rx-pages stale-bql-owner
""".split()
EDGES = """
    adapter_retire copy_retire cpu_admission host_irq_join irq_publication mac_ingress
    ppe_tunnel_retire qdma_retire wfdma_retire worker_park
""".split()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_artifacts(repo: Path) -> dict[str, bytes]:
    return {sid: (repo / rel).read_bytes() for sid, rel in SOURCES.items()}


def receipt(sid: str, raw: bytes) -> dict:
    def unique(pairs):
        doc = {}
        for key, value in pairs:
            require(key not in doc, f"{sid}: duplicate JSON key {key!r}")
            doc[key] = value
        return doc

    def non_json(value):
        raise CheckError(f"{sid}: not a JSON value: {value}")

    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=non_json)
    except (UnicodeError, json.JSONDecodeError) as err:
        raise CheckError(f"{sid}: invalid JSON: {err}") from err
    require(type(doc) is dict, f"{sid}: expected JSON object")
    return doc


def _same(value, expected):
    if type(value) is not type(expected):
        return False
    if type(expected) is dict:
        return value.keys() == expected.keys() and all(_same(value[k], expected[k]) for k in expected)
    if type(expected) is list:
        return len(value) == len(expected) and all(_same(a, b) for a, b in zip(value, expected))
    return value == expected


def expect(doc, label, **values):
    require(type(doc) is dict, f"{label}: expected an object")
    for key, expected in values.items():
        require(key in doc and _same(doc[key], expected), f"{label}/{key}: unexpected or missing value")


def november(doc: dict) -> dict:
    expect(doc, "s4:", schema="w1700k-qdma-owner-v1", patch_sha256=PATCH_PIN,
           board_run=False, fit_built=False, full_module_built=False, physical_retirement_proven=False,
           source_contracts=CONTRACTS,
           original={"airoha_eth.c": "6979a3f1f7b283f67d1b3616597f53b946c1a4058e0ab40017b2ab45167c605e",
                     "airoha_eth.h": "7f98889723402a832bba31420a892fd7275b6f0ef130df9358815f8de514bc39"},
           patched={"airoha_eth.c": "8da5b66c7872233f676a4f0cfabf38180c024cc9863cc3ce0b043debe4f2f76a",
                    "airoha_eth.h": "f341c3c165d83f58b509f82294ea2b3561fefdeac31113851e02b3975f9bf3b8"})
    native = doc.get("native")
    expect(native, "s4:/native", cases=11, controls=CONTROLS,
           extracted_sha256="07b8e50951e5942988c37009b1e32a0e6a9d7f658345f19040e72cd626fec0f4")
    cross = doc.get("cross_compile")
    expect(cross, "s4:/cross_compile",
           compiler_sha256="7f770a9b898c9c2ffce1bea614e10a520d0ee55f2dfcc3b6d9a35d9da76e06d4")
    obj = cross.get("relocatable_aggregate")
    expect(obj, "s4:/cross_compile/relocatable_aggregate",
           sha256="ff5dc4d0defe79b06b69cbeb148c82d4e19fcf893c34b8d3939e9f074b6e65c5",
           resolved="airoha_ppe_prepare_dma airoha_ppe_debugfs_init airoha_dev_xmit "
                    "airoha_qdma_release_owner airoha_remove airoha_probe".split())
    return {"scope": "recorded offline results, not replayed here", "native_cases": native["cases"],
            "negative_controls": native["controls"], "source_contracts": doc["source_contracts"],
            "relocatable_sha256": obj["sha256"], "board_run": doc["board_run"],
            "full_module_built": doc["full_module_built"], "fit_built": doc["fit_built"]}


def ingress_boundary(workers: dict, stop: dict) -> dict:
    expect(workers, "s5:", full_owner=OWNER)
    graph = workers.get("ownership_graph")
    expect(graph, "s5:/ownership_graph", edge_platform_retirement=dict.fromkeys(EDGES, "unproven"),
           pending_tx_owner="retain", platform_retirement_proven=False, reclaimable_proven=False,
           verification="named_receipt_consistency_only",
           worker_probe={"epoch": 1, "first_drain_read": "INGRESS", "first_drain_value": 0,
                         "parked_predicate": 1, "reclaimable_predicate": 0})
    mailbox = workers.get("mailbox")
    expect(mailbox, "s5:/mailbox", serial=9, wire_sha256=WIRE, outgoing_flags=7, status=0,
           authorizes_reclaim_or_restart=False)
    controls = workers.get("control_checks")
    require(type(controls) is dict and set(controls) == {"1", "8", "9", "10", "13", "23", "24", "31"},
            "s5:/control_checks: unexpected serials")
    for serial, row in controls.items():
        expect(row, f"s5:/control_checks/{serial}", reclaimable_by_words=False)
    expect(controls["9"], "s5:/control_checks/9", epoch_argument=1,
           effect="idempotent-stop-already-closed", closed_active_zero_at_both_samples=True,
           drain_fields_reached_by_model=[], workers_parked_by_words=False)
    expect(controls["10"], "s5:/control_checks/10", epoch_argument=1, effect="snapshot-only",
           workers_parked_by_words=True, drain_fields_reached_by_model=["INGRESS"],
           compatible_worker_park_progress_not_attributed_to_control=[])

    cold = dict(armed=0, drained=[0] * 5, fault=0, parked=[0] * 8, prepared=0,
                ready=[0] * 8, released=0, request=1)
    expect(stop, "s6:", schema="selected-tx7-early-stop/v1", code=TX7,
           full_owner=workers["full_owner"], wire=mailbox["wire_sha256"], hardware=False,
           observer_guest_writes=False, matched=10, stopped_before=11,
           observed_state_before_stop=cold, observed_state_after_stop=cold,
           limit="Normal selected cold owner, already stopped at epoch 1. Traces cover named native "
                 "control functions; not physical bus-wide exclusion or a running-owner retirement test.")
    rows = stop.get("rows")
    require(type(rows) is list and len(rows) == stop["matched"] and
            all(type(row) is dict and type(row.get("serial")) is int for row in rows),
            "s6:/rows: expected the matched serial-bearing rows")
    by_serial = {row["serial"]: row for row in rows}
    require(list(by_serial) == list(range(1, 11)) and len(by_serial) == len(rows),
            "s6:/rows: unexpected order or duplicate serial")
    expect(by_serial.get(mailbox["serial"]), "s6:/rows[serial=9]", sequence=3,
           reply_flags=mailbox["outgoing_flags"], status=mailbox["status"])
    expect(by_serial.get(10), "s6:/rows[serial=10]", epoch=1, operation=3, sequence=4, status=0,
           reply_flags=7, armed=0, parked=255, ready=0, drain=0, released=0)
    traces = stop.get("traces")
    require(type(traces) is dict and type(traces.get("10")) is dict, "s6:/traces/10: missing snapshot trace")
    expect(traces["10"].get("hits"), "s6:/traces/10/hits", call_stop=0, inline_close_store=0,
           npu_admission_close=0, npu_admission_control=1, npu_admission_retire_irq=0, npu_barrier_record_drain=0)
    return {"full_owner": stop["full_owner"], "selected_tx7_code": stop["code"], "wire": stop["wire"],
            "stop": controls["9"]["effect"], "snapshot_parked_mask": by_serial[10]["parked"],
            "snapshot_drain_mask": by_serial[10]["drain"], "platform_edges": graph["edge_platform_retirement"],
            "basis": ["s1:L7", "s5:L12-L22", "s5:L76-L84", "s5:L105-L138", "s5:L147-L182",
                      "s6:L2-L75", "s6:L154-L181", "s6:L277-L285", "s6:L1616"]}


@dataclass(frozen=True)
class HostReadback:
    """Only the five relevant symbolic REG_QDMA_GLOBAL_CFG bits, not a device sample."""
    tx_en: bool
    rx_en: bool
    tx_busy: bool
    rx_busy: bool
    tx_wb_done: bool

    def __post_init__(self):
        require(all(type(getattr(self, f.name)) is bool for f in fields(self)),
                "host readback must contain explicit boolean bits")


def host_poll_branch(sample: HostReadback | None, *, bound_reached: bool) -> str:
    """Interpret only a last-user, admitted W1700K stop after HOST_EN clear.

    A satisfying final sample still succeeds. An absent sample is not a
    documented timeout. This function neither waits nor performs cleanup.
    """
    require(type(bound_reached) is bool, "bound_reached must be boolean")
    if sample is None:
        return "no-readback-evidence"
    require(type(sample) is HostReadback, "expected a symbolic HostReadback")
    if sample.tx_wb_done and not (sample.tx_busy or sample.rx_busy or sample.tx_en or sample.rx_en):
        return "scoped-host-tx-cleanup-only"
    return "park-and-retain-this-qdma" if bound_reached else "poll-not-satisfied"


# (transition, interpretation, checked s3 fragments, separately reported evidence).
# The full probe call graph and the cleanup call after the TX iteration guard
# are not present in the diff. The report and receipt supply those links.
ROUTES = (
    ("reserve-before-hardware", "W1700K probe reserves the front-end slot, device and module first; direct DMA only, no separate device coherent pool.",
     "probe-reserve owner-guard backing-alloc", "s2:L18-L20 s4:L69-L71"),
    ("probe-publish-host-rx", "REG_RX_RING_BASE publishes host RX descriptors with owning entries; RX pool/pages have their own lifetime.",
     "backing-alloc mark-before-write rx-alloc rx-base cleanup-rx", "s2:L9-L14 s4:L72-L73"),
    ("probe-publish-host-tx", "REG_TX_RING_BASE publishes host TX descriptors with owning entries; outstanding streaming mappings are separate.",
     "backing-alloc mark-before-write tx-alloc tx-base enqueue-owner", "s2:L9-L14 s4:L72"),
    ("probe-publish-tx-completion-ring", "REG_TX_IRQ_BASE publishes the coherent TX completion ring, not a forwarding base or an IRQ join.",
     "backing-alloc mark-before-write tx-irq-alloc tx-irq-base", "s2:L9-L14 s4:L72"),
    ("probe-publish-forwarding-storage", "REG_FWD_BUF_BASE publishes forwarding payload storage: W1700K DTS reserved space (reported) or an owned dynamic table. It is already exposed if the later descriptor allocation fails.",
     "backing-alloc mark-before-write fwd-payload fwd-desc", "s2:L9-L14 s4:L66 s4:L70-L72"),
    ("probe-publish-forwarding-descriptors", "REG_FWD_DSCP_BASE is the distinct forwarding descriptor table; host idle does not retire it.",
     "backing-alloc mark-before-write fwd-desc", "s2:L3-L14 s2:L21-L25 s4:L66"),
    ("open-or-select-target", "Initial selection/open checks admission; host start sets TX/RX enable and takes a user. Probe publication is not contingent on the first open.",
     "probe-reserve initial-target admit open-admit host-masks start open-tx", "s2:L9-L11 s2:L26-L29 s4:L69"),
    ("ordinary-tx", "TX admits under RCU, takes an exclusive skb header on the checked path and records the BQL owner. Ordinary TX completion handles the indicated entry only; it cannot report BQL to a detached owner.",
     "xmit-admit exclusive-header enqueue-owner completion-mapping completion-bql wake-guard", "s2:L30-L33 s4:L64-L65"),
    ("netdev-close", "Mark the netdev quiescing and disable its TX queues, scrub only that netdev's metadata across both engines, then reset BQL. This doesn't unmap outstanding payloads. A non-last user does not stop the shared engine.",
     "close-bql metadata-only wake-guard last-user-poll", "s2:L26-L33 s4:L63-L64"),
    ("migrate-running-port", "Check the destination, disable that netdev TX, start target and switch its RCU pointer, join old readers, disarm old BQL before reset, wake TX, then put the old QDMA user. It is not a drain; rollback also uses guarded selection.",
     "migration-target migration-join metadata-only qos-lan qos-wan qos-rollback last-user-poll", "s2:L28-L33 s4:L67-L69"),
    ("last-user-disable-and-poll", "If admitted after the last user drops, clear host TX/RX enable and poll GLOBAL_CFG (1 ms sleep, nominal 50 ms bound). A shared or already blocked/detaching engine does not reach this poll.",
     "admit host-masks last-user-poll host-idle", "s2:L3-L6 s2:L26-L29 s4:L63 s4:L68"),
    ("host-idle-observation", "No TX/RX enable or busy bits and initialized TX writeback bit set: only the driver's scoped host TX cleanup path. Zero, busy or still-enabled is not a passing observation.",
     "host-masks host-idle last-user-poll host-tx-cleanup-entry", "s2:L3-L6 s2:L21-L28 s4:L63 s4:L68"),
    ("timeout-quarantine", "Terminal poll failure parks this engine and returns before forced TX cleanup. The other engine is not parked by this branch. Future open/TX and migration onto the parked engine are rejected.",
     "last-user-poll admit open-admit xmit-admit migration-target park-join", "s2:L26-L29 s4:L40-L48 s4:L69"),
    ("cpu-and-irq-join", "Park blocks software admission, disables started NAPI, clears host enable and reads back if exposed (value not used), masks each registered bank and synchronizes its IRQ. These are shutdown actions, not a device drain.",
     "irq-requested irq-requested-field irq-gate napi-start napi-disable-tx napi-disable-rx park-join", "s2:L21-L25"),
    ("remove-or-late-probe-unwind", "Global detach under RTNL/flow-offload locks and an RCU join, then park both QDMAs before the port teardown path. Earlier partial setup can reach per-engine cleanup; even never-opened engines can already be exposed.",
     "late-probe-error probe-cleanup remove-stop remove-cleanup full-detach cleanup-rx park-join", "s2:L9-L11 s2:L21-L25 s4:L70-L74"),
    ("retain-exposed", "Cleanup removes NAPI and disables exposed RX direct recycling, but does not destroy the pools or force TX cleanup of the exposed engine. Keep its DMA tables, entries and pending mappings; the owner action retains the front-end, device and module if any engine is exposed.",
     "cleanup-rx cleanup-tx release-owner", "s2:L21-L25 s2:L35-L39 s4:L41 s4:L46"),
    ("unwind-unexposed", "An unexposed sibling can unwind its allocations. Only if neither engine was exposed may the owner action release the board slot, device and module references.",
     "cleanup-rx cleanup-tx free-unexposed release-owner", "s2:L21-L25 s2:L35-L39 s4:L70"),
)


def check_notes(blobs):
    # Check the prose evidence for links not independently visible in the hunks.
    notes = (
        ("s1", 3, 3, f"production-selected TX7 CODE `{TX7}`"),
        ("s1", 7, 7, "Stop, configuration, source return and reclaimable physical engine retirement are different claims."),
        ("s2", 9, 11, "The driver publishes RX descriptors, TX descriptors, the TX interrupt ring, and two forwarding bases during probe. A later probe failure can therefore precede the first netdev open and still follow publication."),
        ("s2", 12, 14, "The current W1700K DTS reserves the forwarding payload areas; the driver can otherwise allocate them dynamically."),
        ("s2", 21, 25, "The patch masks and joins registered IRQs and detaches NAPI; no full-resource release is authorized by the host idle bits."),
        ("s2", 26, 29, "Ordinary last-user close still admits scoped TX cleanup if enable and busy bits are clear and the initialized writeback bit is present."),
        ("s2", 35, 39, "There is no post-exposure reclamation path in this candidate"),
        ("s2", 43, 50, "not concurrency, timing, network, or board results"),
    )
    prose = {sid: blobs[sid].decode("utf-8").splitlines() for sid in ("s1", "s2")}
    for sid, lo, hi, fragment in notes:
        line_text = " ".join(" ".join(prose[sid][lo - 1:hi]).split())
        require(fragment in line_text, f"{sid}:L{lo}-L{hi}: report anchor changed")


def verify_artifacts(blobs: dict[str, bytes]) -> dict:
    require(set(blobs) == set(SOURCES), "expected exactly s1 through s6")
    digests = {sid: sha(blobs[sid]) for sid in SOURCES}
    require(digests["s3"] == PATCH_PIN, "s3: SHA-256 does not match the trusted November patch pin")
    check_notes(blobs)
    nov = november(receipt("s4", blobs["s4"]))
    spans = check_postimage(blobs["s3"].decode("utf-8"))
    npu = ingress_boundary(receipt("s5", blobs["s5"]), receipt("s6", blobs["s6"]))
    routes = [{"transition": key, "meaning": meaning,
               "visible_patch": {name: spans[name] for name in fragments.split()},
               "report_or_receipt": cited.split()} for key, meaning, fragments, cited in ROUTES]
    return {"check": "offline W1700K QDMA patch and receipt consistency",
            "artifacts": {sid: {"path": SOURCES[sid], "sha256": digests[sid]} for sid in SOURCES},
            "publication_registers": list(BASES), "transitions": routes,
            "november_receipt": nov, "npu_receipt_boundary": npu,
            "physical_retirement_proven": False, "reclaimable_proven": False,
            "npu_ingress_end": "unproven", "pending_tx_owner": "retain", "clear_pending_backing": False}


def verify_checkout(repo: Path) -> dict:
    return verify_artifacts(read_artifacts(repo))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd(), help="checkout root (default: cwd)")
    args = parser.parse_args(argv)
    try:
        result = verify_checkout(args.repo)
    except (OSError, UnicodeError, CheckError) as err:
        parser.exit(1, f"QDMA audit failed: {err}\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
