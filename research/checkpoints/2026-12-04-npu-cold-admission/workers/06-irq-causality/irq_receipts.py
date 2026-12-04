#!/usr/bin/env python3
"""Audit selected slices of the original s4/s5/s6 JSON, without replaying them."""
import argparse
from copy import deepcopy
import json
import sys

from irq_join import RESOURCE, RX, STATUS, check_join, digest, disabled_mask, load_json, w1c_after

LANES = tuple(RX)
ENABLED = [RX[lane][1] for lane in LANES]
BIT0, BIT1 = ENABLED
VIRQS = [70, 71]  # selected joint guest only (s5)
ALTERNATE = [701, 449]  # route fixture only (s4)
HANDLER = 285276432
COOKIES = [1073757672, 1073757800]
NAPI1 = 1073754144
PRODUCER = 0x30D0B8  # Linux TX provider byte offset (s5), not an RX writer mapping


def registrations(virqs):
    return [[line, HANDLER, cookie] for line, cookie in zip(virqs, COOKIES)]


def expect(got, wanted, where):
    # JSON equality including types (True is not the register value 1).
    if json.dumps(got, sort_keys=True) != json.dumps(wanted, sort_keys=True):
        raise ValueError(f"{where}: expected {wanted!r}, got {got!r}")


def fields(obj, where, **wanted):
    for key, value in wanted.items():
        expect(obj[key], value, f"{where}.{key}")


def audit_route(doc):
    fields(doc, "s4", physical=False, drain=False, wire_delivery_observed=False)
    expect(len(doc["rx"]), len(LANES), "s4.rx lane count")
    translations = {}
    for i, lane in enumerate(LANES):
        spi, intid, tg = 118 + i, 150 + i, 4
        expect(doc["rx"][i], dict(alternate_virq=ALTERNATE[i], gic_intid=intid,
                                  regmap_bit=16+i, retail_dt_index=i, rx=i,
                                  selected_dt_index=9+i, spi=spi, trigger=tg), f"s4.rx.{lane}")
        translations[lane] = {}
        for side, index in (("retail", i), ("selected", 9+i)):
            entry = doc[side]["entries"][index]
            fields(entry, f"s4.{side}.entries[{index}]", cells=[0, spi, tg], hwirq=intid,
                   trigger=tg, rc=0, outputs_unchanged=False)
            translations[lane][side] = entry
    fields(doc["provider"], "s4.provider", indices=list(range(9, 15)),
           registrations=registrations(ALTERNATE))
    native = doc["retail_driver"]
    page = STATUS & ~0xfff  # s4 retail driver writes are page-relative, not regmap offsets.
    writes = [[RX[lane][0] - page, RX[lane][1]] for lane in LANES]
    writes += [[STATUS - page, RX[lane][1]] for lane in LANES]
    fields(native, "s4.retail_driver", callbacks_installed=False, physical_delivery=False,
           physical_resource=RESOURCE, register_writes=writes,
           registered=[[ALTERNATE[i], off, f"rxdone{i}"] for i, off in enumerate((0x70, 0x20))],
           scope="stock probe through six IRQs; linked hostadpt registration slice and two scheduled callback-free handlers")
    return {"scope": "scheduled-native-route", "path": "stock-native-scheduled-no-callback",
            "delivery": "not-established", "latch_observation": "unavailable: writes only, no status transition logged",
            "evidence": deepcopy({"rx": doc["rx"], "provider": doc["provider"],
                                  "translations": translations, "retail_driver": native})}


def stop_trace(masks, status, *, split_ack):
    """Compute expected s5 stop log; held0 logs the stop W1C in the window."""
    events = [["cpu-mask", v] for v in VIRQS]
    window_acks = []
    for lane, before in zip(LANES, masks):
        offset, bit = RX[lane]
        after = disabled_mask(before, lane)
        events += [["mask", offset, before, after], ["read", offset, after], ["read", STATUS, status]]
        if status & bit:
            remaining = w1c_after(status, lane)
            if split_ack:
                window_acks.append(["stop-ack", bit])
            else:
                events.append(["w1c", STATUS, bit, status, remaining])
            status = remaining
    return events, window_acks, status


def _latch(capture, lane, after, **extra):
    # A modeled status snapshot supplies no owner, generation, width or writer link.
    return dict(capture=capture, source=lane, origin="modeled", offset=STATUS, after=after, **extra)


def audit_mode(name, mode):
    where = f"s5.modes.{name}"
    capture = f"s5:/modes/{name}"
    fields(mode, where, first_status=340)
    hold, joint = mode["hold"], mode["joint"]
    fields(hold, where+".hold", irq_before=ENABLED, irq_after=[0, 0], admission=-108,
           producer=1, consumer=0, token=8192, retained=True, journal_unchanged=True,
           txfree=False, physical=False, parked=255, ready=0, released=0, drained=0, armed=0,
           host_services=[])
    for key in ("descriptor", "payload"):
        expect(digest(hold[key]), True, f"{where}.hold.{key} is a digest")
    fields(mode["second_status"], where+".second_status", wire=341, generation=1,
           parked=255, ready=0, released=0, drained=0, armed=0)
    fields(joint, where+".joint", registered=registrations(VIRQS), retained=True, physical=False)
    joins = [event for line, pc in ((70, 318774336), (71, 318774336), (None, 318774368))
             for event in (["call", line, pc], ["return", line])]
    expect(joint["joins"], joins, where+".joint.joins")

    grace = ["grace"]
    window, cut = None, None
    if name == "held0":
        events, acks, late = stop_trace(ENABLED, BIT0, split_ack=True)
        cut = 0x50
        window = [["irq-cut", 70, cut], *acks, ["wait", 70], ["irq-return", 70],
                  ["joined", 70], ["joined", 71], grace]
        path = "native-RX0-entered-prelock-stop-acked-no-NAPI"
        ack_actor = "stop-path"
        latches = {"pending-RX0": _latch(capture, "RX0", BIT0)}
    elif name == "held1":
        offset, bit = RX["RX1"]
        events, _, late = stop_trace([BIT0, 0], 0, split_ack=True)
        cut = 0x19c
        window = [["irq-read", STATUS, bit], ["irq-mask", bit], ["irq-read", offset, 0],
                  ["irq-ack", bit], ["native-napi-prep", NAPI1], ["enqueue-napi", NAPI1],
                  ["irq-cut", 71, cut], ["joined", 70], ["wait", 71], ["irq-return", 71],
                  ["joined", 71], grace]
        path = "native-RX1-acked-and-enqueued-NAPI-before-stop"
        ack_actor = "scheduled-handler"
        latches = {"pending-RX1": _latch(capture, "RX1", bit)}
    elif name == "irq":
        events, _, cleared = stop_trace(ENABLED, BIT0 | BIT1, split_ack=False)
        # Compare the logged modeled reassertion. This code does not raise any interrupt.
        events.append(["injected-reassertion", STATUS, BIT0])
        late = BIT0
        path = "disabled-stop-acked-pending-no-handler-window"
        ack_actor = "stop-path"
        latches = {"pending-RX0": _latch(capture, "RX0", BIT0 | BIT1),
                   "pending-RX1": _latch(capture, "RX1", BIT1),
                   "modeled-reassertion-RX0": _latch(capture, "RX0", late, before=cleared)}
    else:
        raise ValueError(f"unknown s5 path {name!r}")
    expect(hold["irq_events"], events, where+".hold.irq_events")
    expect(hold["late_status"], late, where+".hold.late_status")
    expect(joint["window"], window, where+".joint.window")
    if cut is None:
        expect(joint["frames"], None, where+".joint.frames")
    else:
        fields(joint["frames"], where+".joint.frames", cut=cut, disjoint=True)
    return {"path": path, "handler_executed": cut is not None,
            "handler_dispatch": "scheduled" if cut is not None else None, "ack_actor": ack_actor,
            "post_stop_io_admit": hold["admission"], "delivery": "not-established",
            "protection": "receipt records retained token, unchanged journal, no TXFREE or drain",
            "candidates": {k: check_join({"latch": v}) for k, v in latches.items()},
            "evidence": deepcopy(mode)}


def audit_doorbell(record):
    active, stopped = record["active"], record["stopped"]
    writers = {}
    for name, path in (("active", active), ("stopped", stopped)):
        is_stopped = name == "stopped"
        where = f"s5.first_doorbell.{name}"
        fields(path, where, before_producer=0, producer=0 if is_stopped else 1, consumer=0,
               provider_writes=[] if is_stopped else [[PRODUCER, 1]], stopped=is_stopped,
               admission=-108 if is_stopped else None, physical=False, retired=False,
               cut=0x214, frames=1, wire=339)
        fields(path, where, bar_writes=[["stop", a, 4, 337641472] for a in (537739784, 537756168)]
               if is_stopped else [])
        fields(path["owner"], where+".owner", token=8192, head=1, queued=1, tail=0)
        for key in ("descriptor", "payload"):
            expect(digest(path["owner"][key]), True, f"{where}.owner.{key} is a digest")
        # Equal data in sibling histories is not shared event identity.
        writer = dict(capture=f"s5:/first_doorbell/{name}", origin="modeled", committed=not is_stopped)
        if not is_stopped:
            writer.update(address_space="selected provider regmap byte offset",
                          address=path["provider_writes"][0][0], value=path["provider_writes"][0][1])
        writers[name] = check_join({"writer": writer})
    for key in ("owner", "body", "stack", "tail", "calls"):
        expect(active[key], stopped[key], f"s5.first_doorbell sibling preservation: {key}")
    return {"path": "sibling TX producer comparison, not RX source attribution",
            "candidates": writers, "evidence": deepcopy(record)}


def audit_joint(doc):
    fields(doc, "s5", irqs=VIRQS, device_irq=False, drain=False, guest_hardware_timing=False,
           current_radio_ready=False)
    modes = {k: audit_mode(k, doc["modes"][k]) for k in ("held0", "held1", "irq")}
    doorbell = audit_doorbell(doc["first_doorbell"])
    writer = doorbell["candidates"]["active"]["evidence"]["writer"]
    latch = modes["irq"]["candidates"]["modeled-reassertion-RX0"]["evidence"]["latch"]
    return {"scope": "scheduled-guest-and-modeled-registers", "modes": modes,
            "first_doorbell": doorbell,
            "cross_child_check": check_join({"writer": writer, "latch": latch})}


def audit_primary(doc):
    fields(doc, "s6", physical=False, installable=False)
    ev = doc["evidence"]
    fields(ev, "s6.evidence", scope="static instruction and continuation preservation in identified loader windows")
    views, sites = [], 0
    for i, view in enumerate(ev["views"]):
        for j, route in enumerate(view["producer_routes"]):
            store = route.get("store") or {}
            if store.get("pc") == "0x8400f60c":
                fields(store, f"s6.evidence.views[{i}].producer_routes[{j}].store",
                       op="c.sw", base_register=15, register=14, offset=56, size=2, width_bytes=4, word="0xdf98")
                sites += 1
        views.append({"path": f"/evidence/views/{i}", "record": {k: view[k] for k in (
            "name", "code_sha256", "owner", "producer_routes", "retained_selected_producer_sites") if k in view}})
    expect(sites > 0, True, "s6 retained native producer site present")
    return {"scope": "static-inspection", "path": "static producer routes; encoded operands, no effective device write",
            "producer_sites_checked": sites,
            "candidate": check_join({"writer": {"origin": "static"}}),
            "evidence": deepcopy({"scope": ev["scope"], "limits": ev["limits"], "views": views})}


RECEIPTS = {"route": ("s4", "IRQ_ROUTE.json", audit_route),
            "joint": ("s5", "JOINT.json", audit_joint),
            "primary": ("s6", "PRIMARY_ORDER.json", audit_primary)}


def audit_receipts(*, route=None, joint=None, primary=None):
    inputs = {"route": route, "joint": joint, "primary": primary}
    checks, missing = {}, []
    for name, (source_id, _, function) in RECEIPTS.items():
        doc = inputs[name]
        if doc is None:
            missing.append(source_id)
        else:
            checks[source_id] = function(doc)
    return {"receipt_checks": checks, "unsupplied_receipts": missing,
            "device_edge_established": False, "physical_delivery": "not-established"}


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    for name, (source_id, filename, _) in RECEIPTS.items():
        cli.add_argument(f"--{name}", help=f"{source_id} {filename}")
    args = cli.parse_args(argv)
    docs, checksums = {}, {}
    try:
        for name, path in vars(args).items():
            if path is not None:
                doc, sha = load_json(path)
                if not isinstance(doc, dict):
                    raise ValueError(f"--{name} must supply a JSON object")
                docs[name], checksums[RECEIPTS[name][0]] = doc, sha
        report = audit_receipts(**docs)
        report["input_sha256"] = checksums
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
        print(f"receipt invalid or outside this audit profile: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
