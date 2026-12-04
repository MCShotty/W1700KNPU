"""Observe both loader-published views at the actual s7 offline reset boundary.

Use the checked s7 boot sequence without replacing RX helpers, making a direct
RX entry, seeding its counters, or advancing the gate. Section/symbol binding
comes from local paired receipts (see README), not from a guessed RX PC.
"""
import argparse
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace

from rx_cpu import HERE, LEAF, Recorder, edge, load_pair
from rx_replay import BASE, replay, require, reset_verdict

ROOT = HERE.parents[2]                     # place alongside the project checkpoints
COLD = HERE.with_name('2026-12-04-npu-cold-admission')
OBSERVER = COLD / 'workers/09-cold-observer'  # s7
SCHEMA = 'rx-startup-reset/v1'
SCOPE = 'checked-loader-published/raw-reset/observed-no-release'
MARKER = 'RX_STARTUP_RESET '
GATE_CALL, GATE, AFTER_GATE = 0x8400e37a, 0x84047000, 0x8400e37e


def observe(boot, rb, co, pair, view, parent, prior, expected):
    from unicorn import UC_HOOK_CODE
    from unicorn import riscv_const as rv
    import test_native_wifi_boot as wifi

    image = parent.image
    require(image.CODE == BASE, 'unexpected checked boot layout')
    peer = prior.raw.composition
    plan, ident = view.data[0x6300:0x6330], view.data[0x63a0:0x63a8]
    require(len(plan) == 0x30 and len(ident) == 8, 'missing published reset inputs', 'absent')
    request, size = struct.unpack_from('<II', plan, 40)
    require(size == 256 and request != peer.native.REQUEST and any(ident) and
            view.data[0x6380:0x6394] == bytes(20), 'not a provisioned clean reset view')
    h, paths = rb.observers(ROOT, parent, prior, request)
    poll = h.rv.symbols['npu_barrier_poll']
    manifest = json.loads((parent.i['RAW'] / 'manifest.json').read_bytes())
    g = edge(view.code, GATE_CALL)
    require((g.start, g.link, g.target) == (GATE_CALL, AFTER_GATE, GATE), 'selected gate JAL changed')
    sites = boot.gate_sites(manifest, pair.anchor.code, view.code, image.CODE, lambda *args: None)
    pre = co.initial_copy(h.cpu, image, SimpleNamespace(code=view.code, data=view.data))
    vm = h.cpu
    cuts = {}

    def finish():
        # Same observer split and park checks as s7: no new guest-state assignments.
        at = h.run(h.cpu.reg_read(rv.UC_RISCV_REG_PC), [pair.tables])
        require(at == h.cpu.reg_read(rv.UC_RISCV_REG_PC) == pair.tables and
                h.l2_writes*4 == wifi.L2_BYTES and
                bytes(h.cpu.mem_read(wifi.L2, wifi.L2_BYTES)) == bytes(wifi.L2_BYTES),
                'incomplete original L2-clear window')
        h.l2_clear_active = False
        gate, wait = h.raw_cold_ring_gate
        require(gate == GATE and h.run(at, [gate]) == gate, 'changed selected gate route')
        footprint = wifi.footprints(h)
        offsets = (0xa0, 0xa4, 0xb0, 0xb4, 0x180, 0x190)

        def ring_words():
            return [h.get32(0x1ec0d000+k) for k in offsets]

        before = ring_words()
        require(h.run(gate, [wait]) == wait and h.get32(prior.STATE+20) == 1 and
                h.get32(prior.STATE+52) == 0 and
                h.get32(image.SRAM+0x4708) == h.get32(image.SRAM+0x472c) == 0 and
                h.cpu.reg_read(rv.UC_RISCV_REG_MSTATUS) & 8 and before == ring_words(),
                'coordinator or host ring view did not stay parked')
        h.contexts[0] = h.cpu.context_save()
        cuts.update(tables_pc=at, gate_pc=gate, wait_pc=wait, ring_words=before)
        return dict(footprint, host_ring_fixture_used=False, startup_ring_registers=before)

    h.finish_coordinator = finish
    gates = []

    def gate_sample(cpu, at, n, _):
        if h.hart == 0:
            gates.append([at, cpu.reg_read(rv.UC_RISCV_REG_X1)])
        require(at != AFTER_GATE, 'execution beyond guarded coordinator boundary')

    rec = Recorder(vm, view.route, hart=lambda: h.hart)  # NO reply script
    with boot.hooks(vm) as hook:
        rec.attach(hook)
        for at in (GATE_CALL, GATE, AFTER_GATE):
            hook(UC_HOOK_CODE, gate_sample, begin=at, end=at)
        events, coordinator, hart3, closed = boot.native_boot(h, paths, prior, peer, plan, ident, sites, poll)

    require(events == expected and rb.event_id(events) == rb.EVENT_ID == co.EVENT_PIN,
            'earlier checked boot event chain changed')
    require(gates and [k[0] for k in gates] == [GATE_CALL, GATE] and gates[-1][1] == AFTER_GATE and cuts,
            'no unique bounded gate/park observation', 'absent')
    require(closed and all(s == dict(parked=[1]*8, admission=0) for s in closed),
            'not all sampled harts stayed parked')
    caller = edge(view.code, view.route.site)
    for a, b in ((caller.start, caller.link), (view.route.entry, view.route.end), (GATE_CALL, AFTER_GATE)):
        require(bytes(vm.mem_read(a, b-a)) == view.code[a-BASE:b-BASE], 'observed text span changed')
    h.check_hooks()
    tape = rec.seal()
    tape['binding'] = view.ids
    sample = dict(binding=view.ids, route=tape['route'], entry_boundary=pre, park_boundary=cuts,
                  gates=gates, after_gate_hits=0, closed_samples=closed, native_event_id=rb.EVENT_ID,
                  coordinator=coordinator, hart3_start=hart3['stopped_pc'])
    return sample, tape


def inner(rt, co):
    boot = rt.stage_boot_module(ROOT)
    boot.check_sandbox(ROOT, LEAF)
    import reader_boot as rb

    pair = load_pair(HERE / 'rx-local.json')
    inputs = co.scoped(rb, ROOT, boot.INGRESS, 'ingress_inputs')
    prior = co.scoped(rb, ROOT, boot.DELIVERY, 'boot_candidate')
    _, older, expected = rb.read_reference(ROOT, inputs.parent)
    measured, results, tapes = {}, {}, {}
    for label, view in (('w18', pair.parent), ('startup', pair.startup)):
        measured[label], tape = observe(boot, rb, co, pair, view, inputs.parent, prior, expected)
        results[label] = replay(tape)
        if pair.include_reset_tapes:
            tapes[label] = tape
    out = dict(schema=SCHEMA, scope=SCOPE, physical=False, hardware_release=False,
               physical_data_irq_proven=False, earlier_ingress=older, samples=measured,
               replay={role: r.summary for role, r in results.items()},
               conclusion=reset_verdict(results['w18'], results['startup']))
    if tapes:
        out['tapes'] = tapes
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    args = p.parse_args()
    sys.path.insert(0, str(OBSERVER))
    import cold_observer as co

    rt = co.project_runtime(ROOT)
    if args.inner:
        print(MARKER + json.dumps(inner(rt, co), separators=(',', ':'), sort_keys=True), flush=True)
        return
    out = rt.sandbox_run(ROOT, Path(__file__).resolve(), label='rx-startup-reset', marker=MARKER,
                         schema=SCHEMA, scope=SCOPE,
                         extra_paths=tuple(p.relative_to(ROOT) for p in (HERE, LEAF, COLD, OBSERVER)))
    print(json.dumps(out, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
