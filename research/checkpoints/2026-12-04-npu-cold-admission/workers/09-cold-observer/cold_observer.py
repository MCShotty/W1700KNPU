#!/usr/bin/env python3
"""Trace the real selected cold wrapper/gate during the checked offline reset."""
import argparse
import gc
import json
import os
from pathlib import Path
import struct
import sys
from tempfile import TemporaryDirectory

from cold_pair import bind_cold, bind_primary, canonical, cold_elf, digest, pair, wrapper_bind
from cold_trace import BRIDGE, END, GATE, HELPERS, PUBLIC, START, Trace, need, span, transfer

CK = Path('research/checkpoints')
STAGE = CK / '2026-12-04-npu-stage-consumer'
PRIMARY = CK / '2026-12-04-primary-rx-workers'
COLD = CK / '2026-12-04-npu-cold-admission'
RUNTIME = PRIMARY / 'workers/09-primary-cold-scope/primary_cold_runtime.py'
SCHEMA = 'w17-cold-wrapper-observer/v1'
SCOPE = 'checked-loader-publications/reader-stage-native-reset/passive-offline'
MARKER = 'W17_COLD_WRAPPER_RESULT '
RESET_PC = 0x8400420a
EVENT_PIN = '632537db6d9a9530274626b4f69efdc7593fa16a04cb5cc8c4f72d9598dcba43'


def diagnostic(exc):
    msg = str(exc).splitlines()
    return dict(type=type(exc).__name__, message=msg[0][:200] if msg else '')


class ResetTap:
    """Delegate the actual harness methods; never change their arguments, results or exceptions."""
    def __init__(self, harness, trace, *, plan, identity, boot_plan, plan_cell, session_cell):
        self.h, self.trace = harness, trace
        self.expected = {'adopted_boot_plan': (boot_plan, plan), 'plan': (plan_cell, plan),
                         'session': (session_cell, identity)}
        self.first = dict(status='not-attempted', expected_return_pc=RESET_PC)
        self.last = None

    @property
    def hart(self):
        return self.h.hart

    @hart.setter
    def hart(self, value):
        self.h.hart = value  # The original native_boot drives the harness, not the observer.

    def __getattr__(self, name):
        method = getattr(self.h, name)
        if name in ('reset', 'message', 'finish_coordinator', 'worker', 'on_core0'):
            return lambda *a, **kw: self.invoke(name, method, *a, **kw)
        return method

    def adoption(self):
        rows = {}
        for name, (addr, expected) in self.expected.items():
            # These are the same checked RAM addresses as stage_boot.native_boot, never MMIO.
            n = len(expected)
            value = self.trace.word(addr, n)
            raw = None if value is None else value.to_bytes(n, 'little')
            rows[name] = dict(address=addr, bytes=n, sha256=None if raw is None else digest(raw),
                              expected_sha256=digest(expected), matches=None if raw is None else raw == expected)
        return rows

    def invoke(self, name, method, *args, **kw):
        # Separate emulation calls so context restores cannot masquerade as natural returns.
        label = f'worker({args[0]})' if name == 'worker' and args else name
        self.trace.switch(label, 'next native harness call')
        mark = dict(method=label, phase_ordinal=self.trace.ordinal, returned=False)
        self.last = mark
        first = name == 'reset' and self.first['status'] == 'not-attempted'
        if first:
            self.first.update(status='attempted', before=self.trace.boundary(), returned_pc=None)
        try:
            result = method(*args, **kw)
            mark['returned'] = True
            if first:
                self.first['returned_pc'] = result
            return result
        except Exception as exc:
            mark['raised'] = diagnostic(exc)
            raise
        finally:
            if first:
                adoption = self.adoption()
                proved = (mark['returned'] and self.first['returned_pc'] == RESET_PC
                          and all(r['matches'] is True for r in adoption.values()))
                self.first.update(status='proved' if proved else 'not-proved', call=mark.copy(),
                                  after=self.trace.boundary(), adoption=adoption)
            self.trace.switch('native_boot.other', 'native harness call ended')


def project_runtime(root):
    path = (root / RUNTIME).resolve(strict=True)
    sys.path.insert(0, str(path.parent))
    try:
        import primary_cold_runtime as runtime
    finally:
        sys.path.pop(0)
    need(Path(runtime.__file__).resolve() == path, 'Wrong checkpoint runtime module')
    return runtime


def scoped(rb, root, directory, module):
    obj = rb.scoped(module, root / directory)
    need(Path(obj.__file__).resolve() == root / directory / (module + '.py'), f'Wrong {module} module')
    if hasattr(obj, 'ROOT'):
        need(Path(obj.ROOT).resolve() == root, f'Wrong {module} checkout')
    return obj


def primary_views(root, rb):
    build = scoped(rb, root, PRIMARY, 'primary_build')
    with TemporaryDirectory(dir='/tmp') as td:
        return bind_primary((root / PRIMARY / 'PRIMARY_PAIR.json').read_bytes(),
                            (root / STAGE / 'STAGE_PAIR.json').read_bytes(), build.published(Path(td)))


def cold_views(root, rb, boot, image, baseline, left):
    directory = root / COLD
    if not (directory / 'cold_build.py').is_file():
        return baseline, None
    boot.check_sandbox(root, directory)
    build = scoped(rb, root, COLD, 'cold_build')
    saved_path = directory / 'COLD_PAIR.json'
    saved = saved_path.read_bytes() if saved_path.is_file() else None
    with TemporaryDirectory(dir='/tmp') as td:
        raw = build.build(Path(td))
        new_code, _ = pair(raw[2])
        link = cold_elf(Path(td), new_code, image.CODE)
    with TemporaryDirectory(dir='/tmp') as td:
        published = build.published(Path(td))
        if link is None:
            link = cold_elf(Path(td), new_code, image.CODE)
    return bind_cold(raw_result=raw, published_result=published, saved=saved, baseline=baseline,
                     primary_left=left, base=image.CODE, descriptor=image.DESCRIPTOR_OFFSET,
                     link=link, check_live_data=boot.check_live_data)


def initial_copy(cpu, image, view):
    pre = {}
    for key, addr, limit, raw in (('code', image.CODE, image.CODE_LIMIT, view.code),
                                  ('runtime_data', image.SRAM, 0x8000, view.data)):
        need(0 < len(raw) <= limit, 'Invalid publication extent')
        payload = raw.ljust(limit, b'\xcc')
        cpu.mem_write(addr, payload)  # Fresh raw CODE and checked loader DATA, including the stock canary fill.
        need(bytes(cpu.mem_read(addr, limit)) == payload, 'Inexact initial raw copy')
        pre[key] = dict(base=addr, bytes=len(raw), sha256=digest(raw))
    cpu.ctl_remove_cache(image.CODE, image.CODE+image.CODE_LIMIT)
    return pre


def irq_window(symbols, code, base):
    # It is optional: the reset symbol observer may not expose the selected gate's local layout.
    pc = symbols.get('w1700k_cold_ring_irq_window')
    if type(pc) is not int or not base+4 <= pc <= base+len(code)-4 or pc & 1:
        return None
    if symbols.get('w1700k_cold_ring_gate', GATE) != GATE:
        return None
    csr = int.from_bytes(span(code, base, pc-4, 4), 'little')
    nop = span(code, base, pc, 4)
    return pc if csr & 0xfff07fff == 0x30001073 and (nop == b'\x13\0\0\0' or nop[:2] == b'\x01\0') else None


def watches_for(boot, image, manifest, view, left, reader, primary, stage, poll, window):
    watched = {}

    def watch(pc, n, expected=None):
        raw = span(view.code, image.CODE, pc, n)
        got = digest(raw)
        need(expected is None or expected == got, f'Wrong inherited CODE at {pc:#x}')
        watched[(pc, n)] = raw
        return got

    need((stage['site'], stage['entry'], stage['resume']) == (boot.SITE, boot.ENTRY, boot.RESUME) and
         (primary['site'], primary['entry']) == (0x8400a3f6, 0x84055200), 'Wrong predecessor detour layout')
    # Check known predecessor reservations; unknown reservations remain the qualified builder's responsibility.
    for info, upper in ((reader, stage['entry']), (stage, primary['entry']), (primary, BRIDGE)):
        pc, entry, size = (info[k] for k in ('site', 'entry', 'body_bytes'))
        need(0 < size and entry+size <= upper, 'Predecessor section overlaps later reserved code')
        raw = span(view.code, image.CODE, pc, 4)
        need(transfer(pc, raw) == (entry, 0), 'Wrong predecessor no-link detour')
        watch(pc, 4, info.get('detour_sha256'))
        watch(entry, size, info['body_sha256'])
    for helper in reader['helpers'].values():
        watch(helper['address'], 4, helper['prefix_sha256'])
    sites = boot.gate_sites(manifest, left.code, view.code, image.CODE, watch)
    watch(boot.WORKER, 2)
    watch(poll, 4)
    watch(PUBLIC, END-PUBLIC)
    for pc in HELPERS:
        watch(pc, 4)
    watch(GATE, 12)
    if window is not None:
        watch(window-4, 8)
    if view.linked is not None:
        watch(view.linked[0], view.linked[1]-view.linked[0])
    return sites, watched


def run_view(root, boot, rb, parent, prior, peer, image, manifest, view, left, reader, primary, stage, original):
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UcError
    from unicorn import riscv_const as regs

    jal = wrapper_bind(view.code, image.CODE, candidate=view.linked is not None)
    plan, identity = view.data[0x6300:0x6330], view.data[0x63a0:0x63a8]
    request, size = struct.unpack('<II', plan[40:48])
    need(size == 256 and request != peer.native.REQUEST and len(identity) == 8 and any(identity) and
         view.data[0x6380:0x6394] == bytes(20), 'Not the provisioned plan and clean session')
    # This is the existing observer constructor. All of its ELF/symbol setup is before the raw copy.
    h, paths = rb.observers(root, parent, prior, request)
    poll = h.rv.symbols['npu_barrier_poll']
    need(hex(poll) == original['workers'][2]['pc'], 'Wrong pre-load barrier poll symbol')
    window = irq_window(h.rv.symbols, view.code, image.CODE)
    sites, watched = watches_for(boot, image, manifest, view, left, reader, primary, stage, poll, window)
    cpu = h.cpu
    pre = initial_copy(cpu, image, view)

    def check_code():
        for (pc, size), raw in watched.items():
            need(bytes(cpu.mem_read(pc, size)) == raw, f'Watched CODE identity lost at {pc:#x}')

    check_code()
    reg_ids = [None] + [getattr(regs, f'UC_RISCV_REG_X{i}') for i in range(1, 18)]
    trace = Trace(cpu, hart=lambda: h.hart, x=lambda i: cpu.reg_read(reg_ids[i]) & 0xffffffff if i else 0,
                  pc=lambda: cpu.reg_read(regs.UC_RISCV_REG_PC) & 0xffffffff,
                  state=prior.STATE, admission=prior.ADM+4, poll=poll, window=window,
                  linked=view.linked, c_entry=view.c_entry, read_errors=(UcError,),
                  ram=((image.CODE, image.CODE+image.CODE_LIMIT), (image.SRAM, image.SRAM+0x8000)))
    tap = ResetTap(h, trace, plan=plan, identity=identity, boot_plan=prior.BOOT+32, plan_cell=prior.PLAN,
                   session_cell=peer.boot.SESSION)
    standard = dict(status='incomplete', compared_event_sha256=None)
    try:
        with boot.hooks(cpu) as add:
            trace.attach(add, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE)
            try:
                events, coordinator, hart3, samples = boot.native_boot(tap, paths, prior, peer, plan, identity, sites, poll)
            except Exception as exc:
                # Preserve a partial trace; this is not a reset acceptance or a manufactured park.
                standard['failure'] = dict(stage='native_boot', diagnostic=diagnostic(exc), last_call=tap.last)
            finally:
                trace.cut('end of native_boot observation')
    finally:
        check_code()
    h.check_hooks()
    if 'failure' not in standard:
        event_id = rb.event_id(events)
        standard.update(compared_event_sha256=event_id, coordinator=coordinator, hart3_startup=hart3,
                        closed_samples=samples)
        if tap.first['status'] == 'proved' and events == original and event_id == rb.EVENT_ID == EVENT_PIN:
            standard['status'] = 'proved'
        else:
            standard['failure'] = dict(stage='first-reset or native event identity comparison')
    return dict(publication=view.identity, initial_raw_copy=pre, bound_jals=jal,
                checked_code_spans=[dict(pc=pc, bytes=n, sha256=digest(raw)) for (pc, n), raw in sorted(watched.items())],
                first_reset_proof_boundary=tap.first, native_reset_proof=standard, trace=trace.report())


def inner(root, runtime):
    boot = runtime.stage_boot_module(root)
    boot.check_sandbox(root, root / STAGE)
    boot.check_sandbox(root, root / PRIMARY)
    import reader_boot as rb

    need(Path(rb.__file__).resolve() == root / boot.RESET / 'reader_boot.py', 'Wrong reader reset harness')
    inputs = scoped(rb, root, boot.INGRESS, 'ingress_inputs')
    prior = scoped(rb, root, boot.DELIVERY, 'boot_candidate')
    parent, peer = inputs.parent, prior.raw.composition
    image = parent.image
    _, ingress_id, original = rb.read_reference(root, parent)
    raw_ref = (root / boot.READER / 'READER_BOOT.json').read_bytes()
    need(digest(raw_ref) == boot.READER_ID, 'Unqualified reader receipt')
    ref = json.loads(raw_ref)
    need(ref['ingress_receipt'] == ingress_id and ref['events'] == original and
         rb.event_id(original) == rb.EVENT_ID == EVENT_PIN, 'Wrong pinned reset reference')
    left, baseline, primary, stage = primary_views(root, rb)
    baseline, candidate = cold_views(root, rb, boot, image, baseline, left)
    manifest = json.loads((parent.i['RAW'] / 'manifest.json').read_bytes())
    cases = {}
    for name, view in (('primary', baseline), ('candidate', candidate)):
        if view is None:
            continue
        cases[name] = run_view(root, boot, rb, parent, prior, peer, image, manifest, view, left,
                               ref['reader'], primary, stage, original)
        gc.collect()  # Fresh harness for the other view; never resume an old case with new bytes.
    return dict(schema=SCHEMA, scope=SCOPE, cases=cases,
                candidate_availability='bound' if candidate is not None else 'unavailable: no checkpoint cold_build.py',
                references=dict(parent=rb.PARENT_ID, ingress=ingress_id, reader=boot.READER_ID, native_events=EVENT_PIN),
                pre_load_symbol_observers_only=True, post_load_elf=False, physical=False)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, required=True, help='qualified local checkout (outside /tmp)')
    p.add_argument('--require-candidate', action='store_true')
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--write', type=Path, metavar='NEW', help='write a new private JSON receipt')
    mode.add_argument('--compare', type=Path, metavar='SAVED', help='rerun and compare exact receipt bytes')
    mode.add_argument('--inner', action='store_true', help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    root = args.root.resolve(strict=True)
    runtime = project_runtime(root)
    if args.inner:
        print(MARKER + json.dumps(inner(root, runtime), sort_keys=True, allow_nan=False))
        return 0  # A partial structured result is sent to the parent, not accepted as a proof.
    if args.write:
        need(not args.write.exists() and not args.write.is_symlink(), 'Receipt path must be new')
    saved = args.compare.read_bytes() if args.compare else None
    result = runtime.sandbox_run(root, __file__, label='cold-wrapper-observer', marker=MARKER, schema=SCHEMA,
                                 scope=SCOPE, extra_paths=(PRIMARY, COLD),
                                 required=(RUNTIME, PRIMARY / 'primary_build.py', PRIMARY / 'PRIMARY_PAIR.json',
                                           STAGE / 'STAGE_PAIR.json'))
    raw = canonical(result)
    if saved is not None:
        need(raw == saved, 'Fresh cold observation differs from saved receipt')
    if args.write:
        fd = os.open(args.write, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'wb') as file:
            file.write(raw)
    sys.stdout.buffer.write(raw)
    if args.require_candidate and 'candidate' not in result['cases']:
        return 2
    return 0 if all(c['native_reset_proof']['status'] == 'proved' for c in result['cases'].values()) else 2


if __name__ == '__main__':
    raise SystemExit(main())
