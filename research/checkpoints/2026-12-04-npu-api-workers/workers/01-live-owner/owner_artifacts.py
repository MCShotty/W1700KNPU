"""Offline TX7 owner evidence, plus an optional synchronous snapshot writer.

CLI: owner_artifacts.py {prefix,progress,full} RUN --base JOINT7_B
     --joint JOINT.json --identity TRUSTED_PIN.json [--through 337] [--points]
     owner_artifacts.py diagnose owner-retry.log
Identity is cohort7.pin from the trusted checkout, NOT a pin copied from RUN.
The base is cohort7.i['AREA'] / 'joint7-b'. Do not take references from RUN.
--points checks the existing capture_owner.py through-N files and, for full,
run.log. It verifies receipts, not raw observed rows or successful process
exit. No --points fallback if stronger journal verification fails.

Recorder seam (no changes to frozen stage/ColdScope code or launcher policy):
* Give the inner process just one new, empty private evidence-directory bind
  (e.g. --bind HOST_RUN /owner-evidence); keep / read-only, the existing tmpfs,
  cgroup, original namespace/affinity and trial pins. Journal(Path(...), ref).
* In capture_owner.record, after the request check, call
  journal.before(serial, request, before); call the original peer exactly
  once as before; after exact reply comparison call journal.reply(serial,
  row, after). Both writes are synchronous, not stdout notifications.
* In after(), keep dest, the verified budget copy (d/budget.json), Start and
  its extended/math checks. Before driver.run() call
  journal.constructor(wire.rows, get(out/'result.json'), results['after_301'],
                      extended=driver.fast.extended, math=driver.fast.math)
  and journal.link_tail(dest). This redirects only the existing tail-338
  output file, not the frozen observer source or its budget discovery path.
* Retain the actual hardware/handoff objects from the existing branches
  comparisons. Once inner has constructed its existing RESULT, call
  journal.finish(result, actual_hardware, actual_handoff), then emit RESULT
  unchanged. In the outer process capture merged stdout in RUN/run.log and
  call record_exit(HOST_RUN, proc.wait()) even on nonzero exit. The terminal
  seal is not written by the guest or from stdout alone. Use a new run
  directory for every attempt. Don't publish an OWNER from prefix/progress.

No device/emulator imports. Trust boundary: comparison against separately
trusted frozen inputs and consistency of capture artifacts, not attestation
against a writer able to fabricate both observations and receipts.
"""
from argparse import ArgumentParser
from ast import literal_eval
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from struct import unpack_from
from tempfile import NamedTemporaryFile
from uuid import uuid4


TOTAL = 339
CMD = (18, 24, 0)
RV_END = 0x84200000
POINTS = (301, 312, 314, 337, 338, 339)
CELLS = dict(primary0=0x2aa8, primary1=0x1f48, staging0=0x45a0,
             staging1=0x4594, stats0=0x1f04, stats1=0x1f18, stats_other=0x1f08,
             indication_ring=0x2aa0, special_address_table=0x458c,
             indication_ack=0x4610, indication_regs=0x2a9c, recycle_list=0x4634,
             descriptor_pool=0x2ce4, source_pool=0x396c, host_rx0_cache=0x4710,
             host_rx1_cache=0x470c)
INODE = 'npu_emulation_inode_state'
TAIL = 'npu_emulation_pcie_tail_state'
COUNTERS = ('npu_cold_txdone_memory_live', 'npu_emulation_desc10_read',
            *(f'npu_emulation_{p}_{s}' for p in ('pcie_tail', 'inode')
              for s in ('callback', 'reserve', 'publish')))
SCHEMA = 'tx7-selected-owner/1'


class Refusal(ValueError):
    pass


def need(test, reason):
    if not test:
        raise Refusal(reason)


def nonnegative(v):
    return type(v) is int and v >= 0


def word(v):
    return nonnegative(v) and v < 1 << 32


def fields(obj, names, label):
    need(isinstance(obj, dict) and set(obj) == set(names), f'Wrong fields: {label}')
    return obj


def dump(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def same(a, b):
    return dump(a) == dump(b)  # in particular, JSON true is not integer 1


def parse(raw):
    def unique(items):
        out = dict(items)
        need(len(out) == len(items), 'Duplicate JSON key')
        return out

    def invalid(token):
        raise Refusal(f'Non-JSON number: {token}')

    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def load(path):
    return parse(path.read_bytes())


def digest(raw):
    return sha256(raw).hexdigest()


def wire_sha(rows):
    # For the list of four-element wire rows, this is s1's compact JSON.
    return digest(dump(rows))


def state(obj):
    fields(obj, CELLS, 'owner cells')
    need(all(word(v) for v in obj.values()), 'Non-RV32 owner cell')
    return obj


def hexbytes(s):
    return (isinstance(s, str) and len(s) % 2 == 0 and
            re.fullmatch('[0-9a-f]+', s) is not None)


def wire_row(row, serial):
    need(isinstance(row, list) and len(row) == 4 and type(row[0]) is int and
         row[0] == serial and hexbytes(row[1]) and word(row[2]) and hexbytes(row[3]),
         f'Bad wire row {serial}')
    return row


@dataclass
class Reference:
    wire: list
    constructor: dict
    hardware: dict
    handoff: dict
    pin: dict
    pins: dict

    @classmethod
    def read(cls, base, joint, pin):
        # Callers choose the trusted reference, independently of the capture.
        need(isinstance(pin, dict) and bool(pin), 'Trusted selected identity required')
        proof = base / 'proof'
        trial = proof / 'trial-01'
        raw_wire = (trial / 'wire.json').read_bytes()
        rows = parse(raw_wire)
        need(isinstance(rows, list) and len(rows) == TOTAL, 'Wrong frozen wire length')
        for i, row in enumerate(rows, 1):
            wire_row(row, i)
        for i, cmd in ((337, (31, 0, 0)), (338, CMD)):
            req = bytes.fromhex(rows[i - 1][1])
            need(len(req) == 80 and unpack_from('<I', req, 4)[0] == 1 and
                 unpack_from('<III', req, 44) == cmd, f'Wrong frozen command {i}')
        need(same(load(proof / 'wire.json'), rows[:301]), 'Different frozen constructor wire')
        budget = (base / 'budget.json').read_bytes()
        b = parse(budget)
        need(isinstance(b, dict) and same([b.get(k) for k in
             ('profile', 'seconds', 'cpu_percent', 'swap', 'trials')],
             ['packet-scan', 3600, 100, 0, 1]), 'Wrong frozen budget')
        observer = (base / 'publication.so').read_bytes()
        need(0 < len(observer) < 262144 and
             observer == (base.parent / 'hold-a' / 'publication.so').read_bytes(),
             'Wrong frozen publication observer')
        ctor = (proof / 'result.json').read_bytes()
        pins = dict(wire339=digest(raw_wire), constructor=digest(ctor),
                    budget=digest(budget), observer=digest(observer),
                    prior_joint=digest(joint.read_bytes()))
        return cls(rows, parse(ctor), load(trial / 'hardware.json'),
                   load(trial / 'handoff.json'), pin, pins)


def sync_dir(p):
    fd = os.open(p, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, raw):
    """Same-filesystem atomic, immutable publication, including directory fsync."""
    with NamedTemporaryFile(dir=path.parent, prefix='.staging-', delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
            os.link(tmp, path)  # no replacement, even after restart
        finally:
            tmp.unlink()
    sync_dir(path.parent)


def put(path, obj):
    publish(path, dump(obj) + b'\n')


class Journal:
    def __init__(self, root, ref):
        need(root.is_dir() and not any(root.iterdir()), 'Use an empty private evidence directory')
        self.root, self.ref, self.run_id = root, ref, uuid4().hex
        self.rows, self.pending = [], None
        put(root / 'capture.json', dict(schema=SCHEMA, run_id=self.run_id,
                                        pins=ref.pins, pin=ref.pin, physical=False))

    def save(self, name, **obj):
        put(self.root / name, dict(run_id=self.run_id, **obj))

    def before(self, serial, request, observed):
        need(self.pending is None and serial == len(self.rows) + 1 and 1 <= serial <= TOTAL,
             'Bad pre-call sequence')
        req = request.hex()
        need(req == self.ref.wire[serial - 1][1], f'Unexpected request {serial}')
        self.save(f'before-{serial:03}.json', serial=serial, request=req,
                  wire_prefix=wire_sha(self.rows), observed=state(observed))
        self.pending = serial

    def reply(self, serial, row, observed):
        need(serial == self.pending and same(wire_row(row, serial), self.ref.wire[serial - 1]),
             f'Unexpected actual reply {serial}')
        digest_after = wire_sha([*self.rows, row])
        self.save(f'reply-{serial:03}.json', serial=serial, row=row, wire_prefix=digest_after,
                  observed=state(observed))
        self.rows.append(row[:])
        self.pending = None

    def constructor(self, rows, result, observed, *, extended, math):
        need(len(self.rows) == 301 and self.pending is None and
             same(rows, self.rows) and same(result, self.ref.constructor) and
             extended is True and math is True, 'Constructor or extended observer differs')
        self.save('constructor.json', result=result, wire_prefix=wire_sha(rows),
                  observed=state(observed), extended=True, math=True)

    def link_tail(self, dest):
        # Only a filename opened for append by the unchanged cold_scope.py.
        p = self.root.resolve() / 'tail-338.jsonl'
        publish(p, b'')
        (dest / p.name).symlink_to(p)

    def finish(self, owner, hardware, handoff):
        need(self.pending is None and len(self.rows) == TOTAL and
             same(hardware, self.ref.hardware) and same(handoff, self.ref.handoff),
             'Cannot finish a partial or different owner')
        with (self.root / 'tail-338.jsonl').open('rb') as f:
            os.fsync(f.fileno())
            tail_sha = digest(f.read())
        self.save('owner-terminal.json', owner=owner, hardware=hardware,
                  handoff=handoff, tail_sha256=tail_sha)


def record_exit(root, returncode):
    need(type(returncode) is int, 'Need actual child wait status')
    terminal = root / 'owner-terminal.json'
    put(root / 'process-exit.json', dict(run_id=load(root / 'capture.json')['run_id'],
        returncode=returncode, terminal_sha256=digest(terminal.read_bytes()) if terminal.exists() else None))


def run_id(root, ref):
    m = fields(load(root / 'capture.json'), ('schema', 'run_id', 'pin', 'pins', 'physical'), 'run header')
    need(m['schema'] == SCHEMA and m['physical'] is False and same(m['pins'], ref.pins) and
         same(m['pin'], ref.pin) and isinstance(m['run_id'], str) and
         re.fullmatch('[0-9a-f]{32}', m['run_id']), 'Wrong run, identity or frozen inputs')
    return m['run_id']


def frame(root, filename, run, names):
    data = fields(load(root / filename), ('run_id', *names), filename)
    need(data['run_id'] == run, f'Mixed runs: {filename}')
    return data


def read_before(root, ref, run, serial, prior):
    a = frame(root, f'before-{serial:03}.json', run, ('serial', 'request', 'wire_prefix', 'observed'))
    need(same(a['serial'], serial) and a['request'] == ref.wire[serial - 1][1] and
         a['wire_prefix'] == prior, f'Wrong pre-call identity {serial}')
    return state(a['observed'])


def ctor_frame(root, ref, run):
    c = frame(root, 'constructor.json', run, ('result', 'observed', 'wire_prefix', 'extended', 'math'))
    need(same(c['result'], ref.constructor) and c['wire_prefix'] == wire_sha(ref.wire[:301]) and
         c['extended'] is True and c['math'] is True, 'Unverified constructor/observer')
    return state(c['observed'])


def delta(before, after):
    return {k: [before[k], after[k]] for k in CELLS if before[k] != after[k]}


def prefix(root, ref, through=337, *, points=False):
    """Verify only the requested prefix. Ignore all later files/exit status."""
    need(type(through) is int and 1 <= through <= TOTAL, 'Invalid requested prefix')
    if points:
        return point_prefix(root, ref, through)
    run = run_id(root, ref)
    if through > 301:
        ctor_frame(root, ref, run)
    rows, changes, reset, prev = [], [], None, None
    for i in range(1, through + 1):
        before = read_before(root, ref, run, i, wire_sha(rows))
        a = frame(root, f'reply-{i:03}.json', run, ('serial', 'row', 'wire_prefix', 'observed'))
        row = wire_row(a['row'], i)
        need(same(a['serial'], i) and same(row, ref.wire[i - 1]), f'Wrong actual matched row {i}')
        rows.append(row)
        need(a['wire_prefix'] == wire_sha(rows), f'Wrong observed wire digest {i}')
        after = state(a['observed'])
        if i == 1:
            reset = before
        elif (changed := delta(prev, before)):
            changes.append(dict(where='between', before_serial=i, changed=changed))
        if (changed := delta(before, after)):
            changes.append(dict(where='wire', serial=i, request=row[1], flags=row[2], changed=changed))
        prev = after
    return dict(status='PREFIX', through=through, wire_prefix=wire_sha(rows),
                observed=prev, after_reset=reset, changes=changes)


def point_prefix(root, ref, through):
    """Legacy POINTs assert a digest; unlike journal rows they cannot expose raw replies."""
    need(through in POINTS, 'Legacy receipts exist only at named points')
    received = []
    for n in POINTS:
        if n > through:
            break
        p = fields(load(root / f'through-{n}.json'),
                   ('serial', 'observed', 'changes', 'wire_prefix', 'callback_returned', 'physical'), 'POINT')
        need(same(p['serial'], n) and p['callback_returned'] is True and p['physical'] is False and
             p['wire_prefix'] == wire_sha(ref.wire[:n]) and isinstance(p['changes'], list), f'Bad POINT {n}')
        state(p['observed'])
        received.append(p)
    last = received[-1]
    history, key = [], (0, 0)
    for change in last['changes']:
        need(isinstance(change, dict), 'Bad POINT change')
        if change.get('where') == 'between':
            fields(change, ('where', 'before_serial', 'changed'), 'between delta')
            i, kind = change['before_serial'], 0
            need(type(i) is int and 2 <= i <= through, 'Bad between serial')
        else:
            fields(change, ('where', 'serial', 'request', 'flags', 'changed'), 'wire delta')
            i, kind = change['serial'], 1
            need(change['where'] == 'wire' and type(i) is int and 1 <= i <= through and
                 same([change['request'], change['flags']], ref.wire[i - 1][1:3]), 'Bad POINT wire delta')
        need((i, kind) > key, 'Out of order/duplicate POINT change')
        key = i, kind
        d = change['changed']
        need(isinstance(d, dict) and bool(d) and d.keys() <= CELLS.keys() and all(
             isinstance(pair, list) and len(pair) == 2 and all(map(word, pair)) and pair[0] != pair[1]
             for pair in d.values()), 'Bad POINT cell delta')
        history.append((i, change))
    reset = last['observed'].copy()
    for _, change in reversed(history):
        for k, (a, b) in change['changed'].items():
            need(reset[k] == b, 'POINT deltas do not reconcile')
            reset[k] = a
    now, j = reset.copy(), 0
    for p in received:
        while j < len(history) and history[j][0] <= p['serial']:
            for k, (_, b) in history[j][1]['changed'].items():
                now[k] = b
            j += 1
        need(same(p['changes'], last['changes'][:j]) and same(p['observed'], now),
             f'POINT history fork at {p["serial"]}')
    return dict(status='POINT_RECEIPT', through=through, wire_prefix=last['wire_prefix'],
                observed=now, after_reset=reset, changes=last['changes'])


def tail_view(raw):
    """Check complete source-native tail frames. An unfinished line is never evidence."""
    torn = bool(raw) and not raw.endswith(b'\n')
    lines = raw.split(b'\n')[:-1]
    need(len(lines) <= 330, 'Too many command 338 slices')
    last = owner = vec = None
    effects = stagnant = idle = 0
    for line in lines:
        t = fields(parse(line), ('pc', 'ms', 'hits', 'owners', 'pci_reads', 'stores', 'at_irq_return',
                                  'callback', 'gate', 'receiver', 'scan'), 'tail-338 frame')
        need(word(t['pc']) and nonnegative(t['ms']) and nonnegative(t['pci_reads']) and
             t['at_irq_return'] is (t['pc'] == RV_END), 'Bad tail PC/time/return flag')
        hits = fields(t['hits'], COUNTERS, 'counter sites')
        owners = fields(t['owners'], (INODE, TAIL), 'tail owners')
        need(all(nonnegative(n) for n in hits.values()) and all(isinstance(v, list) and len(v) == 10 and
             all(map(word, v)) for v in owners.values()), 'Bad tail counter/state')
        for k, addr in (('callback', 0x8400fc2c), ('gate', 0x84100004), ('receiver', None)):
            v = t[k]
            need(isinstance(v, list) and len(v) <= 1 and (not v or
                 (word(v[0]) and v[0] != 0 and (addr is None or v[0] == addr))) and
                 (last is None or not last[k] or same(v, last[k])), f'Wrong native {k} trace')
        s = t['scan']
        required = ('native', 'fallback', 'bad', 'pending', 'words', 'translated')
        need(isinstance(s, dict) and all(nonnegative(s.get(k)) for k in required) and
             s['bad'] == 0 and s['words'] == 20998 * s['translated'], 'Unqualified scan comparison')
        g = fields(s.get('geometry'), ('native', 'translated', 'refused', 'pending'), 'geometry')
        need(all(nonnegative(n) for n in g.values()), 'Bad geometry counters')
        cursor = tuple(owners[INODE][7:9])
        new_vec = tuple(hits[k] for k in COUNTERS) + (owners[TAIL][8], owners[INODE][8],
                                                      t['pci_reads'], s['translated'])
        if last is None or cursor != owner:
            effects += last is not None
            idle = t['ms']
        if last is not None:
            need(not last['at_irq_return'] and stagnant < 5 and t['ms'] >= last['ms'] and
                 t['pci_reads'] >= last['pci_reads'] and s['translated'] >= last['scan']['translated'] and
                 all(hits[k] >= last['hits'][k] for k in COUNTERS), 'Impossible tail continuation/regression')
        stagnant = stagnant + 1 if new_vec == vec else 0
        last, owner, vec = t, cursor, new_vec
    qualified_return = bool(last and last['at_irq_return'] and last['callback'] and last['gate'] and
                            last['receiver'] and last['scan']['native'] == 1 and
                            last['scan']['pending'] == last['scan']['fallback'] == 0)
    return dict(slices=len(lines), trailing_partial=torn, owner_effect_changes=effects,
                effect_idle_ms=None if last is None else last['ms'] - idle,
                equal_progress_transitions=stagnant, pc=None if last is None else last['pc'],
                irq_return=bool(last and last['at_irq_return']), qualified_irq_sample=qualified_return)


def hexword(s):
    need(isinstance(s, str) and re.fullmatch('0x[0-9a-f]{1,8}', s) is not None, 'Bad stop hex word')
    return int(s, 16)


def diagnose(text):
    """Interpret the actual pinned ColdScope stop/traceback, not arbitrary exit codes."""
    matches = re.findall(r'^Cold scoped stop \(18, 24, 0\) PC (0x[0-9a-f]+) fault (\[.*\])$',
                         text, re.M)
    if not matches:
        return dict(status='NO_338_STOP_EVIDENCE')
    need(len(matches) == 1 and len(matches[0][1]) < 8192, 'Ambiguous 338 stop')
    pc, fault_text = matches[0]
    pc, fault = hexword(pc), literal_eval(fault_text)
    need(isinstance(fault, list), 'Bad invalid-memory evidence')
    for f in fault:
        need(isinstance(f, (tuple, list)) and len(f) == 4 and nonnegative(f[0]) and
             nonnegative(f[2]) and f[2] > 0, 'Bad invalid-memory record')
        hexword(f[1]); hexword(f[3])
    info = dict(pc=pc, faults=fault)
    final = re.findall(r'^ValueError: Cold callback did not return: (.*)$', text, re.M)
    if final:
        need(len(final) == 1 and len(final[0]) < 8192, 'Ambiguous scope return check')
        cmd, at, end, bad, reported = literal_eval(final[0])
        need(cmd == CMD and hexword(at) == pc and hexword(end) == RV_END and same(reported, fault),
             'Cold stop and scope return check disagree')
        info['txn_bad'] = hexword(bad)
    if fault:
        status = 'GUEST_MEMORY_FAULT_338'
    elif info.get('txn_bad') or '\nValueError: Device error in native readback\n' in text + '\n':
        status = 'DEVICE_MODEL_REFUSAL_338'
    elif final:
        status = 'SLICE_BUDGET_NONRETURN_338' if pc != RV_END else 'RETURN_INVARIANT_REFUSAL_338'
    elif re.search(r'^ValueError: No (INODE effect progress for three minutes|native reader, owner or endpoint progress)$',
                   text, re.M):
        status = 'PROGRESS_GUARD_REFUSAL_338'
    else:
        status = 'STOP_UNCLASSIFIED_338'
    return dict(status=status, **info)


def log_text(root):
    p = root / 'run.log'
    return p.read_text(encoding='utf-8', errors='replace') if p.exists() else ''


def progress(root, ref, *, points=False):
    """338 evidence only; the IRQ end PC is not itself a matched wire return."""
    p = prefix(root, ref, 337, points=points)
    after_name = 'through-338.json' if points else 'reply-338.json'
    later_names = ('through-339.json',) if points else ('before-339.json', 'reply-339.json')
    matched = (root / after_name).exists()
    need(matched or not any((root / n).exists() for n in later_names), '339 exists without 338 reply')
    if matched:
        prefix(root, ref, 338, points=points)
    started = matched
    if not points and (root / 'before-338.json').exists():
        read_before(root, ref, run_id(root, ref), 338, p['wire_prefix'])
        started = True
    tpath = root / 'tail-338.jsonl'
    t = tail_view(tpath.read_bytes() if tpath.exists() else b'')
    stop = diagnose(log_text(root))
    if not points:
        need(started or not (t['slices'] or t['trailing_partial'] or stop['status'] != 'NO_338_STOP_EVIDENCE'),
             '338 telemetry has no matching before frame')
    if matched:
        need(stop['status'] == 'NO_338_STOP_EVIDENCE', '338 has both a stop and a matched reply')
        reply = bytes.fromhex(ref.wire[337][3])
        need(len(reply) == 80, 'Bad 338 reply length')
        rc, = unpack_from('<I', reply, 56)
        need(not t['slices'] or (t['irq_return'] and (rc != 0 or t['qualified_irq_sample'])),
             'Matched wire reply contradicts present tail')
        status = 'MAILBOX_REFUSAL_338' if rc else 'RETURNED_338'
    elif stop['status'] != 'NO_338_STOP_EVIDENCE':
        status, rc = stop['status'], None
    else:
        rc = None
        status = ('IRQ_RETURN_SAMPLE_338' if t['irq_return'] else
                  'EFFECT_PROGRESS_338' if t['owner_effect_changes'] else
                  'IN_FLIGHT_OR_INTERRUPTED_338' if started or t['slices'] else 'NO_338_CALL_EVIDENCE')
        if not points and (root / 'process-exit.json').exists():
            e = frame(root, 'process-exit.json', run_id(root, ref), ('returncode', 'terminal_sha256'))
            need(type(e['returncode']) is int and e['returncode'] != 0,
                 'Successful exit without matched 338 reply')
            status = 'PROCESS_FAILURE_WITHOUT_338_CAUSE'
    return dict(status=status, matched_through=338 if matched else 337, rc=rc, tail=t, stop=stop)


def check_owner(owner, p, ref):
    need(isinstance(owner, dict) and same(owner.get('pin'), ref.pin) and
         all(owner.get(k) == v for k, v in ref.pins.items()), 'Wrong RESULT provenance')
    need(same(owner.get('matched_replies'), TOTAL) and owner.get('hardware') is False and
         same(owner.get('wire_table_offsets'), CELLS), 'Wrong owner scope or completion count')
    need(same(owner.get('changes'), p['changes']) and same(owner.get('after_reset'), p['after_reset']),
         'RESULT register history differs')
    state(owner.get('after_301'))
    state(owner.get('after_339'))  # after r7-start, not necessarily the immediate wire snapshot
    need(same(owner.get('handoff'), ref.handoff['bases']) and same(owner.get('parked'), [1] * 8) and
         same(owner.get('drain'), [0] * 13) and same(owner.get('admission'), 0),
         'Wrong handoff, hart state, drain, or admission')


def full(root, ref, *, points=False):
    p = prefix(root, ref, TOTAL, points=points)
    q = progress(root, ref, points=points)
    need(q['status'] == 'RETURNED_338', 'No qualified matched 338 return')
    if points:
        # These are the exact records emitted by s1. They do not establish
        # an independently sealed process wait status or prior RAM contents.
        text = log_text(root)
        result_lines = [line[7:] for line in text.splitlines() if line.startswith('RESULT ')]
        point_lines = [parse(line[6:]) for line in text.splitlines() if line.startswith('POINT ')]
        need(len(result_lines) == 1 and len(point_lines) == len(POINTS) and
             all(same(row, load(root / f'through-{n}.json')) for n, row in zip(POINTS, point_lines)) and
             not re.search(r'^\s*Finished with result: (?!success\s*$)', text, re.M),
             'No single consistent complete RESULT/POINT stream')
        owner, status = parse(result_lines[0]), 'FULL_RECEIPT'
    else:
        run = run_id(root, ref)
        termfile = root / 'owner-terminal.json'
        terminal = frame(root, termfile.name, run, ('owner', 'hardware', 'handoff', 'tail_sha256'))
        exited = frame(root, 'process-exit.json', run, ('returncode', 'terminal_sha256'))
        need(same(exited['returncode'], 0) and exited['terminal_sha256'] == digest(termfile.read_bytes()),
             'No successful wait seal for this terminal artifact')
        need(same(terminal['hardware'], ref.hardware) and same(terminal['handoff'], ref.handoff),
             'Live hardware/handoff differs from frozen trial')
        need(q['tail']['qualified_irq_sample'] and not q['tail']['trailing_partial'] and
             terminal['tail_sha256'] == digest((root / 'tail-338.jsonl').read_bytes()),
             'Missing, torn or unsealed command 338 tail')
        owner, status = terminal['owner'], 'FULL'
        need(isinstance(owner, dict) and same(owner.get('after_301'), ctor_frame(root, ref, run)),
             'Post-constructor samples differ')
    check_owner(owner, p, ref)
    return dict(status=status, through=TOTAL, wire_prefix=p['wire_prefix'],
                after_339=owner['after_339'], physical=False)


def main():
    ap = ArgumentParser(description=__doc__, epilog='A prefix (even through 339) is never FULL.')
    ap.add_argument('mode', choices=('prefix', 'progress', 'full', 'diagnose'))
    ap.add_argument('path', type=Path)
    ap.add_argument('--base', type=Path)
    ap.add_argument('--joint', type=Path)
    ap.add_argument('--identity', type=Path)
    ap.add_argument('--through', type=int, default=337)
    ap.add_argument('--points', action='store_true')
    a = ap.parse_args()
    try:
        if a.mode == 'diagnose':
            result = diagnose(a.path.read_text(encoding='utf-8'))
        else:
            need(a.base and a.joint and a.identity, 'Specify trusted --base, --joint and --identity')
            r = Reference.read(a.base, a.joint, load(a.identity))
            opts = dict(points=a.points)
            if a.mode == 'prefix':
                opts['through'] = a.through
            result = {'prefix': prefix, 'progress': progress, 'full': full}[a.mode](a.path, r, **opts)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, SyntaxError, TypeError, KeyError) as e:
        ap.exit(1, f'REFUSED: {e}\n')


if __name__ == '__main__':
    main()
