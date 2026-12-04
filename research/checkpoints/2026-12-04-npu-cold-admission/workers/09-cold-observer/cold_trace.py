"""Read-only RV32 tracing for the cold wrapper. No replay policy or Unicorn import."""
from dataclasses import dataclass

MASK = 0xffffffff
PUBLIC, SLOT, END = 0x8400e330, 0x8400e336, 0x8400e3f4  # END exclusive
GATE_CALL, GATE, GATE_RESUME = 0x8400e37a, 0x84047000, 0x8400e37e
BRIDGE, CEILING = 0x84055600, 0x84056000
STOCK_S0, START = 0x3e9030fc, 0x3e904708
RX = (0x1ec0d180, 0x1ec0d190)
HELPERS = {0x8400d1a0: 'first', 0x8400d1d4: 'second', 0x8400fab2: 'lookup',
           0x8400a3bc: 'primary_init', 0x8400981c: 'aux_init', 0x84009fc8: 'rx_init',
           0x840048f4: 'diag'}
NATIVE_CALLS = {SLOT: 0x8400d1a0, 0x8400e342: 0x8400d1d4, 0x8400e34c: 0x8400fab2,
                0x8400e360: 0x8400fab2, 0x8400e3c0: 0x8400fab2, 0x8400e36e: 0x8400a3bc,
                0x8400e372: 0x8400981c, 0x8400e376: 0x84009fc8, 0x8400e3b6: 0x840048f4,
                0x8400e3e0: 0x840048f4, 0x8400e3ee: 0x840048f4}
POINTS = {PUBLIC: 'public', 0x8400e332: 'after_sp_alloc', 0x8400e334: 'after_ra_save',
          SLOT: 'prefix_slot', BRIDGE: 'bridge_entry', GATE_CALL: 'gate_jal', GATE: 'gate_entry',
          GATE_RESUME: 'gate_continuation', 0x8400e380: 'restore_s0', 0x8400e382: 'restore_ra',
          0x8400e38a: 'start_store_instruction', 0x8400e3a0: 'finish_tail_instruction'}


def need(test, msg):
    if not test:
        raise ValueError(msg)


def span(code, base, pc, n):
    off = pc - base
    need(0 <= off < off+n <= len(code), f'CODE extent at {pc:#x} (+{n})')
    return code[off:off+n]


def sx(n, bits):
    return n - ((n >> (bits-1)) << bits)


def transfer(pc, raw, x=None):
    """Decode just RV32 unconditional control transfers: (actual target from operands, rd)."""
    w = int.from_bytes(raw, 'little')
    if len(raw) == 4:
        rd = (w >> 7) & 31
        if w & 127 == 0x6f:
            d = ((w >> 31) << 20) | (((w >> 21) & 1023) << 1) | (((w >> 20) & 1) << 11) | (w & 0xff000)
            return (pc + sx(d, 21)) & MASK, rd
        if w & 0x707f == 0x67 and x is not None:
            return (x((w >> 15) & 31) + sx(w >> 20, 12)) & (MASK-1), rd
    if len(raw) == 2:
        kind = w >> 13
        if w & 3 == 1 and kind in (1, 5):  # C.JAL (RV32), C.J
            d = ((w >> 12 & 1) << 11) | ((w >> 11 & 1) << 4) | ((w >> 9 & 3) << 8) | ((w >> 8 & 1) << 10)
            d |= ((w >> 7 & 1) << 6) | ((w >> 6 & 1) << 7) | ((w >> 3 & 7) << 1) | ((w >> 2 & 1) << 5)
            return (pc + sx(d, 12)) & MASK, int(kind == 1)
        rs = (w >> 7) & 31
        if w & 0xe07f == 0x8002 and rs and x is not None:  # C.JR / C.JALR, not C.EBREAK
            return x(rs) & (MASK-1), w >> 12 & 1
    return None


def abi_checks(row):
    marks = row['points']
    public, slot, call = (marks.get(k) for k in ('public', 'prefix_slot', 'gate_jal'))
    calls = [h for h in row['helpers'] if h['role'] == 'prefix']
    first = next((h for h in calls if h['name'] == 'first'), None)
    rx = next((h for h in calls if h['name'] == 'rx_init'), None)
    gate = row['gate']
    entry, ret = gate.get('entry'), gate.get('continuation')
    saved = dict(ra=public['ra'], s0=public['s0'])
    tail = row.get('finish_diag_entry')
    ordinary = [h for h in calls if h['name'] != 'diag']
    later = [h for h in calls if h['name'] != 'first']
    return {
        'public_sp_aligned_16': public['sp'] % 16 == 0,
        'native_prologue_frame': None if not slot else
            slot['sp'] == row['frame_base'] and slot['ra'] == public['ra'] and slot['s0'] == public['s0']
            and slot['wrapper_saved'] == saved,
        'first_helper_incoming_s0': None if not first else first['entry']['s0'] == public['s0'],
        'observed_later_prefix_helpers_stock_s0': None if not later else
            all(h['entry']['s0'] == STOCK_S0 for h in later),
        'prefix_order_through_gate_call': None if not call else
            [h['name'] for h in ordinary] == ['first', 'second', 'lookup', 'lookup', 'primary_init', 'aux_init', 'rx_init']
            and [h['entry']['a'][1:3] for h in ordinary if h['name'] == 'lookup'] == [[1, 3], [1, 4]],
        'caller_frame_and_stock_s0_at_jal': None if not call else
            call['sp'] == row['frame_base'] and call['s0'] == STOCK_S0 and call['wrapper_saved'] == saved,
        'observed_rx_return_a0_at_jal': None if not (rx and rx.get('return') and call) else
            call['a'][0] == rx['return']['a'][0],
        'gate_entry_link_sp_s0_a0': None if not entry else
            entry['ra'] == GATE_RESUME and all(entry[k] == call[k] for k in ('sp', 's0'))
            and entry['a'][0] == call['a'][0],
        'gate_continuation_preserved_sp_s0': None if not ret else
            all(ret[k] == entry[k] for k in ('sp', 's0')),
        'finish_tail_original_sp_ra_s0': None if not tail else
            all(tail[k] == public[k] for k in ('sp', 'ra', 's0')),
    }


@dataclass
class Lane:
    row: dict
    edge: dict = None
    helper: dict = None
    c_call: dict = None


class Trace:
    """All callbacks are observational. A lane cannot span a hart or a harness-call boundary."""
    def __init__(self, cpu, *, hart, x, pc, state, admission, ram, poll, window=None,
                 linked=None, c_entry=None, read_errors=()):
        self.cpu, self.hart, self.x, self.pc = cpu, hart, x, pc
        self.state, self.admission, self.ram = state, admission, ram
        self.poll, self.window, self.linked, self.c_entry = poll, window, linked, c_entry
        self.read_errors = read_errors
        self.points = {**POINTS, **{addr: 'helper_' + name for addr, name in HELPERS.items()},
                       poll: 'barrier_poll_any_context'}
        if window is not None:
            self.points[window] = 'irq_window_any_context'
        if c_entry is not None:
            self.points[c_entry] = 'c_prefix_entry'
        expected = len(POINTS) + len(HELPERS) + 1 + int(window is not None) + int(c_entry is not None)
        need(len(self.points) == expected, 'Overlapping trace points')
        self.hits = dict.fromkeys(self.points.values(), 0)
        self.lanes, self.rows = {}, []
        self.phase, self.ordinal = 'native_boot.other', 0
        self.rx_all = dict.fromkeys(map(hex, RX), 0)
        self.rx_map_initial = self.rx_map()
        self.start_stores = dict(count=0)

    def rx_map(self):
        regions = list(self.cpu.mem_regions())
        return {hex(addr): any(lo <= addr and addr+3 <= hi for lo, hi, _ in regions) for addr in RX}

    def word(self, addr, size=4):
        # Do not probe arbitrary SP-derived pointers or device registers.
        if not any(base <= addr and addr+size <= limit for base, limit in self.ram):
            return None
        try:
            return int.from_bytes(self.cpu.mem_read(addr, size), 'little')
        except self.read_errors:
            return None

    def cells(self, hart):
        return dict(state=self.word(self.state), admission=self.word(self.admission),
                    parked=self.word(self.state+20+4*hart) if 0 <= hart < 8 else None,
                    start_word=self.word(START), ready=self.word(0x3e9046f0),
                    peer_ready=self.word(0x3e9046ec), work=self.word(0x3e90472c, 1))

    def snap(self, lane, pc, size):
        frame = lane.row['frame_base']
        sp = self.x(2)
        return dict(pc=pc, bytes=size, sp=sp, sp_mod_16=sp & 15, ra=self.x(1), s0=self.x(8),
                    gp=self.x(3), tp=self.x(4), a=[self.x(i) for i in range(10, 18)],
                    wrapper_saved=dict(s0=self.word(frame+8), ra=self.word(frame+12)))

    def boundary(self):
        hart = self.hart()
        return dict(pc=self.pc(), hart=hart, cells=self.cells(hart), coverage=self.hits.copy(),
                    rx_word_read_hooks=self.rx_all.copy())

    def cut(self, why):
        for hart in list(self.lanes):
            self.seal(hart, why)

    def switch(self, name, why):
        self.cut(why)
        self.phase, self.ordinal = name, self.ordinal+1

    def seal(self, hart, why):
        lane = self.lanes.pop(hart)
        row = lane.row
        gate = row['gate']
        same = self.hart() == hart
        cells = self.cells(hart)
        row['boundary'] = dict(reason=why, pc=self.pc() if same else None,
                               register_hart=self.hart(), cells=cells)
        if gate.get('continuation') and gate['link_observed']:
            outcome = 'returned-to-e37e'
        elif gate.get('continuation'):
            outcome = 'e37e-seen-without-matching-link'
        elif gate.get('entry'):
            if (same and gate['poll_for_role_0']['count'] and gate['parked_one_stores']['count']
                    and cells['parked'] == 1 and cells['state'] == 1 and cells['admission'] == 0):
                outcome = 'closed-park-observed-no-return'
            elif gate['irq_windows']['count'] >= 2:
                outcome = 'gate-wait-loop-observed-no-return'
            else:
                outcome = 'entered-no-proven-park-or-return'
        else:
            outcome = 'jal-only' if 'gate_jal' in row['points'] else 'not-reached'
        gate['outcome'] = outcome
        row['abi_checks'] = abi_checks(row)

    @staticmethod
    def note(bucket, event):
        bucket['count'] += 1
        if bucket['count'] == 1:
            bucket['first'] = event
        bucket['last'] = event

    @staticmethod
    def at_gate(lane):
        return lane and lane.row['gate'].get('entry') and not lane.row['gate'].get('continuation')

    def local(self, pc):
        return PUBLIC <= pc < END or (self.linked is not None and self.linked[0] <= pc < self.linked[1])

    def on_code(self, vm, pc, size, _=None):
        name = self.points.get(pc)
        if name:
            self.hits[name] += 1
        hart = self.hart()
        lane = self.lanes.get(hart)
        if pc == PUBLIC:
            if lane:
                self.seal(hart, 'another public entry on this hart')
            row = dict(hart=hart, phase=self.phase, phase_ordinal=self.ordinal,
                       frame_base=(self.x(2)-16) & MASK, points={}, helpers=[], transfers={},
                       gate=dict(rx_word_read_hooks=dict.fromkeys(map(hex, RX), 0),
                                 first_rx_read={}, poll_for_role_0=dict(count=0),
                                 irq_windows=dict(count=0), parked_one_stores=dict(count=0)))
            lane = self.lanes[hart] = Lane(row)
            self.rows.append(row)
        if lane is None:
            return  # The global PC counters still include hits outside a matched wrapper.
        row, gate = lane.row, lane.row['gate']
        incoming = lane.edge
        if self.local(pc) or pc in HELPERS or pc == GATE:
            lane.edge = None
        edge = incoming if incoming and incoming['target'] == pc else None
        if self.local(pc):
            for field in ('helper', 'c_call'):
                call = getattr(lane, field)
                if call is not None and pc == call['resume_pc']:
                    call['return'] = self.snap(lane, pc, size)
                    call['return_sp_s0_match'] = all(call['return'][k] == call['entry'][k] for k in ('sp', 's0'))
                    setattr(lane, field, None)
            if name in POINTS.values() or pc == self.c_entry:
                row['points'][name] = self.snap(lane, pc, size)
                if edge:
                    row['transfers'][name] = edge
            if pc == self.c_entry and edge:
                ra = self.x(1)
                row['c_call'] = lane.c_call = dict(edge=edge, entry=row['points'][name], resume_pc=ra,
                                                    link_matches_ra=ra == edge['expected_ra'])
            if pc == GATE_RESUME and self.at_gate(lane):
                gate['continuation'] = row['points'][name]
                gate['rx_at_continuation'] = gate['rx_word_read_hooks'].copy()
            raw = bytes(vm.mem_read(pc, size))
            decoded = transfer(pc, raw, self.x)
            if decoded:
                target, rd = decoded
                if target in HELPERS or target in (GATE, BRIDGE, GATE_CALL, self.c_entry):
                    lane.edge = dict(source=pc, target=target, rd=rd, instruction=raw.hex(),
                                     expected_ra=((pc+size) & MASK) if rd == 1 else self.x(1))
            if pc == GATE_CALL:
                gate['jal_instruction'] = raw.hex()
                gate['decoded_jal'] = lane.edge
        elif pc in HELPERS:
            if not edge:
                return  # E.g. a helper's own diagnostic, or an unrelated absolute entry.
            snap = self.snap(lane, pc, size)
            if edge['source'] == 0x8400e3a0:
                row['finish_diag_entry'] = snap
                row['transfers']['finish_diag_entry'] = edge
                self.seal(hart, 'native tail diagnostic entered; caller continuation not traced')
            else:
                role = 'epilogue' if edge['source'] == 0x8400e3ee else 'prefix'
                call = dict(name=HELPERS[pc], role=role, edge=edge, entry=snap, resume_pc=snap['ra'],
                            link_matches_ra=snap['ra'] == edge['expected_ra'], return_observable=self.local(snap['ra']))
                row['helpers'].append(call)
                lane.helper = call if call['return_observable'] and call['link_matches_ra'] else None
        elif pc == GATE and edge and edge['source'] == GATE_CALL:
            gate['entry'] = self.snap(lane, pc, size)
            gate['link_observed'] = edge['rd'] == 1 and gate['entry']['ra'] == GATE_RESUME
            gate['entry_cells'] = self.cells(hart)
        elif self.at_gate(lane) and (pc == self.window or (pc == self.poll and self.x(11) == 0)):
            bucket = gate['irq_windows' if pc == self.window else 'poll_for_role_0']
            event = dict(pc=pc, ra=self.x(1))
            if bucket['count'] == 0:
                event['cells'] = self.cells(hart)
            self.note(bucket, event)
        elif pc == BRIDGE:
            row['points']['bridge_entry'] = self.snap(lane, pc, size)
            if edge:
                row['transfers']['bridge_entry'] = edge

    def on_read(self, vm, _op, addr, size, _value, _=None):
        if size != 4 or addr not in RX:
            return
        key = hex(addr)
        self.rx_all[key] += 1
        lane = self.lanes.get(self.hart())
        if self.at_gate(lane):
            gate = lane.row['gate']
            gate['rx_word_read_hooks'][key] += 1
            if key not in gate['first_rx_read']:
                gate['first_rx_read'][key] = dict(pc=self.pc(), addr=addr, bytes=size)

    def on_write(self, vm, _op, addr, size, value, _=None):
        if size != 4:
            return
        hart, pc = self.hart(), self.pc()
        lane = self.lanes.get(hart)
        event = dict(pc=pc, addr=addr, bytes=size, value=value & MASK, hart=hart, phase=self.phase)
        if addr == START:
            self.note(self.start_stores, event)
            if lane and pc == 0x8400e38a:
                lane.row['native_start_store'] = event
        elif self.at_gate(lane) and addr == self.state+20+4*hart and event['value'] == 1:
            self.note(lane.row['gate']['parked_one_stores'], event)

    def attach(self, add, code_hook, read_hook, write_hook):
        add(code_hook, self.on_code, begin=PUBLIC, end=END-1)
        if self.linked:
            add(code_hook, self.on_code, begin=self.linked[0], end=self.linked[1]-1)
        for pc in self.points:
            if not self.local(pc):
                add(code_hook, self.on_code, begin=pc, end=pc)
        for addr in RX:
            add(read_hook, self.on_read, begin=addr, end=addr)
        add(write_hook, self.on_write, begin=START, end=START)
        add(write_hook, self.on_write, begin=self.state+20, end=self.state+20+7*4)

    def report(self):
        need(not self.lanes, 'Seal trace lanes before reporting')
        return dict(pc_hits_all_contexts=self.hits, invocations=self.rows, start_word_write_hooks=self.start_stores,
                    rx_word_read_hooks_all_contexts=self.rx_all, rx_map_at_install=self.rx_map_initial,
                    rx_map_at_end=self.rx_map(), irq_window_pc=self.window, barrier_poll_pc=self.poll,
                    rx_scope='exact 4-byte guest read-hook events at the two RX base registers; no MMIO value probes')
