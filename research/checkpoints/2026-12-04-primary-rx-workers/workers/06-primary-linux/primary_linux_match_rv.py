"""Lane-0 capture for the two views admitted by primary_linux_match_core.bind."""
from struct import pack

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ

import primary_linux_checks as c
from primary_linux_match_core import (CODE, HELPERS, PUBLIC, PUBLIC_END, Jump, check_call,
                                      check_return, decode, digest, span)
from primary_linux_rv import _Primary, _bytes, FIFO, FIFO_CURSOR, FIFO_INDEX, r

_TARGET = {addr: name for name, addr in HELPERS.items()}
_ORDER = ['publish-call', 'writer', 'extra', 'info', 'fence', 'owner', 'fence', 'index',
          'scheduler-return', 'free', 'id', 'free-return', 'fifo-owner-clear']


def _fifo_spec(cursor, item, next_item, owned):
    # Ordered effective accesses from the native instructions, not events emitted by a model.
    trace = [('lhu', cursor, 2, FIFO_INDEX, 'worker'),
             ('lbu', item+10, 1, c.FLAGS | int(owned), 'worker')]
    if owned:
        trace += [('lw', item, 4, c.ID, 'worker'), ('lhu', item+6, 2, c.WIRE_LEN, 'worker'),
                  ('lbu', item+10, 1, c.FLAGS | 1, 'worker'),
                  ('lhu', item+8, 2, c.WIRE_LEN, 'worker'), ('lbu', item+11, 1, c.REASON, 'worker'),
                  ('lhu', item+4, 2, c.FLOW, 'worker'), ('lhu', item, 2, c.ID, 'after-publish'),
                  ('sw', item, 4, 0xffffffff, 'after-free'), ('sw', item+4, 4, 0, 'after-free'),
                  ('sh', item+8, 2, 0, 'after-free'), ('sb', item+11, 1, 0, 'after-free'),
                  ('sb', item+10, 1, 0, 'after-free'),
                  ('sh', cursor, 2, c.next_index(FIFO_INDEX), 'after-free'),
                  ('lbu', next_item+10, 1, 0, 'after-free')]
    return trace


class _Matched(_Primary):
    def __init__(self, view, head, marker):
        # Same fixture constructor and real GP bootstrap, separately on each complete
        # loader view. No swapping code/DATA or borrowing GP from another machine.
        super().__init__(view.code, view.data, head, marker)
        # r.Guest's unused stage-mode instance attribute shadows _Primary.cut.
        # Resolve it only in this new subclass; phase is 'primary', never 'staging'.
        self.__dict__.pop('cut', None)
        self.view, self.worker = view, {op.pc: op for op in view.body}
        self.op = self.jump = self.pending = None
        self.entries, self.ops, self.calls = [], [], {}
        self.writer_target = self.early = self.pre_owner_source = None
        u = self.u
        size = sum(op.size for op in view.body)
        c.need(self.gp == r.DATA + 0x13a8 and r.CODE == CODE
               and digest(_bytes(u, view.entry, size)) == view.body_sha256
               and _bytes(u, PUBLIC, 4) == span(view.code, CODE, PUBLIC, 4),
               'Wrong mapped body, public entry, or bootstrap GP')
        for addr in FIFO_CURSOR:
            u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.fifo_io, begin=addr, end=addr+1)

    def reg(self, index):
        return self.u.reg_read(r.R[index])

    def run_public(self):
        self.op = self.jump = None
        self.entries = []
        self.call(PUBLIC, [0], count=60000)
        check_return(self.jump, r.STOP, self.u.reg_read(r.PC))
        wanted = [PUBLIC, self.view.entry] if self.view.detour else [PUBLIC]
        c.need(self.entries == wanted and self.op.pc in self.worker and self.pending is None
               and self.reg(3) == self.gp, 'Not a completed lane-0 public ABI call')
        return dict(entries=self.entries, outer_ret_pc=self.op.pc)

    def _helper_entry(self, name, pc, prev, jump):
        ra, sp = self.reg(1), self.reg(2)
        check_call(prev, jump, pc, ra, self.worker)
        c.need(self.pending is None and name not in self.calls and sp % 16 == 0
               and r.STACK <= sp <= r.STACK+0x8000-4, 'Unexpected helper invocation or stack')
        if name == 'rxp_publish':
            args = [self.reg(i) for i in range(10, 18)] + [r.rd(self.u, sp)]
            self.events.append('publish-call')
        else:
            pub = self.calls.get('rxp_publish', {}).get('return', {})
            c.need(pub.get('a0') == 0, 'Free before a successful actual scheduler return')
            args = [self.reg(10)]
            self.events.append('free')
        self.calls[name] = dict(target=pc, instruction_pc=prev.pc, instruction_bits=prev.bits,
                                instruction_bytes=prev.size, continuation=ra, sp=sp, args=args)
        self.pending = name

    def _helper_return(self, pc, prev, jump):
        name = self.pending
        call = self.calls[name]
        check_return(jump, call['continuation'], pc)
        c.need(prev is not None and prev.pc not in self.worker and self.reg(2) == call['sp'],
               'Helper did not return from native code with its caller stack')
        ret = dict(at=pc, instruction_pc=prev.pc, instruction_bits=prev.bits, instruction_bytes=prev.size)
        if name == 'rxp_publish':
            c.need(self.active is not None and self.pre_owner is not None, 'No ordered scheduler cuts')
            ret['a0'] = self.reg(10)
            self.published, self.at_return = self.cut(), self.source()
            self.events.append('scheduler-return')
        else:
            c.need(r.rd(self.u, self.src_id, 2) == c.ID, 'No actual ID retirement at free return')
            self.events.append('free-return')
        call['return'] = ret
        self.pending = None

    def step(self, u, pc, size, ctx):
        if pc == r.STOP:
            return                         # run_public checks the actual edge to this sentinel
        prev, jump = self.op, self.jump
        # The exact CODE is mapped RX by r.Guest. Decode without a hardcoded
        # return PC, ra-4 guess, or the emulator callback's instruction length.
        self.op = decode(self.code, CODE, pc)
        self.jump = self.op.jump(self.reg)
        self.pc = pc
        if pc == PUBLIC:
            c.need(prev is None and not self.entries and self.reg(1) == r.STOP and self.reg(10) == 0,
                   'Not a direct invocation at the lane-0 public fixture entry')
            self.entries.append(pc)
            if self.view.detour:
                c.need(self.op == self.view.detour, 'Unexpected live detour')
        if pc in self.worker:
            c.need(self.op == self.worker[pc], 'Instruction is not a boundary in the admitted worker')
            if self.pending is not None:
                self._helper_return(pc, prev, jump)
            elif self.view.detour and pc == self.view.entry:
                c.need(prev == self.view.detour and jump == Jump(pc, 0) and self.entries == [PUBLIC]
                       and self.reg(1) == r.STOP and self.reg(10) == 0, 'No executed public-to-source detour')
                self.entries.append(pc)
            elif pc != PUBLIC:
                c.need(prev is not None and prev.pc in self.worker, 'Unexpected worker entry edge')
        elif pc in _TARGET:
            self._helper_entry(_TARGET[pc], pc, prev, jump)
        elif pc != PUBLIC:
            c.need(not PUBLIC < pc < PUBLIC_END and self.pending is not None,
                   f'Control left the worker without an admitted helper edge at {pc:#x}')

        if pc not in _TARGET:
            # Reuse the native hart service and actual writer/fence witnesses.
            # Do NOT use r.Guest's legacy ra-4 call logging at the two entries.
            r.Guest.step(self, u, pc, size, ctx)
        if pc == r.WRITER:
            c.need(self.pending == 'rxp_publish' and self.writer_target is None
                   and self.reg(10) == self.dest_slot, 'Writer targeted the wrong host slot')
            self.writer_target = self.reg(10)
        d = self.copies
        if self.active is None and d.control & 2 and d.post_reads == 1:
            c.need(self.pending == 'rxp_publish' and 'return' not in self.calls['rxp_publish']
                   and d.done & 8 and d.launches == 1 and not (d.finished or d.copies or self.slots),
                   'Early ACTIVE/DONE cut is not inside a pending native scheduler call')
            self.active, self.active_source = self.cut(), self.source()
            self.early = dict(pc=pc, control=d.control, done=d.done, post_reads=d.post_reads,
                              pending_target=self.calls['rxp_publish']['target'])

    def fifo_io(self, u, op, addr, size, value, _ctx):
        enc = self.op.access() if self.op else None
        read = op == UC_MEM_READ
        c.need(self.op is not None and self.op.pc in self.worker and self.pending is None
               and enc is not None and enc[1] == size and enc[0].startswith('l' if read else 's'),
               f'Unbound primary FIFO/cursor access at {addr:#x}')
        epoch = ('after-free' if 'return' in self.calls.get('rxp_free', {}) else
                 'after-publish' if 'return' in self.calls.get('rxp_publish', {}) else 'worker')
        if not read:
            c.need(epoch == 'after-free', 'FIFO/cursor store before real free return')
            if addr == self.src_item+10:
                self.events.append('fifo-owner-clear')
        actual = r.rd(u, addr, size) if read else value & ((1 << (8*size))-1)
        self.ops.append((self.op.pc, enc[0], addr, size, actual, epoch))

    def shared(self, u, op, addr, size, value, ctx):
        if self.dest_slot <= addr < self.dest_slot + c.SLOT:
            c.need(self.pending == 'rxp_publish', 'Host store outside native scheduler call')
            if addr == self.dest_slot:
                self.pre_owner_source = self.source()
        else:
            c.need(self.pending == 'rxp_free' and addr == self.src_id,
                   f'Unexpected write outside singleton host slot/free-ID cell: {addr:#x}')
        super().shared(u, op, addr, size, value, ctx)

    def host_io(self, u, op, addr, size, value, ctx):
        c.need(self.pending == 'rxp_publish', 'Host adapter access outside native scheduler call')
        super().host_io(u, op, addr, size, value, ctx)


def capture(view, head, marker):
    """Private runner for the already bound view; return raw live cuts and evidence."""
    d = _Matched(view, head, marker)
    u, owner = d.u, d.src_item+10
    before, unowned = d.cut(), d.source()
    src_bytes = _bytes(u, d.src_buf, 0x800)
    next_item = FIFO[0] + c.next_index(FIFO_INDEX)*c.ITEM
    off_call = d.run_public()
    off_ops, d.ops = d.ops, []
    c.need([x[1:] for x in off_ops] == _fifo_spec(FIFO_CURSOR[0], d.src_item, next_item, False)
           and d.source() == unowned and d.cut() == before and not d.copies.launches
           and not any((d.calls, d.events, d.io, d.sem, d.slots, d.writes, d.in_calls, d.chip)),
           'Unowned FIFO call was not inert')
    r.put(u, owner, c.FLAGS | 1, 1)            # only producer ownership bit, never host completion
    owned = d.source()
    on_call = d.run_public()
    c.need(set(d.calls) == set(HELPERS) and all('return' in call for call in d.calls.values())
           and d.active is not None and d.pre_owner is not None and d.published is not None
           and d.cut() == d.published and d.pre_owner_source == d.at_return
           and not (d.in_calls or d.chip), 'Missing live cuts/returns or unexpected upstream execution')
    retired = d.source()
    c.check_source(FIFO_INDEX, unowned, owned, d.active_source, d.at_return, retired)
    c.check_publication(head, marker, before, d.active, d.pre_owner, d.published)

    pub, free = (d.calls[n] for n in ('rxp_publish', 'rxp_free'))
    payload = ((d.src_buf & 0x3fffffff) | 0x80000000) + 0x80
    id_stores = [row[2:] for row in d.writes]
    c.need(pub['args'] == [payload, c.WIRE_LEN, 0, c.FLOW, c.REASON, 8, c.WIRE_LEN, 1, c.META]
           and pub['return']['a0'] == 0 and free['args'] == [c.ID] and id_stores == [[d.src_id, 2, c.ID]]
           and d.copies.launches == d.copies.copies == 1
           and d.copies.completed == [[payload, c.DMA_ADDR, c.WIRE_LEN]]
           and d.sem == [['request', 3, 24], ['grant', 3, 24], ['release', 3, 24]]
           and [row[2:] for row in d.io if row[1] == 'w'] == [[0x188, c.next_index(head)]],
           'Wrong scheduler ABI, copy, semaphore, producer credit or free-ID store')
    c.need(d.writer_target == d.dest_slot and [row[:2] for row in d.slots] == [[head, off] for off in (8, 4, 0)]
           and d.events == _ORDER
           and [x[1:] for x in d.ops] == _fifo_spec(FIFO_CURSOR[0], d.src_item, next_item, True),
           'Wrong native access widths/values or copy, publish, and retirement ordering')
    c.need(_bytes(u, FIFO[1], c.N*c.ITEM) == c.EMPTY_ITEM*c.N and r.rd(u, FIFO_CURSOR[1], 2) == 0
           and _bytes(u, d.src_buf, 0x800) == src_bytes and _bytes(u, r.DEST-c.PAGE, c.PAGE) == b'\x3c'*c.PAGE
           and _bytes(u, r.FREE_IDS, 32768) == b'\xff'*32766 + pack('<H', c.ID),
           'Adjacent FIFO, backing, guard, or free-ID corruption')
    cuts = dict(unowned=before, active_done=d.active, pre_owner=d.pre_owner, published=d.published)
    # Compare targets, sizes, values, and event order. The call/return witnesses
    # and the instruction PCs below are deliberately not part of this projection.
    effects = dict(publish=(pub['target'], pub['args'], pub['return']['a0']), free=(free['target'], free['args']),
                   lane=0, fifo_index=FIFO_INDEX, fifo_next=retired.cursor,
                   fifo_ops={'unowned': [x[1:] for x in off_ops], 'owned': [x[1:] for x in d.ops]},
                   copy=d.copies.completed, order=d.events, id_stores=id_stores, semaphore=d.sem,
                   writer_target=d.writer_target, counter_words=retired.counters,
                   host_stores=[(r.RINGS[0] + slot*c.SLOT + off, 4, v) for slot, off, v in d.slots],
                   host_io=[(rw, r.MMIO + off, 4, v) for _, rw, off, v in d.io])
    return cuts, dict(gp=d.gp, calls={'unowned': off_call, 'owned': on_call}, helpers=d.calls,
                      fifo_instruction_pcs={'unowned': [x[0] for x in off_ops], 'owned': [x[0] for x in d.ops]},
                      early_pending=d.early, effects=effects,
                      cuts={key: dict(descriptor=cut.slot(head).hex(), producer=cut.producer,
                                      ring_sha256=digest(cut.ring), page_sha256=digest(cut.page))
                            for key, cut in cuts.items()})
