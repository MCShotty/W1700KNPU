"""RV32 side of the verifier; called only with stage_views-checked inputs."""
from hashlib import sha256
from struct import pack

from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from many_fifo import r                 # checkpoint path setup; not Many.prepare/execute
from slow_rx import FIFO, FIFO_BASE, FIFO_CURSOR

import primary_linux_checks as c

WORK, OWNER_TEST, CALL_RETURN, FREE_RETURN = 0x8400a3f6, 0x8400a460, 0x8400a574, 0x8400a590
WORK_END = 0x8400a5fa
FIFO_INDEX = 73                  # deliberately not the Linux/firmware host ring index
STATS_FIELDS = (0x14, 0x24, 0x28, 0x2c, 0x30, 0x6c)


def _bytes(u, addr, size):
    return bytes(u.mem_read(addr, size))


class _Primary(r.Guest):
    def __init__(self, code, data, head, marker):
        super().__init__(code, data)
        # Guest.cut is a stage-mode flag; this primary-only fixture uses the cut() snapshot method.
        del self.cut
        self.phase, self.hart = 'primary', 3
        self.head = head
        self.src_item = FIFO[0] + FIFO_INDEX*c.ITEM
        self.src_buf = r.POOL + 0x800*c.ID
        self.src_id = r.FREE_IDS + 0x7ffe
        self.dest_slot = r.RINGS[0] + head*c.SLOT
        self.idx = r.MMIO + 0x188
        self.at_entry, self.scheduler_returns, self.free_returns = [], [], []
        self.fifo_reads, self.fifo_writes = [], []
        self.active = self.active_source = self.pre_owner = self.published = self.at_return = None
        self.early_pc = None
        self.packet = c.wire(marker)
        u = self.u
        c.need((r.CODE, r.SITE, r.FREE) == (0x84000000, 0x8400f8be, 0x84004d0e)
               and tuple(FIFO_BASE) == (0x3e902aa8, 0x3e901f48)
               and tuple(FIFO_CURSOR) == (0x3e902cec, 0x3e902aac)
               and tuple(r.PTR[:2]) == (0x3e901f04, 0x3e901f18), 'Not the catalogued primary ABI')
        # Explicit routine-local state, not cold boot, readiness or radio indications.
        for lane, base in enumerate(FIFO):
            u.mem_map(base, 0x2000, r.RW)
            u.mem_write(base, c.EMPTY_ITEM*c.N)
            r.put(u, FIFO_BASE[lane], base)
            r.put(u, FIFO_CURSOR[lane], FIFO_INDEX if lane == 0 else 0, 2)
        for j, addr in enumerate(r.PTR):
            r.put(u, addr, r.STATS + j*c.PAGE)
        for j, base in enumerate(r.RINGS):
            r.put(u, r.CACHE[j], base)
            r.put(u, r.MMIO+0x180+16*j, base & 0x3fffffff)
            r.put(u, r.MMIO+0x188+16*j, head if j == 0 else 19)
        # Only the posted DMA pointer is seeded, not any completion fields.
        r.put(u, self.dest_slot+12, c.DMA_ADDR)
        u.mem_map(r.DEST-c.PAGE, c.PAGE, r.RW)
        u.mem_write(r.DEST-c.PAGE, b'\x3c'*c.PAGE)
        u.mem_write(r.DEST, c.GUARD*c.PAGE)
        r.put(u, r.DATA+0x396c, r.POOL & 0x3fffffff)
        r.put(u, r.DATA+0x1ba8, 6)
        r.put(u, self.gp+0x7e0, r.FREE_IDS)
        r.put(u, self.gp+0x7d8, 0x3fff, 2)
        r.put(u, self.gp+0x7e4, 7)
        u.mem_write(r.FREE_IDS, b'\xff'*32768)
        u.mem_write(self.src_buf, pack('<I', c.META) + c.GUARD*(0x80-4)
                    + self.packet + c.GUARD*(0x800-0x80-c.WIRE_LEN))
        u.mem_write(self.src_item, c.item(False))
        for a in FIFO:
            u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.fifo_io, begin=a, end=a+c.N*c.ITEM-1)

    def cut(self):
        u = self.u
        return c.Cut(_bytes(u, r.RINGS[0], c.SLOT*c.N), _bytes(u, r.DEST, c.PAGE), r.rd(u, self.idx))

    def source(self):
        u = self.u
        return c.Source(_bytes(u, FIFO[0], c.N*c.ITEM), r.rd(u, FIFO_CURSOR[0], 2),
                        r.rd(u, self.gp+0x7d8, 2), r.rd(u, self.gp+0x7e4), r.rd(u, self.src_id, 2),
                        tuple(r.rd(u, r.STATS+off) for off in STATS_FIELDS))

    def step(self, u, pc, size, ctx):
        super().step(u, pc, size, ctx)
        reg = lambda n: u.reg_read(r.R[n])
        if pc == WORK:
            self.at_entry.append((pc, reg(10)))
        elif pc == r.SITE:
            c.need(reg(1) == CALL_RETURN and len(self.publications) == 1, 'Wrong primary scheduler call site/count')
        elif pc == r.WRITER:
            c.need(reg(10) == self.dest_slot, 'Writer selected a different host slot')
        elif pc == CALL_RETURN:
            c.need(len(self.publications) == 1 and not self.scheduler_returns and self.pre_owner is not None,
                   'Unexpected scheduler return edge')
            self.scheduler_returns.append((pc, reg(10)))
            self.published, self.at_return = self.cut(), self.source()
            self.events.append('scheduler-return')
        elif pc == r.FREE:
            c.need(reg(1) == FREE_RETURN and self.scheduler_returns == [(CALL_RETURN, 0)],
                   'Free did not follow the successful primary scheduler return')
        elif pc == FREE_RETURN:
            c.need(self.returned == [c.ID] and r.rd(u, self.src_id, 2) == c.ID, 'Source free did not retire the ID')
            self.free_returns.append(pc)
            self.events.append('free-return')
        d = self.copies
        if self.active is None and d.control & 2 and d.post_reads == 1:
            c.need(d.done & 8 and not d.finished and not d.copies and self.publications
                   and not (self.scheduler_returns or self.slots or self.returned), 'Not a pending scheduler/copy cut')
            self.active, self.active_source, self.early_pc = self.cut(), self.source(), pc

    def shared(self, u, op, a, size, value, ctx):
        off = a-self.dest_slot
        if 0 <= off < c.SLOT:
            c.need(size == 4 and off in (0, 4, 8) and self.copies.finished and self.copies.copies == 1
                   and not self.copies.control & 2, 'Unexpected host store or writer before DMA completion')
            if off == 0:
                c.need(value & 1 and self.pre_owner is None, 'Repeated or unowned publication')
                self.pre_owner = self.cut()            # Unicorn write hook: store has not executed
            val = value & 0xffffffff
            self.slots.append([self.head, off, val])
            self.events.append({0: 'owner', 4: 'info', 8: 'extra'}[off])
        else:
            c.need((a, size, value & 0xffff) == (self.src_id, 2, c.ID),
                   f'Unexpected shared store at {a:#x} (including secondary FIFO or other ring)')
            super().shared(u, op, a, size, value, ctx)

    def host_io(self, u, op, a, size, value, ctx):
        c.need(size == 4 and (a == self.idx or (op == UC_MEM_READ and a == r.MMIO+0x180)),
               f'Unexpected host-adapter access at {a:#x}')
        super().host_io(u, op, a, size, value, ctx)

    def fifo_io(self, u, op, a, size, value, _):
        if op == UC_MEM_READ:
            self.fifo_reads.append((self.pc, a, size, r.rd(u, a, size)))
        else:
            c.need(self.free_returns == [FREE_RETURN], 'Primary slot modified before source return')
            self.fifo_writes.append((self.pc, a-self.src_item, size, value & ((1 << (8*size))-1)))
            if a == self.src_item+10:
                self.events.append('fifo-owner-clear')


def capture(views, name, head, marker):
    """Authenticate the loader-view tuple, then capture one lane-0 singleton."""
    from stage_views import NAMES, check

    c.need(name in NAMES, 'Unknown loader view')
    views, _proof = check(views)
    code, data = views[NAMES.index(name)]
    d = _Primary(code, data, head, marker)
    u = d.u
    src_bytes = _bytes(u, d.src_buf, 0x800)
    before, unowned = d.cut(), d.source()
    owner_addr = d.src_item+10
    d.call(WORK, [0], count=60000)         # void ABI; a0 on outer return is not a result
    c.need(d.at_entry == [(WORK, 0)] and d.fifo_reads == [(OWNER_TEST, owner_addr, 1, c.FLAGS)]
           and d.source() == unowned and d.cut() == before and not d.copies.launches
           and not any((d.events, d.io, d.sem, d.fifo_writes, d.in_calls)), 'Unowned primary slot was not retained')
    d.fifo_reads.clear()
    r.put(u, owner_addr, c.FLAGS | 1, 1)  # sole primary producer action after setting the fields
    owned = d.source()
    d.call(WORK, [0], count=60000)
    c.need(d.at_entry == [(WORK, 0)]*2 and d.scheduler_returns == [(CALL_RETURN, 0)]
           and d.free_returns == [FREE_RETURN] and not d.in_calls and not d.chip
           and d.cut() == d.published and d.active is not None and d.pre_owner is not None,
           'Missing live cuts or unexpected indication/secondary consumption')
    c.check_source(FIFO_INDEX, unowned, owned, d.active_source, d.at_return, d.source())
    c.check_publication(head, marker, before, d.active, d.pre_owner, d.published)
    source = ((d.src_buf & 0x3fffffff) | 0x80000000) + 0x80
    c.need(d.publications == [[CALL_RETURN-4, [source, c.WIRE_LEN, 0, c.FLOW, c.REASON,
                                             8, c.WIRE_LEN, 1, c.META]]]
           and d.copies.launches == d.copies.copies == 1
           and d.copies.completed == [[source, c.DMA_ADDR, c.WIRE_LEN]]
           and d.sem == [['request', 3, 24], ['grant', 3, 24], ['release', 3, 24]]
           and [j[2:] for j in d.io if j[1] == 'w'] == [[0x188, c.next_index(head)]],
           'Wrong scheduler ABI, copy, semaphore or firmware producer write')
    c.need([off for _, off, _ in d.slots] == [8, 4, 0]
           and d.events == ['publish-call', 'writer', 'extra', 'info', 'fence', 'owner', 'fence', 'index',
                            'scheduler-return', 'free', 'id', 'free-return', 'fifo-owner-clear'],
           'Wrong copy/publication/retirement order')
    reads = [j for j in d.fifo_reads if j[0] == OWNER_TEST]
    c.need(reads == [(OWNER_TEST, owner_addr, 1, c.FLAGS | 1),
                     (OWNER_TEST, FIFO[0]+c.next_index(FIFO_INDEX)*c.ITEM+10, 1, 0)]
           and d.fifo_writes == [(0x8400a492, 0, 4, 0xffffffff), (0x8400a494, 4, 4, 0),
                                 (0x8400a498, 8, 2, 0), (0x8400a49c, 11, 1, 0), (0x8400a4b2, 10, 1, 0)]
           and _bytes(u, FIFO[1], c.N*c.ITEM) == c.EMPTY_ITEM*c.N
           and r.rd(u, FIFO_CURSOR[1], 2) == 0
           and _bytes(u, d.src_buf, 0x800) == src_bytes
           and _bytes(u, r.DEST-c.PAGE, c.PAGE) == b'\x3c'*c.PAGE
           and _bytes(u, r.FREE_IDS, 32768) == b'\xff'*32766 + pack('<H', c.ID), 'FIFO widths or source/guard corruption')
    cuts = {'unowned': before, 'active_done': d.active, 'pre_owner': d.pre_owner, 'published': d.published}
    report = dict(entry=WORK, lane=0, fifo_index=FIFO_INDEX, input_record=c.item(True).hex(),
                  unmoved_on_unowned_call=True, scheduler=d.publications, scheduler_returns=d.scheduler_returns,
                  free_id=d.returned[0], fifo_next=d.source().cursor, primary_stores=d.fifo_writes,
                  early_pc=d.early_pc, copy=d.copies.completed, order=d.events,
                  cuts={k: dict(descriptor=v.slot(head).hex(), producer=v.producer,
                                ring_sha256=sha256(v.ring).hexdigest(), page_sha256=sha256(v.page).hexdigest())
                        for k, v in cuts.items()})
    return cuts, report
