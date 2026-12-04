"""Run the r7 ARM64 poll on cuts captured by primary_linux_rv, not fabricated completions."""
from hashlib import sha256
from struct import unpack

import many_linux as l                   # use Host's build, not its multi-fragment rx()
import primary_linux_checks as c

MASK = (1 << 64) - 1
QID, QSIZE = 19, 128
CONSUMER_REG = 0x30d18c
CODE_MARKS = ('mt76_npu_rx_poll', 'mt76_npu_io_admit', 'mt7996_queue_rx_skb',
              'mt7996_mac_fill_rx', 'mt76_rx', 'mt76_rx_poll_complete', 'mt76_rx_complete',
              'mt76_rx_convert', c.REFILL)


def _read(u, addr, length):
    return bytes(u.mem_read(addr, length))


class _Machine:
    def __init__(self, b):
        self.u = u = l.Uc(l.UC_ARCH_ARM64, l.UC_MODE_ARM)
        self.sp, self.end = l.STACK + 0x7f00, l.radio.l.END
        base, vmem, shift, stride = b.layout[:4]
        vas = tuple((base + delta) & MASK for delta in (0x41000000, 0x41009080))
        pages = tuple((vmem + (((v-base) & MASK) >> shift)*stride) & MASK for v in vas)
        self.va = vas[0]
        self.backing = tuple(sorted({a & ~(c.PAGE-1) for a in vas + pages}))
        c.need(self.va % c.PAGE == 0 and len({v >> shift for v in vas}) == 2, 'Unexpected r7 page geometry')
        maps = dict(b.pages)
        for a, body in b.kernel_regions:
            for p in range(a & ~4095, (a+len(body)+4095) & ~4095, c.PAGE):
                maps[p] = 5
        ram = (l.HW, 0x40800000, 0x40900000, 0x40a00000, l.DMA, l.REGMAP, 0x40f00000,
               l.SKB, l.TASK, l.OBS, c.COPY_OUT, *self.backing)
        for a, n in ((l.DEV, 65536), (l.ENTRIES, 0x5000), (l.RING, 0x3000), (l.STACK, 0x8000),
                     *((p, c.PAGE) for p in ram)):
            for p in range(a, a+n, c.PAGE):
                c.need(maps.get(p, 3) == 3, 'ARM64 fixture mapping collision')
                maps[p] = 3
        for p in (*range(l.radio.l.SERV, l.radio.l.SERV+65536, c.PAGE), self.end):
            c.need(maps.get(p, 5) == 5, 'ARM64 service mapping collision')
            maps[p] = 5
        for a, perms in maps.items():
            u.mem_map(a, c.PAGE, perms)
        for a, body in b.segments + b.kernel_regions:
            u.mem_write(a, body)
        u.reg_write(l.ar.UC_ARM64_REG_SP_EL0, l.TASK)
        self.q = l.DEV + 13416 + QSIZE*QID
        self.napi = l.DEV + 0x960 + 496*QID
        self.protected = ((self.q, QSIZE), (l.ENTRIES, c.ENTRY*c.N), (l.RING, c.SLOT*c.N),
                          (l.SKB, c.PAGE), (self.va, c.PAGE),
                          *((p, c.PAGE) for p in self.backing if p != self.va))

    def reg(self, i):
        return self.u.reg_read(l.A[i])

    def enter(self, pc, args):
        u = self.u
        for i, val in enumerate(args):
            u.reg_write(l.A[i], val)
        u.reg_write(l.A[30], self.end)
        u.reg_write(l.SP, self.sp)
        u.reg_write(l.PC, pc)

    def call(self, pc, args):
        self.enter(pc, args)
        self.u.emu_start(pc, self.end, count=60000)
        c.need(self.u.reg_read(l.PC) == self.end and self.u.reg_read(l.SP) == self.sp,
               f'ARM64 setup or observer failed to return from {pc:#x}')
        return self.reg(0)

    def memory(self):
        q, entries, ring, skb, page, *rest = (_read(self.u, a, n) for a, n in self.protected)
        return c.HostMemory(q, entries, ring, skb, page, tuple(rest))


class HostFrontier:
    def __init__(self, tmp):
        self.build = b = l.Host(tmp)
        from allocator_witness import layout
        self.shinfo = layout(tmp, l.radio)
        c.need(self.shinfo['bytes'] == b.layout[17] and c.POST_LEN + self.shinfo['bytes'] <= c.ALLOC,
               'Wrong allocator-owned suffix')
        b.identity['primary_allocator_layout'] = self.shinfo
        c.need(len(b.layout) > 15 and tuple(b.layout[2:4]) == (12, 64)
               and (b.layout[12], b.layout[6], b.layout[10]) == (112, 116, 2696)
               and 0 <= b.layout[15] <= c.PAGE-8 and l.COPY_OUT == c.COPY_OUT,
               'Not the catalogued ARM64 receive layout')
        c.need(set(CODE_MARKS + ('many_post', 'many_view', 'sg_skb')) <= b.s.keys()
               and set(c.POLL_SERVICES) <= set(b.services.values()) and 'many_fixture' in b.identity
               and 'skb_pull' in b.native and set(b.copy) == {'skb_copy_bits', '__memcpy', '__pi_memcpy_generic'},
               'Incomplete identified r7 build/helper set')
        self.mapped_identity = None

    def exercise(self, head, marker, cuts):
        c.check_publication(head, marker, *(cuts[k] for k in ('unowned', 'active_done', 'pre_owner', 'published')))
        cases = [(k, 'posted') for k in ('unowned', 'active_done', 'pre_owner', 'published')]
        cases += [('published', mode) for mode in ('no-credit', 'no-buffer')]
        return [self._poll(head, marker, cuts[key], key, mode) for key, mode in cases]

    def _poll(self, head, marker, cut, cut_name, mode):
        b = self.build
        m = _Machine(b)
        u, s, va = m.u, b.s, m.va
        if self.mapped_identity is None:
            self.mapped_identity = {}
            for name, (addr, z) in {**{k: s[k] for k in CODE_MARKS},
                                     'skb_pull': b.native['skb_pull'], **b.copy}.items():
                c.need(z > 0, f'Missing measured code for {name}')
                h = sha256(_read(u, addr, z)).hexdigest()
                if name in b.copy:
                    c.need(h == b.identity['copy_functions'][name]['sha256'], 'Changed Linux copy helper bytes')
                self.mapped_identity[name] = dict(entry=addr, size=z, sha256=h)

        ep = l.ENTRIES + c.ENTRY*head
        target = c.next_index(head)
        # Use the catalogue's supported n=2, posted=1 typed setup. The extra
        # entry is setup scratch, never credited; remove it and install the
        # *whole* firmware ring image before allowing the poll to execute.
        c.need(m.call(s['many_post'][0], (b.ops, head, 2, 1, 1)) == m.napi, 'Typed r7 posting failed')
        u.mem_write(l.ENTRIES+c.ENTRY*target, bytes(c.ENTRY))
        c.need((l.rd(u, m.q+44, 2), l.rd(u, m.q+52)) == (head, 1)
               and (l.rd(u, ep, 8), l.rd(u, ep+16, 8), l.rd(u, ep+32, 2)) == (va, c.DMA_ADDR, c.POST_LEN),
               'Typed seed did not leave one posted singleton buffer')
        c.need(all(not l.rd(u, l.ENTRIES+c.ENTRY*i, 8) for i in range(c.N) if i != head),
               'A second buffer is posted in the singleton seed')
        u.mem_write(l.RING, cut.ring)
        u.mem_write(va, cut.page)
        if mode == 'no-credit':
            l.put(u, m.q+52, 0, 4)
        elif mode == 'no-buffer':
            l.put(u, ep, 0, 8)
        before = m.memory()
        full = bool(cut.slot(head)[0] & 1) and mode == 'posted'
        start = s['mt76_npu_rx_poll'][0]
        marks = {s[k][0]: k for k in CODE_MARKS}
        trace, services, credit, path = [], [], [], []
        front, last, pull, alloc = None, 0, None, None
        pulled, built, callbacks = 0, 0, 0
        descriptor = l.RING + c.SLOT*head
        info = int.from_bytes(cut.slot(head)[4:8], 'little')

        def inside(pc, name):
            a, z = s[name]
            return a <= pc < a+z

        def ring(_u, op, addr, size, _value, _ctx):
            c.need(op == l.UC_MEM_READ and size == 4 and addr in (descriptor, descriptor+4),
                   f'Unexpected ARM64 descriptor access at {addr:#x}')
            trace.append('ctrl' if addr == descriptor else 'info')

        def reject_write(_u, _op, addr, _size, _value, _ctx):
            raise c.HandoffError(f'Retained poll wrote protected memory at {addr:#x}')

        def step(vm, pc, sz, _):
            nonlocal last, pull, alloc, front, pulled, built, callbacks
            prev, last = last, pc
            if alloc is not None and pc == alloc:
                c.need(m.reg(0) == l.SKB and l.rd(u, l.SKB+b.layout[15], 8) == va,
                       'Typed skb initializer did not return this head')
                built += 1
                alloc = None
            if pull is not None:
                ra, a, z = pull
                if pc == ra:
                    c.need(a <= prev < a+z and m.reg(0) == va+c.PULL
                           and l.rd(u, l.SKB+b.layout[12]) == c.WIRE_LEN-c.PULL
                           and l.rd(u, l.SKB+b.layout[6]) == 0, 'Wrong native skb_pull return')
                    pulled += 1
                    pull = None
                else:
                    c.need(a <= pc < a+z, 'Control escaped native skb_pull before return')
            if pc in marks:
                name = marks[pc]
                path.append((name, pc))
                if name == c.REFILL:
                    front = name, pc
                    vm.emu_stop()
                    return
                if name == 'mt7996_queue_rx_skb':
                    c.need(full and built == 1 and inside(prev, 'mt76_npu_rx_poll')
                           and l.rd(u, prev) & 0xfffffc1f == 0xd63f0000 and m.reg(30) == prev+4
                           and tuple(m.reg(i) for i in range(3)) == (l.DEV, QID, l.SKB)
                           and l.STACK <= m.reg(3) <= l.STACK+0x8000-4 and l.rd(u, m.reg(3)) == info,
                           'Not the real poll callback with published metadata')
                    callbacks += 1
            if inside(pc, 'mt76_npu_rx_poll') and l.rd(u, pc) == 0xd50331bf:
                trace.append('dmb')
            if pc not in b.services:
                if not full:
                    c.need(pc not in forbidden, 'Retained poll entered packet-processing code')
                return
            name = b.services[pc]
            c.need(full, f'Retained poll entered Linux service {name}')
            services.append(name)
            x0, x1, x2, x3 = (m.reg(i) for i in range(4))
            ra = m.reg(30)
            if name == '__dma_sync_single_for_cpu':
                c.need((x0, x1, x2, x3) == (l.DMA, c.DMA_ADDR, c.POST_LEN, 2)
                       and trace == ['ctrl', 'dmb', 'info'], 'Wrong DMA sync or sync before admission')
            elif name == 'napi_build_skb':
                c.need((x0, x1) == (va, c.ALLOC) and services == list(c.POLL_SERVICES[:2]) and ra == prev+4,
                       'Wrong linear allocation edge')
                alloc = ra
                # __finalize_skb_around zeros this prefix before sg_skb sets dataref.
                u.mem_write(va + c.POST_LEN, bytes(self.shinfo['dataref']))
                u.reg_write(l.A[0], l.SKB)
                u.reg_write(l.A[1], va)
                u.reg_write(l.PC, s['sg_skb'][0])
                return
            elif name == 'skb_pull':
                c.need((x0, x1) == (l.SKB, c.PULL) and inside(prev, 'mt7996_mac_fill_rx')
                       and callbacks == 1 and ra == prev+4, 'Wrong pull call from radio parser')
                a, z = b.native[name]
                pull = ra, a, z
                u.reg_write(l.PC, a)
                return
            elif name == 'regmap_write':
                c.need((x0, x1, x2) == (l.REGMAP, CONSUMER_REG, target) and not credit
                       and l.rd(u, m.q+44, 2) == target and l.rd(u, m.q+52) == 0 and not l.rd(u, ep, 8),
                       'Wrong consumer credit or page still owned by queue')
                credit.append(x2)
            elif name == c.DELIVERY:
                c.need((x0, x1, x2) == (l.HW, 0, l.SKB) and inside(prev, 'mt76_rx_complete')
                       and ra == prev+4 and l.rd(u, prev) & 0xfc000000 == 0x94000000
                       and l.STACK <= x3 <= l.STACK+0x8000-16 and l.rd(u, x3, 8) == l.rd(u, x3+8, 8) == x3,
                       'Not the mac80211 handoff call from mt76_rx_complete')
                front = name, pc
                vm.emu_stop()             # no mac80211 acceptance is modeled
                return
            else:
                raise c.HandoffError(f'Unmodeled singleton service {name}')
            u.reg_write(l.A[0], 0)
            u.reg_write(l.PC, ra)

        forbidden = ({a for a, _ in b.native.values()} | {a for a, _ in b.copy.values()}
                     | {s[k][0] for k in ('sg_skb', 'mt7996_queue_rx_skb', 'mt7996_mac_fill_rx')})
        hooks = [u.hook_add(l.UC_HOOK_CODE, step),
                 u.hook_add(l.UC_HOOK_MEM_READ | l.UC_HOOK_MEM_WRITE, ring,
                            begin=l.RING, end=l.RING+c.SLOT*c.N-1)]
        if not full:
            hooks.extend(u.hook_add(l.UC_HOOK_MEM_WRITE, reject_write, begin=a, end=a+n-1)
                         for a, n in m.protected)
        try:
            m.enter(start, (m.napi, 1))
            u.emu_start(start, m.end, count=70000)
        finally:
            for hook in hooks:
                u.hook_del(hook)
        c.need(front is not None and u.reg_read(l.PC) == front[1] and pull is None and alloc is None,
               'Poll did not stop at a named frontier')
        after = m.memory()
        linear = None
        if full:
            c.need(front[0] == c.DELIVERY and callbacks == built == pulled == 1,
                   'Missing successful native radio/linear skb path')
            linear = self._readback(m)
            c.need(m.memory() == after, 'Post-frontier observation changed queue or skb backing')
        observed = c.Poll(front[0], tuple(trace), tuple(services), tuple(credit), linear)
        c.check_poll(head, marker, cut, va, mode, before, after, observed)
        row = dict(cut=cut_name, mode=mode, result='retained' if linear is None else 'skb',
                   frontier=front[0], frontier_pc=front[1], trace=trace, services=services,
                   credit=credit, before_tail_queued=before.tail_count, after_tail_queued=after.tail_count,
                   before_buf=int.from_bytes(before.entry(head)[:8], 'little'),
                   after_buf=int.from_bytes(after.entry(head)[:8], 'little'), native_path=path)
        if linear is not None:
            eth = linear.output[:c.WIRE_LEN-c.PULL]
            row['skb'] = dict(typed=linear.typed, head=linear.head_pointer, memcpy=linear.copies,
                              ethernet_hex=eth.hex(), ethernet_sha256=sha256(eth).hexdigest(), bytes=len(eth))
        return row

    def _readback(self, m):
        b, u = self.build, m.u
        m.call(b.s['many_view'][0], (l.SKB, l.OBS))
        typed = unpack('<9Q', _read(u, l.OBS, 72))
        head = l.rd(u, l.SKB+b.layout[15], 8)
        calls, ranges = [], tuple(b.copy.values())

        def readback(_u, pc, _sz, _ctx):
            c.need(any(a <= pc < a+z for a, z in ranges), 'Readback left the measured kernel code')
            if pc == b.copy['__memcpy'][0]:
                calls.append(tuple(m.reg(i) for i in range(3)))

        u.mem_write(c.COPY_OUT, c.GUARD*c.PAGE)
        hook = u.hook_add(l.UC_HOOK_CODE, readback)
        try:
            c.need(m.call(b.copy['skb_copy_bits'][0], (l.SKB, 0, c.COPY_OUT, c.WIRE_LEN-c.PULL)) == 0,
                   'Linux skb_copy_bits rejected the delivered skb')
        finally:
            u.hook_del(hook)
        return c.Linear(typed, head, tuple(calls), _read(u, c.COPY_OUT, c.PAGE))
