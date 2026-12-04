"""Pinned post-WA witnesses. No loader, send, poll helper, or later edge executes."""
from start_native import Refusal, branch_target, move, need

INIT = 'mt7996_mcu_init_firmware'
POLL = '____mt76_poll_msec'
WA = 'mediatek/mt7996/mt7996_wa.bin'
POLL_FIELDS = ('reg', 'mask', 'target', 'timeout', 'tick_ms')
R7_RADIO_SHA = '257f54d17723c75dd3508550e838f73b12e5459d9c5ef446a8fb0e693b2e525d'
R7_CHIP, R7_7996, R7_7993, R7_JOIN, R7_POLL = 0x12d24, 0x12d34, 0x12f2c, 0x12f30, 0x12f48
R7_RESTART_BL, R7_RESTART_POLL = 0x13268, 0x13288
R7_ID_BASE, R7_ID_OFFSET = 0x4000, 0x275c
OLD_WA, OLD_POLL = 0xff48, 0xffac


def named(name, base):
    return bool(name and (name == base or name.startswith(base + '.')))


def word_site(code, pc):
    return dict(code.site(pc), word=f'{code.word(pc):08x}')


def _poll_site(code, pc):
    site = code.site(pc)
    need(named(site['symbol'], INIT) and pc in code.calls(POLL) and code.rel[pc][0] == 283,
         f'unrecognized {POLL} BL at .text+{pc:#x}')
    return site


def _tbz_failure(code, call, exact):
    pc = call + 4
    need(pc not in code.rel and code.word(pc) == exact, 'changed post-poll TBZ w0,#0 failure gate')
    return dict(instruction=word_site(code, pc), predicate='w0[0] == 0',
                taken=code.site(branch_target(pc, exact)), fallthrough=code.site(pc+4), executed=False)


def _r7_wa(code):
    # Static anchors from the separately executed host witness (s10); the
    # generic literal is a candidate in a variant choice, not an observed load.
    hi, lo, sel, jump = 0x131b4, 0x131bc, 0x131cc, 0x131d0
    load, dest, fail = 0x12d18, 0xe180, 0x12d20
    extent = code.extent_at(R7_POLL)
    for pc, word in ((hi, 0x90000002), (lo, 0x91000042), (sel, 0x9a801042), (jump, 0x17fffece),
                     (0x12d10, 0x52800023), (load, 0x97ffed1a), (0x12d1c, 0x2a0003f4),
                     (fail, 0x35000b80)):
        need(code.extent_at(pc) == extent and code.word(pc) == word
             and (pc in (hi, lo) or pc not in code.rel), f'changed r7 WA/load anchor at .text+{pc:#x}')
    need(code.literal_sites(WA) == [code.site(hi)] and code.literal_matches(lo, (277,), WA),
         'changed r7 generic WA literal')
    a, b = (code.rel[pc] for pc in (hi, lo))
    need((a[0], b[0]) == (275, 277) and a[1]['st_shndx'] == b[1]['st_shndx']
         and a[1]['st_value'] + a[2] == b[1]['st_value'] + b[2], 'r7 WA relocations do not pair')
    need(branch_target(jump, code.word(jump)) == 0x12d08 and branch_target(load, code.word(load)) == dest
         and code.site(dest)['symbol'] == '__mt7996_load_ram' and code.extent_at(dest)[0] == dest,
         'unrecognized r7 WA loader edge')
    return dict(literal=WA, adrp=word_site(code, hi), add=word_site(code, lo), variant_select=word_site(code, sel),
                branch=word_site(code, jump), loader_block=code.site(0x12d08), wa_type=1,
                type_argument=word_site(code, 0x12d10), loader_call=word_site(code, load), callee=code.site(dest),
                failure_test=word_site(code, fail), on_nonzero=code.site(branch_target(fail, code.word(fail))),
                on_zero=code.site(R7_CHIP), loader_executed=False)


def _r7_cases(code):
    from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ
    from unicorn import UC_PROT_READ, UC_PROT_EXEC
    from unicorn import arm64_const as a

    base, dev, page = 0x14000000, 0x26000000, 4096
    ident = dev + R7_ID_BASE + R7_ID_OFFSET
    start, end = R7_CHIP & -page, (R7_POLL + 4 + page - 1) & -page
    cases = {}
    for part, arm, tail, target in ((0x7996, R7_7996, (R7_7996, R7_7996+4), 7),
                                    (0x7993, R7_7993, (R7_7993,), 3)):
        path = (*range(R7_CHIP, R7_7996, 4), *tail, *range(R7_JOIN, R7_POLL, 4))
        need(not any(pc in code.rel for pc in path), 'relocation in r7 poll argument path')
        u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        u.mem_map(base+start, end-start, UC_PROT_READ | UC_PROT_EXEC)
        u.mem_write(base+start, bytes(code.text[start:end]))
        u.mem_map(dev, 0x8000, UC_PROT_READ)
        u.mem_write(ident, (part << 16).to_bytes(4, 'little'))
        u.reg_write(a.UC_ARM64_REG_X19, dev)
        u.reg_write(a.UC_ARM64_REG_X21, dev+R7_ID_BASE)
        pcs, reads = [], []

        def insn(_, address, width, __):
            pc = address - base
            need(width == 4 and len(pcs) < len(path) and pc == path[len(pcs)],
                 f'unexpected r7 {part:#x} instruction at .text+{pc:#x}')
            pcs.append(pc)

        def load(_, op, address, width, value, data):
            need(not reads and (address, width) == (ident, 4), 'unexpected r7 chip input read')
            reads.append([address, width])

        u.hook_add(UC_HOOK_CODE, insn)
        u.hook_add(UC_HOOK_MEM_READ, load)
        try:
            u.emu_start(base+R7_CHIP, base+R7_POLL, timeout=500000, count=50)
        except UcError as err:
            raise Refusal(f'r7 {part:#x} argument block did not reach unexecuted poll: {err}') from err
        regs = [u.reg_read(getattr(a, f'UC_ARM64_REG_X{i}')) for i in range(6)]
        need(u.reg_read(a.UC_ARM64_REG_PC) == base+R7_POLL and tuple(pcs) == path and reads == [[ident, 4]]
             and regs == [dev, 0xe00f0, 7, target, 1000, 10], f'changed r7 {part:#x} poll argument boundary')
        cases[hex(part)] = dict(zip(POLL_FIELDS, regs[1:]), helper=POLL, pcs=pcs, stop=R7_POLL, reads=reads,
                                target_definition=word_site(code, arm))
    return cases


def ready_r7(code, rows):
    """Independently execute both part-ID arms starting at the static zero-return successor."""
    need(code.sha256 == R7_RADIO_SHA, 'not the selected r7 radio digest')
    site = _poll_site(code, R7_POLL)
    # The inventory's linear operands are diagnostics only (the BL has a join).
    need(sum(row['site'] == site and row['helper'] == POLL for row in rows) == 1, 'missing/duplicate r7 post-WA poll')
    wa = _r7_wa(code)
    gate = _tbz_failure(code, R7_POLL, 0x360020a0)
    restart = _poll_site(code, R7_RESTART_POLL)
    need(code.extent_at(R7_RESTART_POLL) == code.extent_at(R7_POLL) and code.word(R7_RESTART_BL) >> 26 == 37,
         'changed r7 restart-path anchors')
    for pc, value in ((R7_7996, 7), (R7_7993, 3)):
        need(move(code.word(pc)) == (3, 32, value, 0, None), 'changed r7 chip target definition')
    cases = _r7_cases(code)
    return dict({k: cases['0x7996'][k] for k in POLL_FIELDS}, site=site, helper=POLL, comparison_chip='0x7996',
                cases=cases, wa_load_edge=wa, post_poll_gate=gate,
                excluded_restart_poll=dict(site=restart, preceding_bl=word_site(code, R7_RESTART_BL), executed=False),
                scope='executed only the native chip check and argument setup; synthetic part ID, no load result or poll')


# The September call is anchored by its own ELF/receipt, never by the r7 PCs
# or operands. Use a small static interpreter from its WA xref. Direct branch
# predecessors can converge ahead of the call; the linear diagnostic row may
# miss a definition in one or both arms.
def _edges(code, pc, first, end):
    w = code.word(pc)
    rel = code.rel.get(pc)
    kind = rel[0] if rel else None
    dst = code.text_reloc(pc) if rel else branch_target(pc, w)
    cond = w & 0xff000010 == 0x54000000 or w & 0x7e000000 in (0x34000000, 0x36000000)
    if w >> 26 == 37 or w & 0xfffffc1f == 0xd63f0000:
        need(kind in (None, 283) and (dst is None or not first <= dst < end), 'unresolved historical call')
        shape, edges = 'call', (pc + 4,)
    elif w >> 26 == 5:
        need(kind in (None, 282), 'unresolved historical jump')
        if dst is not None and first <= dst < end:
            shape, edges = 'jump', (dst,)
        else:
            need((rel and rel[1].name and rel[1]['st_shndx'] == 'SHN_UNDEF' and not rel[2])
                 or any(start == dst for _, start, _ in code.funcs), 'unresolved historical tail jump')
            shape, edges = 'exit', ()
    elif cond:
        need(kind in (None, 279, 280) and dst is not None, 'unresolved historical conditional edge')
        shape, edges = 'cond', (dst, pc+4)
    elif w & 0xfffffc1f == 0xd65f0000 or w in (0xd65f0bff, 0xd65f0fff):
        shape, edges = 'exit', ()
    else:
        need((w & 0x1c000000 != 0x14000000 or w & 0xff000000 == 0xd5000000)
             and kind not in (279, 280, 282, 283), 'unsupported historical transfer')
        shape, edges = 'next', (pc+4,)
    need(all(first <= x < end and not x % 4 for x in edges), 'historical edge escapes function')
    return shape, edges


def _writes(w, r):
    rd, rn = w & 31, (w >> 5) & 31
    if w & 0x1c000000 == 0x10000000 or w & 0x0e000000 == 0x0a000000:
        return rd == r
    if w & 0x3a000000 == 0x28000000:  # pair: optional writeback and two load destinations
        return (bool(w & (1 << 23)) and rn == r or bool(w & (1 << 22)) and r in (rd, (w >> 10) & 31))
    if w & 0x3b000000 in (0x18000000, 0x39000000) or w & 0x3b200c00 == 0x38200800:
        return rd == r
    if w & 0x3b200000 == 0x38000000:
        return rd == r or ((w >> 10) & 3) in (1, 3) and rn == r
    return True  # unsupported instruction: do not carry any value past it


def _part_high(word):
    return 'part' if word == 'word' else (word & 0xffffffff) >> 16 if type(word) is int else None


def _old_next(w, relocated, regs, z, part):
    out = list(regs)
    rd, rn, rm = w & 31, (w >> 5) & 31, (w >> 16) & 31
    m = move(w) if not relocated else None
    if m:
        rd, width, value, keep, src = m
        v = regs[src] if src is not None else value if not keep else (
            (regs[rd] & ~keep) | value if type(regs[rd]) is int else None)
        out[rd] = v & ((1 << width)-1) if type(v) is int else v
    elif not relocated and rn != 31 and w & 0xffc00000 in (0xb9400000, 0x79400000):
        # Do not invent a register or status read. Only the high halfword (or
        # an LDRH) on a comparison with a known part literal is specialized.
        out[rd] = 'word' if w & 0xffc00000 == 0xb9400000 else 'part'
    elif not relocated and w & 0xfffffc00 == 0x53107c00:  # LSR W,#16 (UBFM alias)
        out[rd] = _part_high(regs[rn])
    elif not relocated and w & 0xff20001f == 0x6b00001f:  # CMP Wn,Wm[,LSR #16]
        lhs, rhs = regs[rn], regs[rm]
        shift = ((w >> 22) & 3, (w >> 10) & 63)
        rhs = _part_high(rhs) if shift == (1, 16) else rhs if shift == (0, 0) else None
        if lhs == 'part' and rhs in (0x7996, 0x7993):
            lhs = part
        if rhs == 'part' and lhs in (0x7996, 0x7993):
            rhs = part
        z = (lhs & 0xffffffff) == (rhs & 0xffffffff) if type(lhs) is type(rhs) is int else None
    elif not relocated and w & 0x7fe00c00 == 0x1a800000:  # CSEL
        cc = (w >> 12) & 15
        a, b = regs[rn], regs[rm]
        v = (a if z != bool(cc) else b) if z is not None and cc in (0, 1) else a if a == b else None
        out[rd] = v & 0xffffffff if w >> 31 == 0 and type(v) is int else v
    else:
        out = [None if _writes(w, r) else v for r, v in enumerate(regs)]
        z = None
    out[31] = 0
    return tuple(out), z


def _old_condition(w, regs, z):
    if w & 0xff000010 == 0x54000000:
        cc = w & 15
        return z != bool(cc) if z is not None and cc in (0, 1) else None
    v = regs[w & 31]
    if type(v) is not int:
        return None
    if w & 0x7e000000 == 0x34000000:  # CBZ/CBNZ
        test = (v if w >> 31 else v & 0xffffffff) != 0
    else:  # TBZ/TBNZ
        bit = (w >> 31) * 32 + ((w >> 19) & 31)
        test = bool(v & (1 << bit))
    return test == bool(w & (1 << 24))


def _old_args(code, part):
    first, end = code.extent_at(OLD_POLL)
    need(first <= OLD_WA < end and end-first <= 0x8000, 'historical WA xref outside CFG scope')
    edges, parents, queue = {}, {}, [OLD_WA]
    while queue:
        pc = queue.pop()
        if pc in edges:
            continue
        shape, dests = ('stop', ()) if pc == OLD_POLL else _edges(code, pc, first, end)
        edges[pc] = shape, dests
        for d in dests:
            parents.setdefault(d, []).append(pc)
        queue.extend(dests)
    # Keep all direct paths to the anchored BL, not only linear predecessors.
    live, queue = set(), [OLD_POLL]
    while queue:
        pc = queue.pop()
        if pc not in live:
            live.add(pc)
            queue.extend(parents.get(pc, ()))
    need(OLD_WA in live, 'no direct historical WA-xref path to poll')
    seen, args, queue = set(), set(), [(OLD_WA, (None,)*31+(0,), None)]
    while queue:
        state = queue.pop()
        if state in seen:
            continue
        seen.add(state)
        need(len(seen) <= 16384, 'historical argument slice exceeds budget')
        pc, regs, z = state
        shape, dests = edges[pc]
        if shape == 'stop':
            args.add(tuple(v & 0xffffffff if type(v) is int else None for v in regs[1:6]))
        elif shape == 'call':
            regs, z = (None,)*19 + regs[19:30] + (None, 0), None  # AAPCS64 clobbers; no return value supplied
        elif shape == 'next':
            regs, z = _old_next(code.word(pc), pc in code.rel, regs, z, part)
        elif shape == 'cond':
            take = _old_condition(code.word(pc), regs, z)
            if take is not None:
                dests = (dests[0 if take else 1],)
        queue.extend((d, regs, z) for d in dests if d in live)
    need(len(args) == 1, 'no unique historical post-WA arguments for 0x7996')
    only = args.pop()
    need(None not in only, 'unresolved historical post-WA arguments for 0x7996')
    return dict(zip(POLL_FIELDS, only))


def ready_historical(code):
    site = _poll_site(code, OLD_POLL)
    need(code.literal_matches(OLD_WA, (274, 275, 276), WA), 'changed September generic WA xref')
    gate = _tbz_failure(code, OLD_POLL, 0x36002e60)
    need(0x10584 not in code.rel and code.word(0x10584) == 0x12800094, 'changed September error assignment')
    gate['error_assignment'] = word_site(code, 0x10584)
    return dict(_old_args(code, 0x7996), site=site, helper=POLL, comparison_chip='0x7996',
                wa_xref=word_site(code, OLD_WA), post_poll_gate=gate,
                scope='static WA-xref slice to pinned BL; part discriminator specialized to 0x7996 when recognized')
