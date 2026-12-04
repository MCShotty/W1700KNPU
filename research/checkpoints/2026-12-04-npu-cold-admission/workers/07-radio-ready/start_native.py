"""Read-only AArch64 ELF inspection and a stop-before-send START observer."""
from hashlib import sha256
from io import BytesIO
import struct


class Refusal(ValueError):
    pass


def need(ok, why):
    if not ok:
        raise Refusal(why)


def signed(x, bits):
    return x - (1 << bits) if x >> (bits - 1) else x


class Code:
    def __init__(self, raw, expected):
        need(type(raw) is bytes and sha256(raw).hexdigest() == expected, 'wrong module digest')
        from elftools.common.exceptions import ELFError
        from elftools.elf.elffile import ELFFile

        self.sha256 = expected
        try:
            self.elf = ELFFile(BytesIO(raw))
        except ELFError as err:
            raise Refusal('not a readable ELF module') from err
        e = self.elf
        need(e.little_endian and e.elfclass == 64 and e['e_machine'] == 'EM_AARCH64'
             and e['e_type'] == 'ET_REL', 'not a little-endian AArch64 module')
        text, tab, rela = (e.get_section_by_name(n) for n in ('.text', '.symtab', '.rela.text'))
        need(text is not None and tab is not None and rela is not None, 'missing module text, symbols or relocations')
        self.text = text.data()
        self.text_index = e.get_section_index('.text')
        self.funcs = [(s.name, s['st_value'], s['st_size']) for s in tab.iter_symbols()
                      if s['st_shndx'] == self.text_index and s['st_info']['type'] == 'STT_FUNC' and s['st_size']]
        self.rel = {}
        for r in rela.iter_relocations():
            pc = r['r_offset']
            need(pc not in self.rel, 'multiple relocations at one instruction')
            self.rel[pc] = (r['r_info_type'], tab.get_symbol(r['r_info_sym']), r['r_addend'])

    def word(self, pc):
        need(0 <= pc <= len(self.text) - 4 and pc % 4 == 0, 'not a .text instruction')
        return struct.unpack_from('<I', self.text, pc)[0]

    def site(self, pc):
        fs = [(n, a, z) for n, a, z in self.funcs if a <= pc < a + z]
        owner = min(fs, key=lambda f: (f[2], f[0])) if fs else None
        return {'pc': f'.text+{pc:#x}', 'symbol': owner[0] if owner else None,
                'symbol_offset': f'{pc-owner[1]:#x}' if owner else None}

    def entries(self, base):
        return [self.site(a) for n, a, _ in self.funcs if n == base or n.startswith(base + '.')]

    def calls(self, callee):
        """CALL26 and tail JUMP26 to an external or global symbol."""
        sites = []
        for pc, (kind, sym, addend) in self.rel.items():
            if sym.name == callee and kind in (282, 283):
                need(addend == 0 and self.word(pc) >> 26 == (37 if kind == 283 else 5),
                     f'changed branch relocation to {callee}')
                sites.append(pc)
        return sorted(sites)

    def extent_at(self, pc):
        site = self.site(pc)
        need(site['symbol'] is not None, 'no containing .text function')
        first = pc - int(site['symbol_offset'], 16)
        sizes = {z for n, a, z in self.funcs if (n, a) == (site['symbol'], first)}
        need(len(sizes) == 1, 'ambiguous .text function extent')
        size = sizes.pop()
        need(first % 4 == size % 4 == 0 and 0 <= first < first + size <= len(self.text),
             'invalid .text function extent')
        return first, first + size

    def text_reloc(self, pc):
        if pc in self.rel:
            _, sym, addend = self.rel[pc]
            if sym['st_shndx'] == self.text_index:
                return sym['st_value'] + addend
        return None

    def literal_matches(self, pc, kinds, c_string):
        if pc not in self.rel:
            return False
        kind, sym, addend = self.rel[pc]
        index = sym['st_shndx']
        if kind not in kinds or not isinstance(index, int):
            return False
        section = self.elf.get_section(index)
        if not section.name.startswith('.rodata'):
            return False
        offset = sym['st_value'] + addend
        want = c_string.encode('ascii') + b'\0'
        return offset >= 0 and section.data()[offset:offset + len(want)] == want

    def literal_sites(self, c_string):
        return [self.site(pc) for pc in sorted(self.rel)
                if self.literal_matches(pc, (274, 275, 276), c_string)]


def move(w):
    """The compiler's immediate moves and unshifted register aliases, not a decompiler."""
    rd, width = w & 31, 64 if w >> 31 else 32
    op = w & 0x7f800000
    if op in (0x12800000, 0x52800000, 0x72800000):
        shift = ((w >> 21) & 3) * 16
        if shift >= width:
            return None
        value = ((w >> 5) & 0xffff) << shift
        if op == 0x12800000:
            value = ~value & ((1 << width) - 1)
        return rd, width, value, (0xffff << shift) if op == 0x72800000 else 0, None
    if w & 0x7fe0ffe0 == 0x2a0003e0:
        return rd, width, 0, 0, (w >> 16) & 31
    if op == 0x32000000 and (w >> 5) & 31 == 31:  # ORR (immediate) with ZR
        imms, immr = (w >> 10) & 63, (w >> 16) & 63
        log = (((w >> 22) & 1) << 6 | (~imms & 63)).bit_length() - 1
        if log < 1 or 1 << log > width:
            return None
        size = 1 << log
        run, rot = (imms & (size - 1)) + 1, immr & (size - 1)
        if run == size:
            return None
        bits = (1 << run) - 1
        bits = (bits >> rot | bits << (size - rot)) & ((1 << size) - 1)
        return rd, width, sum(bits << i for i in range(0, width, size)), 0, None
    return None


def branch_target(pc, w):
    if w >> 26 in (5, 37):
        return pc + 4 * signed(w & 0x3ffffff, 26)
    if w & 0xff000010 == 0x54000000 or w & 0x7e000000 == 0x34000000:
        return pc + 4 * signed((w >> 5) & 0x7ffff, 19)
    if w & 0x7e000000 == 0x36000000:
        return pc + 4 * signed((w >> 5) & 0x3fff, 14)
    return None


def immediate_args(words):
    known = {31: 0}
    for w in words:
        m = move(w)
        if m is None:
            known = {31: 0}  # unknown instruction: don't carry constants past it
            continue
        rd, size, value, keep, src = m
        if rd == 31:
            continue
        old = known.get(rd)
        if (keep and old is None) or (src is not None and src not in known):
            known.pop(rd, None)
            continue
        if keep:
            value |= old & ~keep
        if src is not None:
            value = known[src]
        known[rd] = value & ((1 << size) - 1)
    return [known[i] & 0xffffffff if i in known else None for i in range(1, 6)]


def argument_floor(code, pc):
    first, end = code.extent_at(pc)
    # A join can start a new argument block. Do not read across an incoming
    # direct branch, including a resolved local .text branch relocation.
    targets = [first, pc - 64]
    for i in range(first, end, 4):
        target = (branch_target(i, code.word(i)) if i not in code.rel else
                  code.text_reloc(i) if code.rel[i][0] in (279, 280, 282, 283) else None)
        if target is not None and first <= target <= pc:
            targets.append(target)
    return max(targets)


def polls(code):
    rows = []
    for helper in ('____mt76_poll_msec', '__mt76_poll'):
        for pc in code.calls(helper):
            site = code.site(pc)
            if not (site['symbol'] or '').startswith(('mt7996_mcu_', 'mt7996_load_')):
                continue
            lo = argument_floor(code, pc)
            # A relocated operand is not a literal constant before linking.
            args = immediate_args(code.word(i) if i not in code.rel else 0 for i in range(lo, pc, 4))
            rows.append(dict(site=site, helper=helper, reg=args[0], mask=args[1], target=args[2],
                             timeout=args[3], tick_ms=args[4] if helper == '____mt76_poll_msec' else None))
    return rows


def ready_site(rows, historical=False):
    hits = [r for r in rows if r['helper'] == '____mt76_poll_msec'
            and (r['site']['symbol'] or '').startswith('mt7996_mcu_init_firmware')
            and [r[k] for k in ('reg', 'mask', 'target', 'timeout', 'tick_ms')] == [0xe00f0, 7, 7, 1000, 10]]
    need(len(hits) == 1, 'cannot identify one native MT7996 post-WA poll: ' + str(rows))
    need(not historical or hits[0]['site']['pc'] == '.text+0xffac', 'wrong historical ready call site')
    return hits[0]


def check_start(cmd, length, wait, payload, *, cid, addr, option):
    need(all(type(x) is int for x in (cmd, length, wait, cid, addr, option))
         and 0 < cid < 256 and cmd == cid and length == 8 and wait == 1,
         'not the waiting legacy START send')
    need(0 <= addr < 2**32 and 0 <= option < 2**32 and payload == struct.pack('<II', option, addr),
         'START payload disagrees with LE32 option/address')
    return dict(cid=cmd, wait_for_reply=True, payload_len=8, payload_le=payload.hex(), option=option, addr=addr)


def observe_start(code, *, cid, addr, option):
    """Run only the real packer. Stop at its original outbound BL, not in a mocked MCU."""
    from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
    from unicorn import arm64_const as r

    fn = 'mt76_connac_mcu_start_firmware'
    extent = [(a, n) for name, a, n in code.funcs if name == fn]
    need(len(extent) == 1, 'missing unique native START packer')
    first, size = extent[0]
    sites = [(pc, target) for target in ('mt76_mcu_send_msg', 'mt76_mcu_send_and_get_msg')
             for pc in code.calls(target) if first < pc < first + size]
    need(0 < size <= 1024 and len(sites) == 1 and code.rel[sites[0][0]][0] == 283,
         'unrecognized packer/send BL boundary')
    need(all(type(x) is int for x in (cid, addr, option)) and 0 < cid < 256
         and 0 <= addr < 2**32 and 0 <= option < 2**32, 'invalid START packer inputs')
    stop, target = sites[0]
    page = 4096
    base, guard, task, stack, dev = (0x10000000, 0x20000000, 0x21000000, 0x30000000, 0x40000000)
    top = stack + page
    off = first & -page
    ro, rx, rw = UC_PROT_READ, UC_PROT_READ | UC_PROT_EXEC, UC_PROT_READ | UC_PROT_WRITE
    body = bytearray(code.text[first:stop+4])
    # Ordinary ELF relocations for the ABI's stack canary, if present. No call
    # relocation is executed; the outbound call word itself stays untouched.
    for pc, (kind, sym, addend) in code.rel.items():
        if not first <= pc < stop:
            continue
        need(sym.name == '__stack_chk_guard' and addend == 0, 'unsupported packer prefix relocation')
        v = guard + (8 if kind in (311, 312) else 0)
        w = code.word(pc)
        if kind in (275, 276, 311):
            need(w & 0x9f000000 == 0x90000000, 'not ADRP')
            d = ((v >> 12) - ((base+pc) >> 12)) & 0x1fffff
            w = (w & ~0x60ffffe0) | ((d & 3) << 29) | ((d >> 2) << 5)
        elif kind == 277:
            need(w & 0x7fc00000 == 0x11000000, 'not unshifted ADD (immediate)')
            w = (w & ~(0xfff << 10)) | ((v & 4095) << 10)
        elif kind in (286, 312):
            need(w & 0xffc00000 == 0xf9400000, 'not LDR X (unsigned offset)')
            w = (w & ~(0xfff << 10)) | (((v & 4095) >> 3) << 10)
        else:
            raise Refusal('unsupported stack-canary relocation kind')
        struct.pack_into('<I', body, pc-first, w)
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    code_size = ((stop + 4 - off + page - 1) // page) * page
    u.mem_map(base+off, code_size, rw)
    u.mem_write(base+first, bytes(body))
    u.mem_protect(base+off, code_size, rx)
    u.mem_map(stack, page, rw)
    u.mem_map(guard, page, rw)
    u.mem_write(guard, struct.pack('<QQ', 0x47617264, guard))
    u.mem_protect(guard, page, ro)
    u.mem_map(task, 16*page, ro)  # synthetic, read-only per-task canary backing
    for name in ('UC_ARM64_REG_SP_EL0', 'UC_ARM64_REG_TPIDR_EL1'):
        reg = getattr(r, name, None)
        if reg is not None:
            u.reg_write(reg, task)
    for reg, value in ((r.UC_ARM64_REG_SP, top), (r.UC_ARM64_REG_X0, dev),
                       (r.UC_ARM64_REG_X1, addr), (r.UC_ARM64_REG_X2, option)):
        u.reg_write(reg, value)

    def code_hook(_, pc, width, __):
        need(width == 4 and base+first <= pc < base+stop, 'escaped the packer prefix')
        w = code.word(pc-base)
        need(w >> 26 != 37 and w & 0xfffffc1f not in (0xd63f0000, 0xd61f0000, 0xd65f0000),
             'unexpected call/jump/return before START send')

    u.hook_add(UC_HOOK_CODE, code_hook)
    try:
        u.emu_start(base+first, base+stop, timeout=500000, count=256)
    except UcError as err:
        raise Refusal('packer did not reach the unexecuted send: ' + str(err)) from err
    need(u.reg_read(r.UC_ARM64_REG_PC) == base+stop, 'native packer did not reach send')
    x0, x1, x2, x3, x4 = [u.reg_read(getattr(r, f'UC_ARM64_REG_X{i}')) for i in range(5)]
    need(target != 'mt76_mcu_send_and_get_msg' or u.reg_read(r.UC_ARM64_REG_X5) == 0, 'Unexpected START response pointer')
    need(x0 == dev and stack <= u.reg_read(r.UC_ARM64_REG_SP) <= x2 <= top-8,
         'wrong packer device or request buffer')
    out = check_start(x1 & 0xffffffff, x3 & 0xffffffff, x4 & 0xffffffff, bytes(u.mem_read(x2, 8)),
                      cid=cid, addr=addr, option=option)
    return dict(out, call=code.site(stop), send_executed=False, scope='isolated host ABI, stopped before send')
