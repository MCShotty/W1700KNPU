#!/usr/bin/env python3
"""Offline RV32 differential: s1 listing with the actual s2/s3 publication body.

This links a private fixture, not selected-image bytes. The synthetic GDMA
boundary models copy/release only; the synthetic caller owns the index write.
Run with RV32 clang/LLD and Python Unicorn (RISC-V enabled).
"""
import os
from pathlib import Path
import struct
import subprocess
import tempfile
from types import SimpleNamespace
from typing import NamedTuple

from unicorn import (Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ,
                     UC_PROT_READ, UC_PROT_EXEC)
from unicorn import riscv_const as rv

BASE, GDMA, RET = 0x84005000, 0x840053a6, 0x84006000
NATIVE, ISLAND, C = 0x8400f528, 0x8405402c, 0x84060000
STOP, BUDGET = RET + 20, 768
DMA, HOST = 0x1fb30000, 0x1ec0d000
ACTIVE, DONE, INDEX = DMA + 0x38, DMA + 0x204, HOST + 0x188
SPTR, STATS, RING, STACK = 0x3e901f08, 0x42000000, 0x42200000, 0x50000000
SRC, DPAGE, DST = 0x87000080, 0x87201000, 0x87201234
SP = STACK + 0x800
FENCE, U32 = 0x0ff0000f, 0xffffffff
R = tuple(getattr(rv, f'UC_RISCV_REG_X{i}') for i in range(32))
PC = rv.UC_RISCV_REG_PC
SAVED = (3, 4, 8, 9, *range(18, 28))
CANARIES = tuple(0x51000000 + i for i in SAVED)
COUNTS = (U32, U32 - 1, 0x10203040)
OLD = struct.pack('<6I', 0xc0000040, U32, 0xdeadbeef, DST, 0x90abcdef, 0x42b10c55)
BLANK = b'\xa5' * 4096
PAYLOAD = bytes((37 * i + 19) % 256 for i in range(0x700))
SOURCE = Path(__file__).resolve().with_name('tx7_rx_writer.c')

ASM = r'''
.option norelax
.option rvc
.section .test.writer,"ax",@progbits
.globl replay_writer, native_call, native_extra, publish_jump, native_end
.globl w1700k_after_rx_owner
replay_writer:
    c.addi16sp sp,-0x50
    c.swsp s0,0x48(sp); c.swsp s1,0x44(sp); c.swsp s2,0x40(sp)
    c.swsp s3,0x3c(sp); c.swsp s4,0x38(sp); c.swsp s5,0x34(sp)
    c.swsp s6,0x30(sp); c.swsp s7,0x2c(sp)
    auipc s2,0xba8f3; addi s2,s2,-0x632
    c.mv s1,a2; c.swsp ra,0x4c(sp); li a2,0x700
    c.mv s7,a5; c.mv s0,a0; c.mv s6,a3; c.mv s4,a4; c.mv s3,a6; c.mv s5,a7
    lw a5,0(s2); bgeu a2,s1,.Lshort
    c.mv a3,a6; bltu a2,a6,.Lcap
.Llong:
    c.lw a4,0x30(a5); c.slli a3,16; c.srli a3,16
    c.addi a4,1; c.sw a4,0x30(a5)
.Ldst:
    lbu a2,13(s0); lbu a0,12(s0); lbu a4,14(s0); lbu a5,15(s0)
    c.slli a2,8; c.or a2,a0; c.slli a4,16; c.or a4,a2
    slli a2,a5,24; c.or a2,a4; c.li a0,3
native_call:
    .option push
    .option norvc
    jal ra,gdma_boundary_model
    .option pop
    c.lwsp a3,0xc(sp); c.lwsp a2,0x8(sp)
    c.lui a6,4; c.addi a6,-1; c.slli a3,6; lui a5,0xe0008
    c.slli s7,26; and s1,s1,a6; c.addi a5,-1; c.srli a3,6
    or a3,a3,s7; c.slli s1,15; c.and a2,a5
    .2byte 0x77e1  /* c.lui a5, signed imm6 0x38 -> 0xffff8000 */
    c.swsp a3,0xc(sp); c.or a2,s1; and s3,s3,a6; c.addi a5,1
    sh s6,0xc(sp); c.slli s3,1; c.and a2,a5; lui a5,0xe0000
    c.lwsp a4,0xc(sp); or a2,a2,s3; c.addi a5,-1; c.and a2,a5  /* 0x8400f5cc: 32-bit OR */
    andi s5,s5,1; lui a5,0xffe10; c.slli s5,29; c.addi a5,-1
    andi s4,s4,31; or a2,a2,s5; c.slli s4,16; c.and a4,a5
    c.lwsp a5,0x50(sp); or a4,a4,s4; ori a2,a2,1  /* 0x8400f5ee: 32-bit OR */
    c.swsp a4,0xc(sp); c.swsp a2,0x8(sp)
native_extra:
    c.sw a5,8(s0); c.sw a4,4(s0)
publish_jump:
    .option push
    .option norvc
    jal zero,w1700k_rx_publish_owner
    .option pop
w1700k_after_rx_owner:
    lw a5,0(s2); c.beqz a5,.Lout
    c.lw a4,0x38(a5); c.addi a4,1; c.sw a4,0x38(a5)
.Lout:
    c.lwsp ra,0x4c(sp); c.lwsp s0,0x48(sp); c.lwsp s1,0x44(sp)
    c.lwsp s2,0x40(sp); c.lwsp s3,0x3c(sp); c.lwsp s4,0x38(sp)
    c.lwsp s5,0x34(sp); c.lwsp s6,0x30(sp); c.lwsp s7,0x2c(sp)
    c.addi16sp sp,0x50; c.jr ra
.Lcap:
    li a3,0x700; c.j .Llong
.Lshort:
    c.lw a4,0x34(a5); slli a3,s1,16; c.srli a3,16; c.addi a4,1
    c.sw a4,0x34(a5); c.j .Ldst
native_end:

/* s2 verbatim instructions, s3 address and continuation. */
.section .rx_publish,"ax",@progbits
.globl w1700k_rx_publish_owner
.type w1700k_rx_publish_owner,@function
w1700k_rx_publish_owner:
    c.lwsp a5, 8(sp)
    fence iorw, iorw
    c.sw a5, 0(s0)
    fence iorw, iorw
    .option norvc
    jal zero, w1700k_after_rx_owner
.size w1700k_rx_publish_owner, .-w1700k_rx_publish_owner

/* Synthetic only: no native guard instructions, hart check, launch or ACK.
 * The state hooks provide DONE/ACTIVE, leaving DONE set at successful return.
 */
.section .test.boundary,"ax",@progbits
.org 0x3a6
.globl gdma_boundary_model, model_poll, model_return
 gdma_boundary_model:
    lui t0,0x1fb30
model_poll:
.Lmodel_poll:  /* Local branch target keeps both B-type instructions 32-bit. */
    lw t1,0x204(t0); andi t1,t1,8; beqz t1,.Lmodel_poll
    lw t1,0x38(t0); andi t1,t1,2
#ifdef DONE_ONLY_MODEL
    nop
#else
    bnez t1,.Lmodel_poll
#endif
model_return:
    ret

.section .test.caller,"ax",@progbits
.globl probe_stop
    lui t0,0x1ec0d
    lw t1,0x188(t0); addi t1,t1,1; andi t1,t1,511
    sw t1,0x188(t0)
probe_stop:
    ebreak
'''

LD = '''
ENTRY(tx7_rx_write)
SECTIONS {
  .boundary   0x84005000 : { *(.test.boundary) }
  .caller     0x84006000 : { *(.test.caller) }
  .writer     0x8400f528 : { *(.test.writer) }
  .rx_publish 0x8405402c : { KEEP(*(.rx_publish)) }
  .c          0x84060000 : { *(.text.tx7_rx_write) }
  ASSERT(gdma_boundary_model == 0x840053a6, "GDMA fixture entry layout")
  ASSERT(model_poll == 0x840053aa, "GDMA fixture polling layout")
  ASSERT(model_return == 0x840053c2, "GDMA fixture return layout")
  ASSERT(probe_stop == 0x84006014, "caller checkpoint layout")
  ASSERT(replay_writer == 0x8400f528 && native_call == 0x8400f58e &&
         native_extra == 0x8400f5fa && publish_jump == 0x8400f5fe &&
         w1700k_after_rx_owner == 0x8400f602 && native_end == 0x8400f638, "listing layout")
  ASSERT(w1700k_rx_publish_owner == 0x8405402c && SIZEOF(.rx_publish) == 16, "s2/s3 layout")
  ASSERT(tx7_rx_write == 0x84060000, "separate reconstruction entry")
}
'''


class CheckFailure(AssertionError):
    pass


def need(ok, why):
    if not ok:
        raise CheckFailure(why)


def jal_target(image, pc, rd):
    insn, = struct.unpack_from('<I', image, pc - BASE)
    need(insn & 0xfff == 0x6f | (rd << 7), f'wrong JAL opcode/rd at {pc:#x}')
    imm = ((insn >> 31) << 20) | (((insn >> 21) & 0x3ff) << 1)
    imm |= (((insn >> 20) & 1) << 11) | (((insn >> 12) & 0xff) << 12)
    return pc + (imm ^ (1 << 20)) - (1 << 20)


def build(directory, *, candidate_text=None, done_only_model=False):
    d = Path(directory).resolve()
    d.mkdir(parents=True, exist_ok=True)
    cc = [os.environ.get('CLANG', 'clang'), '--target=riscv32-unknown-elf',
          '-march=rv32imac', '-mabi=ilp32', '-mno-relax']

    def clang(*args):
        subprocess.run(cc + list(map(str, args)), cwd=d, check=True)

    src = SOURCE
    if candidate_text is not None:
        src = d / 'candidate.c'
        src.write_text(candidate_text, encoding='ascii')
    (d / 'replay.S').write_text(ASM, encoding='ascii')
    (d / 'link.ld').write_text(LD, encoding='ascii')
    model_flags = ('-DDONE_ONLY_MODEL',) if done_only_model else ()
    clang(*model_flags, '-c', 'replay.S', '-o', 'replay.o')
    clang('-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-ffreestanding', '-fno-pic',
          '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
          '-msmall-data-limit=0', '-ffunction-sections', '-c', src, '-o', 'writer.o')
    # Single-threaded LLD avoids thread-creation failures in the offline runner.
    clang('-nostdlib', '-fuse-ld=lld', '-Wl,--threads=1,--no-relax,--oformat=binary',
          '-T', 'link.ld', 'replay.o', 'writer.o', '-o', 'probe.bin')
    image = (d / 'probe.bin').read_bytes()
    need(len(image) > C - BASE, 'missing reconstruction code')
    for pc, insn in ((0x8400f5cc, 0x01366633), (0x8400f5ee, 0x01476733)):
        need(struct.unpack_from('<I', image, pc - BASE) == (insn,), f's1 full-width OR at {pc:#x}')
    need(jal_target(image, 0x8400f58e, 1) == GDMA, 'native call target')
    need(jal_target(image, 0x8400f5fe, 0) == ISLAND, 'native publication jump')
    need(image[ISLAND-BASE:ISLAND-BASE+12] == bytes.fromhex('a247 0f00f00f 1cc0 0f00f00f'),
         's2 load/fence/store/fence encoding')
    need(jal_target(image, ISLAND + 12, 0) == 0x8400f602, 's3 continuation')
    return image


class Vector(NamedTuple):
    total: int
    current: int
    low: int
    reason: int
    flags: int
    last: int
    meta: int
    copy: int  # independent expected call length
    stat: int  # independent expected pre-call counter offset


class State(NamedTuple):
    active: int  # channel-3 control bit (2)
    done: int    # channel-3 DONE bit (8)
    owner: int   # descriptor control bit 0
    index: int   # synthetic caller's producer cursor


class Shot(NamedTuple):
    state: State
    raw: bytes
    page: bytes


ONE = Vector(96, 96, 17, 1, 8, 1, 0x12340542, 96, 0x34)      # s5
A = Vector(1800, 984, 0, 0, 17, 0, 14401, 984, 0x30)          # s7 first fragment
B = Vector(1800, 816, 0, 0, 18, 1, 0x00140007, 816, 0x30)    # s7 final fragment
EDGE = Vector(0x700, 0x600, 0x1fedc, 0x35, 0xc7, 2, 0xfedcba98, 0x700, 0x34)
ABOVE = EDGE._replace(total=0x701, copy=0x600, stat=0x30)
CLAMP = Vector(0x3fff, 0x701, 0xa5a5, 0x3f, 0x7f, 3, U32, 0x700, 0x30)
CASES = (
    ('single', ONE, 37, 'immediate', False),
    ('short split', ONE._replace(current=71), 37, 'immediate', False),
    ('first fragment', A, 511, 'early', False),
    ('last fragment', B, 0, 'early', False),
    ('at cap and null post-stats', EDGE, 37, 'immediate', True),
    ('one over cap', ABOVE, 37, 'immediate', False),
    ('clipped copy', CLAMP, 511, 'immediate', False),
    ('held ACTIVE/DONE', A, 511, 'held', False),
)
POISONS = (0, 0xa5, 0xff)


def calls(log, name):
    return [row[1:] for row in log if row[0] == name]


def probe(image, entry, v, head, mode, poison, null_after=False):
    need(0 <= head < 512 and mode in ('immediate', 'early', 'held'), 'fixture case')
    u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
    # The constrained runner can exhaust Unicorn's default translator allocation.
    # Bound host JIT storage when the API is available; guest maps/budget are unchanged.
    set_tcg_buffer = getattr(u, 'ctl_set_tcg_buffer_size', None)
    if set_tcg_buffer is not None:
        set_tcg_buffer(2 * 1024 * 1024)
    rom_size = (len(image) + 4095) & ~4095
    ptr_page = SPTR & ~4095
    for page, size in ((BASE, rom_size), (DMA, 4096), (HOST, 4096), (ptr_page, 4096),
                       (STATS, 4096), (RING, 12288), (STACK, 4096),
                       (SRC & ~4095, 4096), (DPAGE, 4096)):
        u.mem_map(page, size)
    u.mem_write(BASE, image)
    u.mem_protect(BASE, rom_size, UC_PROT_READ | UC_PROT_EXEC)
    slot, log, active_reads = RING + 24 * head, [], 0

    def word(a):
        return struct.unpack('<I', u.mem_read(a, 4))[0]

    def put(a, v):
        u.mem_write(a, struct.pack('<I', v))

    u.mem_write(STACK, bytes([poison]) * 4096)
    u.mem_write(slot, OLD)
    u.mem_write(STATS + 0x30, struct.pack('<3I', *COUNTS))
    u.mem_write(SRC, PAYLOAD)
    u.mem_write(DPAGE, BLANK)
    put(SP, v.meta)
    put(SPTR, STATS)
    put(INDEX, head)
    # Vector order is not ABI order: current is a6, after the info fields.
    args = (slot, SRC, v.total, v.low, v.reason, v.flags, v.current, v.last)
    for i, val in enumerate(args, 10):
        u.reg_write(R[i], val)
    for i, val in zip(SAVED, CANARIES):
        u.reg_write(R[i], val)
    u.reg_write(R[1], RET)
    u.reg_write(R[2], SP)

    def state():
        return State(word(ACTIVE) & 2, word(DONE) & 8, word(slot) & 1, word(INDEX))

    def shot():
        return Shot(state(), bytes(u.mem_read(slot, 24)), bytes(u.mem_read(DPAGE, 4096)))

    def finish():
        args = calls(log, 'gdma')
        need(len(args) == 1, 'fixture needs one GDMA entry')
        _, src, dst, length = args[0]
        need((src, dst) == (SRC, DST) and 0 < length <= len(PAYLOAD), 'fixture copy bounds')
        u.mem_write(dst, bytes(u.mem_read(src, length)))
        put(ACTIVE, 0)
        put(DONE, 8)
        if null_after:
            put(SPTR, 0)
        log.append(('copy', length, state()))

    def code(_u, pc, _size, _data):
        if pc == GDMA:
            log.append(('gdma', *(u.reg_read(i) for i in R[10:14])))
            put(ACTIVE, 2)
            put(DONE, 0)
            log.append(('launch', state()))
            if mode == 'immediate':
                finish()
            else:
                put(DONE, 8)  # early hint; no bytes copied and ACTIVE stays set
        elif pc == RET:
            log.append(('ret', state(), u.reg_read(R[2]), *(u.reg_read(R[i]) for i in SAVED)))
        elif _size == 4 and word(pc) == FENCE:
            log.append(('fence', pc, state()))

    def access(_u, op, a, n, value, _data):
        nonlocal active_reads
        read = op == UC_MEM_READ
        if RING <= a < RING + 12288:
            log.append(('read', a-slot, n) if read else ('slot', a-slot, n, value & U32))
        elif DMA <= a < DMA + 4096:
            need(read and n == 4 and a in (ACTIVE, DONE) and
                 GDMA + 4 <= u.reg_read(PC) < GDMA + 28, 'DMA MMIO outside test model poll')
            active_reads += a == ACTIVE
        else:
            val = int.from_bytes(u.mem_read(a, n), 'little') if read else value & U32
            if a == SPTR and read:
                log.append(('ptr', n, val))
            elif STATS <= a < STATS + 4096:
                log.append(('stat-read' if read else 'stat', a-STATS, n, val))
            elif HOST <= a < HOST + 4096:
                log.append(('host-read' if read else 'index', a, n, val))
            else:
                log.append(('unexpected-data-access', a, n, val))

    hooks = []
    try:
        hooks.append(u.hook_add(UC_HOOK_CODE, code))
        for page, size in ((RING, 12288), (ptr_page, 4096), (STATS, 4096), (HOST, 4096), (DMA, 4096)):
            hooks.append(u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access,
                                    begin=page, end=page+size-1))
        u.emu_start(entry, STOP, count=BUDGET)
        mid_pc, mid_reads = u.reg_read(PC), active_reads
        mid = None if mode == 'immediate' else shot()
        if mode == 'early' and mid_pc != STOP:
            finish()
            u.emu_start(mid_pc, STOP, count=BUDGET)
        need(bytes(u.mem_read(SRC, len(PAYLOAD))) == PAYLOAD, 'source bytes changed')
        return SimpleNamespace(log=log, mid=mid, mid_pc=mid_pc, mid_reads=mid_reads,
                               out=shot(), entry=entry, stopped=u.reg_read(PC) == STOP)
    finally:
        # Break callback references before the next emulator is created.
        for hook in reversed(hooks):
            u.hook_del(hook)


def defined(raw):
    ctl, info, meta = struct.unpack_from('<III', raw)
    return (ctl & 1, (ctl >> 15) & 16383, (ctl >> 1) & 16383, (ctl >> 29) & 1,
            info & 65535, (info >> 16) & 31, info >> 26, meta)


def expected(v):
    return (1, v.total % 16384, v.current % 16384, v.last % 2, v.low % 65536,
            v.reason % 32, v.flags % 64, v.meta)


def copied(length):
    off = DST - DPAGE
    return BLANK[:off] + PAYLOAD[:length] + BLANK[off+length:]


def qualify(r, v, head, mode, poison, null_after=False):
    blocked = Shot(State(2, 8, 0, head), OLD, BLANK)
    if mode != 'immediate':
        need(r.mid == blocked, 'early DONE advanced a pending slot/index')
        need(GDMA + 4 <= r.mid_pc < GDMA + 28 and r.mid_reads >= 8, 'not repeatedly polling ACTIVE')
    pick = lambda name: calls(r.log, name)
    need(pick('gdma') == [(3, SRC, DST, v.copy)], 'GDMA ABI/copy length')
    need(pick('launch') == [(State(2, 0, 0, head),)], 'distinct launch state')
    need(pick('read') == [(13, 1), (12, 1), (14, 1), (15, 1)], 'destination byte reads')
    pre = COUNTS[(v.stat-0x30)//4]
    pre_read, pre_write = [(v.stat, 4, pre)], [(v.stat, 4, (pre+1) & U32)]
    prefix = ('ptr', 'stat-read', 'stat') + ('read',)*4 + ('gdma', 'launch')
    tags = tuple(row[0] for row in r.log)
    if mode == 'held':
        need(not r.stopped and r.out == blocked and tags == prefix, 'progress while ACTIVE held')
        need(pick('stat-read') == pre_read and pick('stat') == pre_write and
             pick('ptr') == [(4, STATS)], 'held pre-call statistics')
        return

    ctrl, info, meta = struct.unpack_from('<III', r.out.raw)
    need(pick('slot') == [(8, 4, meta), (4, 4, info), (0, 4, ctrl)], 'descriptor stores: offset/width/order')
    suffix = ('copy', 'slot', 'slot', 'fence', 'slot', 'fence', 'ptr')
    post = () if null_after else ('stat-read', 'stat')
    need(tags == prefix + suffix + post + ('ret', 'host-read', 'index'), 'publication sequence')
    need(pick('ptr') == [(4, STATS), (4, 0 if null_after else STATS)], 'statistics pointer reload')
    need(pick('stat-read') == pre_read + ([] if null_after else [(0x38, 4, COUNTS[2])]) and
         pick('stat') == pre_write + ([] if null_after else [(0x38, 4, COUNTS[2]+1)]), 'statistics RMWs')
    fences = pick('fence')
    need([s for _, s in fences] == [State(0, 8, 0, head), State(0, 8, 1, head)], 'fence states')
    pcs = [pc for pc, _ in fences]
    if r.entry == NATIVE:
        need(pcs == [ISLAND+2, ISLAND+8], 'did not execute exact TX7 island fences')
    else:
        need(all(C <= pc < C+4096 for pc in pcs), 'did not execute reconstruction fences')
    next_index = (head+1) % 512
    need(pick('ret') == [(State(0, 8, 1, head), SP, *CANARIES)], 'writer return ABI/state')
    need(pick('host-read') == [(INDEX, 4, head)] and pick('index') == [(INDEX, 4, next_index)],
         'caller-only index RMW')
    need(r.stopped and r.out.state == State(0, 8, 1, next_index), 'final state')
    need(pick('copy') == [(v.copy, State(0, 8, 0, head))] and r.out.page == copied(v.copy), 'copy/guards')
    need(defined(r.out.raw) == expected(v) and r.out.raw[12:] == OLD[12:], 'wire fields/untouched tail')
    seed = poison * 0x01010101 if r.entry == NATIVE else 0
    need((ctrl & 0xc0000000, info & 0x03e00000) == (seed & 0xc0000000, seed & 0x03e00000),
         'reserved-bit policy')


def run_matrix(image):
    wire = raw = held = 0
    for label, v, head, mode, null_after in CASES:
        for poison in POISONS:
            try:
                n, c = (probe(image, e, v, head, mode, poison, null_after) for e in (NATIVE, C))
                for r in (n, c):
                    qualify(r, v, head, mode, poison, null_after)
                if mode == 'held':
                    held += 1
                    continue
                need(defined(n.out.raw) == defined(c.out.raw), 'defined fields differ')
                same = n.out.raw == c.out.raw
                need(same == (poison == 0), 'raw parity vs deterministic zero policy')
                wire += 1
                raw += same
            except CheckFailure as e:
                raise CheckFailure(f'{label}, stack {poison:#04x}: {e}') from e
    return wire, raw, held


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='tx7-rx-writer-') as d:
        wire, raw, held = run_matrix(build(d))
    print(f'{wire} wire-defined pairs; {raw}/{wire} byte-for-byte slot matches; {held} held pairs')
