"""Execute CLOSE in the published tx4 RV32 endpoint from a verified LIVE checkpoint."""
import hashlib
import json
import struct

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_BLOCK, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_INVALID
from unicorn import riscv_const as rr

import inputs as g

TRACE = 'e706b746f9d74b130407c2c185e8945fa6de72383e25488852ad01c70bbaf77b'
ACT = 'b5db9af231dd26a97f05aa9c027bafd7a48ee43eb41248e10b82a6857619c0e6'
BASE = g.S/'dec03-tx3-return-a/rv32-final-b/logical/checked-pair'
STACK, END = 0x45800000, 0x4ff00000
pack = lambda *items: struct.pack('<'+'I'*len(items), *items)
sha = lambda b: hashlib.sha256(b).hexdigest()


def live():
    trace = g.source_trace()
    plan = next(g.frames(trace))[3][32:248]
    folder = g.COLD/'full-raw-a/profile-0'
    log = g.j.checked(folder/'caller-rpc.jsonl', TRACE)
    act = json.loads(g.j.checked(folder/'activation.json', ACT))
    verifier=json.loads(g.j.checked(folder.parent/'verified-0.json','58d1f09e620342875784b021476a70262cdb59fd6817e932a2ab3f44684abb60'))
    full=json.loads(g.j.checked(folder/'result.json',verifier['marker_sha256']))
    g.need(verifier['new_execution_verified'] and full['initialization']==act and full['caller_sha256']==g.CALLPIN
           and act['transcript_sha256']==sha(log),'Unbound raw activation transcript')
    rows = []
    for f, ref in zip(g.frames(trace), map(json.loads, log.splitlines()), strict=True):
        seq, op, _, wire, journal, _ = f
        broker = pack(0x3153524e, 0, 0, seq) + plan + journal
        reply = bytearray(wire)
        struct.pack_into('<I', reply, 8, 0x3152524e)
        g.need((seq, op, sha(wire), sha(reply), sha(journal), sha(broker)) ==
               (ref['sequence'], ref['operation'], ref['request_sha256'], ref['reply_sha256'],
                ref['journal_sha256'], ref['broker_sha256']), 'Unverified checkpoint or cached wire reply')
        rows.append((wire, bytes(reply)))
    g.need(len(rows) == 270 and seq == act['terminal_sequence'] == 291 and
           sha(journal) == act['terminal_journal_sha256'] and g.words(journal[:28])[2:] == (2,139,129,129,1),
           'Expected fully exposed V3 owner')
    return plan, journal, broker, rows


class Firmware:
    """Restore a byte-attested broker, not a cold boot or a physical DMA engine."""
    def __init__(self, plan, broker, *, publication=None):
        self.u = u = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        proof = json.loads(g.j.checked(g.j.RET/'RESET.json', g.j.RESET))
        pair,pub,manifest_pin,pins=publication or (BASE,g.PUBLISHED,proof['selected_manifest'],proof['published'])
        manifest = json.loads(g.j.checked(pair/'manifest.json', manifest_pin))
        code = g.j.checked(pub/'CODE-copied.bin', pins['CODE-copied.bin'])
        data = g.j.checked(pub/'DATA-published.bin', pins['DATA-published.bin'])
        g.need(sha(code)==manifest['code']['sha256'],'Published CODE does not match the selected pair')
        prev = json.loads(g.j.checked(g.COLD/'current-pair-a/logical/checked-pair/manifest.json',
                          '9477d41f2d6af41e2968886a17dd7adb9cb035e66c21bbfb3ceb8373cdd43ad6'))
        secs = [s for s in manifest['sections'] if s['component'] == 'rro-wire']
        g.need(secs == [s for s in prev['sections'] if s['component'] == 'rro-wire'],
               'RRO component differs between predecessor trace and selected firmware')
        for addr, img in [(g.j.CODE, code), (g.j.DATA, data)]:
            u.mem_map(addr, (len(img)+4095)&~4095); u.mem_write(addr, img)
        for s in secs:
            g.need(sha(bytes(u.mem_read(s['start'], s['end']-s['start']))) == s['sha256'],
                   'Published RRO section differs from linked bytes')
        self.execs = [(s['start'],s['end']) for s in secs if s['flags'] & 4]
        symfile=pair/'components/rro-wire.elf'
        g.j.checked(symfile,'58104f6d3ec2b92a3e8e345d7f3373467cf9350ea3672790061bd3f011e85c79')
        with symfile.open('rb') as f:
            e=ELFFile(f)
            self.sym={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()}
        self.broker = self.sym['npu_emulation_rro_session_state']
        self.packet = g.alias(g.words(plan)[50])
        self.start = self.sym['npu_rro_session_dispatch']
        self.retire = self.sym['npu_rro_retirement_begin']
        p = g.words(plan); seq = g.words(broker[:16])[3]
        u.mem_map(STACK, 0x8000); u.mem_map(self.packet, 4096); u.mem_map(END,4096)
        u.mem_write(self.broker, broker)
        u.mem_write(g.j.SESSION, pack(*p[4:8], seq))
        u.mem_write(g.ADM+12, pack(*p[6:8]))
        self.calls = self.retirements = 0
        self.checking = False
        self.sp = STACK+0x7000
        def block(cpu, address, size, _):
            if not self.checking:return
            g.need(any(lo <= address and address+size <= hi for lo,hi in self.execs),
                   f'Unexpected RV32 executable block: {address:#x}')
            self.retirements += address <= self.retire < address+size
        def written(cpu, access, address, size, value, _):
            if not self.checking:return
            spans=[(STACK,0x8000),(self.packet,256),(self.broker,len(broker)),(g.j.SESSION+16,4)]
            g.need(any(a<=address and address+size<=a+n for a,n in spans),
                   f'Unexpected CLOSE effect: {address:#x}')
        u.hook_add(UC_HOOK_BLOCK,block);u.hook_add(UC_HOOK_MEM_WRITE,written)
        def unmapped(cpu, access, address, size, value, _):
            raise ValueError(f'Unmapped RV32 access {access} at {address:#x}, PC {cpu.reg_read(rr.UC_RISCV_REG_PC):#x}')
        u.hook_add(UC_HOOK_MEM_INVALID,unmapped)

    def send(self, wire, *, changed_boot=False):
        u=self.u; before=self.retirements
        g.need(len(wire)==256 and g.words(wire)[6]==8,'Only RRO CLOSE can enter this endpoint')
        if changed_boot:
            original = g.words(bytes(u.mem_read(g.j.SESSION,4)))[0]
            u.mem_write(g.j.SESSION,pack(original ^ 1))
        old=u.context_save();u.mem_write(self.packet,wire);u.mem_write(self.sp,pack(0))
        args=(self.broker,g.j.SESSION,g.ADM,g.j.STATE,g.BOOT,self.sym['npu_emulation_cold_setup_state'],self.packet,256)
        for reg,val in zip(g.j.R[10:18],args): u.reg_write(reg,val)
        u.reg_write(g.j.R[1],END);u.reg_write(g.j.R[2],self.sp)
        self.checking=True;u.reg_write(rr.UC_RISCV_REG_MSTATUS,0)
        try:
            u.emu_start(self.start,END,timeout=8_000_000,count=2_000_000)
            g.need(u.reg_read(rr.UC_RISCV_REG_PC)==END and u.reg_read(g.j.R[2])==self.sp and
                   u.reg_read(g.j.R[10])==1 and self.retirements==before+(not changed_boot),'RV32 CLOSE did not return normally')
        finally:
            self.checking=False;u.context_restore(old)
        reply=bytes(u.mem_read(self.packet,256));g.rpc.reply(wire,reply,2 if changed_boot else 0)
        self.calls+=1
        return reply

    def journal(self):
        return bytes(self.u.mem_read(self.broker+232,30356))
