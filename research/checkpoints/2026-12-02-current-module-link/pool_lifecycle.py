"""Drive the live RRO lifecycle over the provider's own mailbox and modeled W1700K pool."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from refresh_inputs import digest, require
import test_rro_wire_native_pair as m


def alias(addr):
    return (addr & 0x3fffffff) | 0x40000000


def expected_reply(wire):
    out = bytearray(wire)
    struct.pack_into('<I', out, 8, 0x3152524e)
    struct.pack_into('<I', out, 28, 0)
    return bytes(out)


def broker_hash(layout, plan, journal, seq):
    head = m.packed([layout['session_magic'], 0, 0, seq])
    require(len(head) == layout['plan_offset'] and len(head)+len(plan) == layout['owner_offset'] and
            layout['session_bytes'] == len(head)+len(plan)+len(journal), 'Unexpected host journal layout')
    return hashlib.sha256(head+plan+journal).hexdigest()


class PoolOracle(m.Oracle):
    def __init__(self, root, plan, start, enrollment, layout):
        self.layout = layout
        self.log = (root/'pool-lifecycle-oracle.log').open('xb')
        env = dict(os.environ,ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1')
        self.process = subprocess.Popen([root/'pool-oracle','lifecycle'], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,stderr=self.log,env=env,preexec_fn=m.no_core,bufsize=0)
        try:
            self.process.stdin.write(plan+m.packed([start,*(x['dma'] for x in enrollment['extents'])]))
            self.process.stdin.flush()
            chain = hashlib.sha256()
            with (root/'enrollment.jsonl').open() as lines:
                for i,(extent,line) in enumerate(zip(enrollment['extents'],lines,strict=True)):
                    wire, self.journal = self.read(256), self.read(layout['journal_bytes'])
                    seq = start+i+1
                    require(m.words(wire)[5:7] == [seq,m.ENROLL], 'Disordered reconstructed ENROLL')
                    broker = broker_hash(layout,plan,self.journal,seq)
                    chain.update(wire+expected_reply(wire)+self.journal+bytes.fromhex(broker))
                    require(json.loads(line) == dict(ordinal=i,sequence=seq,extent=extent,broker_sha256=broker,
                            rolling_sha256=chain.hexdigest()), 'Reconstructed enrollment disagrees at '+str(i))
            require(chain.hexdigest() == enrollment['rolling_sha256'], 'Wrong enrollment terminal state')
        except BaseException:
            self.close(False)
            raise


def actions(phase):
    for ordinal in range(1 if phase == 'first' else 129):
        yield m.PUBLISH, ordinal, 0
    if phase != 'first':
        yield m.HARDWARE, 0, 0
        for generation in (1,2):
            for session in ((0,1024) if phase == 'pilot' else range(1025)):
                for op in (m.RESET,m.MCU_BEGIN,m.MCU_COMPLETE):
                    yield op, session, generation
        yield m.CLOSE, 0, 0


class Memory:
    def __init__(self, h, cold, extents):
        self.h = h
        self.regions = {}
        self.mailbox = alias(cold[0]['dma'])
        for s in cold+extents:
            lo, reserved = alias(s['dma']), s['reserved']
            data = bytearray(h.cpu.mem_read(lo,reserved))
            if type(s['role']) is int:
                require(not any(data), 'Nonzero fresh RRO allocation before test initialization')
                data[:] = bytes([0xa5])*reserved
                h.cpu.mem_write(lo,bytes(data))
            self.regions[lo] = data
        self.sram = bytearray(h.cpu.mem_read(m.SRAM,0x4754))
        h.initial_retained = [(alias(s['dma']),bytes(self.regions[alias(s['dma'])])) for s in cold[1:]]

    def reply(self, packet):
        self.regions[self.mailbox][:len(packet)] = packet

    def check(self):
        chain = hashlib.sha256()
        for lo,expected in sorted(self.regions.items()):
            got = bytes(self.h.cpu.mem_read(lo,len(expected)))
            require(got == expected, 'Retained pool contents changed at '+hex(lo))
            chain.update(struct.pack('<II',lo,len(got))+got)
        require(bytes(self.h.cpu.mem_read(m.SRAM,len(self.sram))) == self.sram, 'Unexpected native SRAM state')
        self.h.code_readback()
        return chain.hexdigest()

    def scope_offset(self, scope, reported):
        idx = scope['slot']
        require(0 <= idx < len(reported), 'Invalid host journal slot')
        extent = reported[idx]
        ptr = alias(extent['dma'])
        offset = scope['base']-ptr
        require(scope['pointer'] == ptr and 0 <= offset <= extent['bytes']-scope['bytes'] and ptr in self.regions,
                'Firmware I/O would escape the independently placed extent')
        return self.regions[ptr],offset

    def expect_effect(self, scope, counts, mem, off):
        size = scope['bytes']
        publish = scope['kind'] == 'publish'
        seed = (0xa5 if scope['ordinal'] == 128 else 0) if publish else 0x35
        pattern = m.pattern(size,seed)
        require(bytes(self.h.cpu.mem_read(scope['base'],size)) == pattern, 'Wrong published/reset extent contents')
        mem[off:off+size] = pattern
        if publish:
            struct.pack_into('<I',self.sram,scope['table']-m.SRAM,scope['pointer'])
        require(self.h.get32(scope['table']) == scope['pointer'], 'Wrong native table pointer')
        demand = (int(publish),2,24576 if size==65536 else 1024,24576 if size==65536 else 1024)
        seen = tuple(counts.get(k,0) for k in ('table_writes','table_reads','extent_writes','extent_reads'))
        require(seen == demand, 'Incomplete RRO I/O: '+repr((seen,demand)))


def run(h, port, plan, cold, enrollment, layout, start, root, phase):
    require(phase in ('first','pilot','full'), 'Unknown lifecycle phase')
    (root/'pool-plan.bin').write_bytes(plan)
    oracle = PoolOracle(root,plan,start,enrollment,layout)
    okay = False
    try:
        m.compare_broker(h,oracle,plan,enrollment['last_sequence'],root,'reconstructed-enrollment')
        memory = Memory(h,cold,enrollment['extents'])
        chain = hashlib.sha256(bytes.fromhex(enrollment['rolling_sha256']))
        counts, snapshots = Counter(), {}
        with (root/'lifecycle.jsonl').open('x',buffering=1) as log:
            for op, arg, gen in actions(phase):
                seq = m.next_sequence(h)
                wire,journal = oracle.request(op,seq,arg,gen)
                scope = m.effect_scope(plan,journal,layout,op,arg)
                effect = op in (m.PUBLISH,m.RESET)
                if effect:
                    mem,off = memory.scope_offset(scope,enrollment['extents'])
                    if op == m.RESET:
                        seed = b'\x35'*scope['bytes']
                        h.cpu.mem_write(scope['base'],seed)
                        mem[off:off+len(seed)] = seed
                flags, response, rec = h.mailbox(wire,scope,address=port.request_address)
                obs = rec['counts']
                require(flags == 7 and obs.get('mailbox_veneer') == obs.get('mailbox_binding') == 1 and
                        obs.get('blocks',0) > 0, 'Missing native mailbox dispatch')
                m.reply(wire,response)
                memory.reply(response)
                broker = m.compare_broker(h,oracle,plan,seq,root,'pool-'+str(seq))
                if effect:
                    memory.expect_effect(scope,obs,mem,off)
                else:
                    require(not any(obs.get(k,0) for k in ('table_writes','table_reads','extent_writes','extent_reads')),
                            'Metadata RPC accessed an RRO DMA extent')
                counts[op] += 1
                chain.update(m.packed([op,arg,gen,seq])+wire+response+journal+bytes.fromhex(broker))
                row = dict(operation=op,argument=arg,generation=gen,sequence=seq,broker_sha256=broker,
                           request_sha256=m.digest(wire),reply_sha256=m.digest(response),journal_sha256=m.digest(journal),
                           rolling_sha256=chain.hexdigest(),wall_ns=rec['wall_ns'],memory_counts={k:obs.get(k,0) for k in
                           ('table_writes','table_reads','extent_writes','extent_reads')})
                log.write(json.dumps(row)+'\n')
                if (op == m.PUBLISH and arg in (0,128)) or op in (m.HARDWARE,m.CLOSE) or (op == m.MCU_COMPLETE and arg==1024):
                    snapshots[str(seq)] = memory.check()
                if op in (m.HARDWARE,m.CLOSE):
                    ready,seen = h.execute(m.READY_VENEER,[])
                    require(ready == int(op==m.HARDWARE) and seen['counts'].get('cold_ready_binding') == 1,
                            'Native cold admission differs from RRO phase')
                if op==m.PUBLISH and arg%16==0:
                    print('Verified publication',arg,'sequence',seq,flush=True)
        require(counts == Counter(op for op,_,_ in actions(phase)), 'Incomplete requested schedule')
        okay = True
        return dict(phase=phase,counts=dict(counts),rolling_sha256=chain.hexdigest(),memory_checks=snapshots,
                    transcript_sha256=digest(root/'lifecycle.jsonl'),enrollment_transcript_sha256=digest(root/'enrollment.jsonl'),
                    plan_sha256=m.digest(plan),host_oracle_sha256=digest(root/'pool-oracle'),checker_sha256=digest(Path(__file__)),
                    modeled_mcu_completions=counts[m.MCU_COMPLETE],full_positive_profile=phase=='full',
                    physical_dma_retirement=False)
    finally:
        oracle.close(okay)
