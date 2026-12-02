"""Check the new board-pool proof and the narrow generated-source permission repair."""
from collections import Counter
import io
import hashlib
import json
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1] / 'research/checkpoints/2026-12-02-current-module-link'))
from boot_published import Mailbox
from repair_prepared_modes import candidate
import pool_lifecycle as live
import verify_pool_trace as proof


class GeneratedModes(unittest.TestCase):
    def test_plan_only_tightens_expected_owned_bytes(self):
        with TemporaryDirectory() as tmp:
            base=Path(tmp)
            f=base/'input'
            f.write_bytes(b'source')
            f.chmod(0o664)
            pin=hashlib.sha256(b'source').hexdigest()
            self.assertEqual(candidate(f,base,0o644,pin)[2],0o644)
            self.assertEqual(stat.S_IMODE(f.stat().st_mode),0o664)
            with self.assertRaisesRegex(ValueError,'modified input'):
                candidate(f,base,0o644,'0'*64)
            f.chmod(0o666)
            with self.assertRaisesRegex(ValueError,'permissions'):
                candidate(f,base,0o644,pin)
            alias=base/'alias'
            alias.symlink_to(f)
            with self.assertRaises(ValueError):
                candidate(alias,base,0o644,pin)
            with self.assertRaisesRegex(ValueError,'type'):
                candidate(base,base,0o755,pin)


class PoolWitness(unittest.TestCase):
    def test_mapped_padding_and_adjacent_pages_are_not_payload(self):
        cpu=SimpleNamespace(mem_map=lambda *a:None,hook_add=lambda *a:None)
        h=SimpleNamespace(cpu=cpu,retained=[],rpc_active=False)
        m=Mailbox(h,[dict(dma=0x83000000,bytes=256,reserved=4096,role='mailbox')])
        ext=dict(dma=0x83002000,bytes=4100,reserved=8192,role=1)
        m.map_span(ext)
        self.assertEqual(h.rpc_extent_pages,{0x43002,0x43003})
        m._watch(cpu,0,0x43002ffe,4,0,'read')
        m._watch(cpu,0,0x43003000,4,0,'write')
        self.assertEqual(m.extent_writes,1)
        for address,size in [(0x430000ff,2),(0x43001000,1),(0x43003002,4),(0x43004000,1)]:
            with self.assertRaisesRegex(ValueError,'beyond'):
                m._watch(cpu,0,address,size,0,'read')
        with self.assertRaisesRegex(ValueError,'Overlapping'):
            m.map_span(ext)

    def test_relocation_does_not_whitelist_other_retained_cold_pages(self):
        h=live.m.Pair.__new__(live.m.Pair)
        h.rpc_payload=0x43000000
        h.rpc_active=True
        h.rpc_extent_pages={0x43002}
        h.retained=[(0x43001000,256),(0x43002000,4096)]
        h.counts=Counter()
        called=[]
        h.effect=lambda *args:called.append(args)
        h.read_hook(None,0,0x43002000,4,0,None)
        self.assertEqual(called,[(0x43002000,4,0,False)])
        self.assertFalse(h.is_rro_dma(live.m.DMA,4))
        with self.assertRaisesRegex(AssertionError,'protected retained'):
            h.read_hook(None,0,0x43001000,4,0,None)

    def test_full_schedule_and_representative_edges(self):
        for p in (0,1,2):
            for phase,total in [('first',1),('pilot',143),('full',6281)]:
                actions=list(proof.schedule(p,phase))
                self.assertEqual(actions,list(live.actions(phase)))
                self.assertEqual(len(actions),total)
        ext=[dict(dma=0x1000,bytes=4000,reserved=4096),dict(dma=0x2000,bytes=4,reserved=4096)]
        self.assertEqual(proof.reserve(0x1000,8192,ext),8192)
        with self.assertRaisesRegex(ValueError,'first aligned free'):
            proof.reserve(0x1000,8192,[ext[0],ext[0]])

    def test_rpc_verifier_rejects_changed_journal_and_false_memory(self):
        layout=dict(session_magic=123,plan_offset=16,owner_offset=232,session_bytes=30588)
        plan=bytes(216)
        wire=live.m.packed([0x3f,2,0x3151524e,1,256,10,live.m.PUBLISH,0]+[0]*56)
        journal=bytes(30356)
        h=SimpleNamespace(layout=layout,request=lambda *a:(wire,journal))
        ack=proof.reply(wire)
        broker=proof.broker(layout,plan,journal,10)
        chain=hashlib.sha256(bytes(32))
        chain.update(live.m.packed([live.m.PUBLISH,0,0,10])+wire+ack+journal+bytes.fromhex(broker))
        x=dict(operation=live.m.PUBLISH,argument=0,generation=0,sequence=10,broker_sha256=broker,
               request_sha256=live.m.digest(wire),reply_sha256=live.m.digest(ack),journal_sha256=live.m.digest(journal),
               rolling_sha256=chain.hexdigest(),wall_ns=1,memory_counts=dict(table_writes=1,table_reads=2,extent_writes=24576,extent_reads=24576))
        mb,ptr=0x43000000,0x43010000
        ext=[dict(role=1,index=0,dma=0x83010000,bytes=65536)]
        expected={mb:bytearray(4096),ptr:bytearray(live.m.pattern(65536,0))}
        expected[mb][:256]=ack
        snapshot={'10':proof.pool_digest(expected)}
        def run(row,check):
            return proof.check_actions(io.StringIO(json.dumps(row)+'\n'),h,0,'first','0'*64,plan,9,
                                       {mb:bytearray(4096),ptr:bytearray([0xa5])*65536},mb,ext,check)
        self.assertEqual(run(x,snapshot)[0],chain.hexdigest())
        for row,checks in ((dict(x,journal_sha256='f'*64),snapshot),(dict(x,sequence=11),snapshot),
                           (dict(x,memory_counts={}),snapshot),(x,{'10':'0'*64})):
            with self.assertRaises(ValueError):
                run(row,checks)


if __name__=='__main__':
    unittest.main()
