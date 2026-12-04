"""Portable regressions for the composed reader, native credit oracle and cold-vs-isolated boundary."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
import unittest

ROOT=Path(__file__).resolve().parents[1]
D=ROOT/'research/checkpoints/2026-12-04-rx-reader'
INGRESS=D.with_name('2026-12-04-rx-staging-ingress')
FW=ROOT/'firmware/npu/rx-reader'
def read(p):return json.loads(p.read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()


class ReaderEvidence(unittest.TestCase):
    def test_sources_and_pair_match_two_independent_checks(self):
        proof=read(D/'READER_PAIR.json');b=proof['build'];a=read(D/'CONTROLS.json')['raw_audit']
        self.assertFalse(b['production_selected'] or proof['installable'] or proof['physical'])
        self.assertEqual(b['production_lock_sha256'],sha(ROOT/'firmware/source-lock.json'))
        self.assertEqual(b['source'],{p.name:sha(p) for p in FW.iterdir() if p.is_file()})
        self.assertEqual((b['parent_code'],b['parent_data']),tuple(read(INGRESS/'PAIR.json')['build'][k] for k in ('code','data')))
        self.assertEqual((b['site'],b['entry'],b['body_bytes'],b['original_bytes']),(0x8400c284,0x84054400,1654,1836))
        self.assertEqual((a['reader']['sha256'],a['reader']['elf_sha256'],a['child']['code_sha256'],a['child']['data_sha256']),
                         (b['body_sha256'],b['elf'],b['code'],b['data']))
        self.assertEqual(a['reader']['abi'],dict(rxr_enqueue=0x8400ac30,rxr_release=0x84004d0e,rxr_diagnostic=0x840048f4))
        self.assertEqual(read(D/'GHIDRA.json')['elf'],b['elf'])

    def test_loader_mixed_pairs_reject_before_either_copy(self):
        p=read(D/'READER_PAIR.json');rows=p['loader']['rows'];ok=rows['candidate']
        self.assertEqual((ok['result'],ok['copies'],ok['published'],ok['exposed']),(0,2,True,True))
        self.assertEqual((ok['copied'],ok['data']),(p['build']['code'],p['build']['data']))
        self.assertNotEqual(ok['data'],ok['runtime_data']);self.assertEqual(ok,rows['repeated'])
        self.assertEqual(len(p['ingress_cross']),2)
        for x in [rows['mixed-code'],rows['mixed-data'],rows['corrupt-data-payload'],*p['ingress_cross'].values()]:
            self.assertEqual((x['result'],x['requests']),(-22,2))
            self.assertFalse(any(x[k] for k in ('copies','exposed','published','io_writes','module_pins','random_calls')))

    def test_single_owner_rejects_duplicate_credit_and_reordered_fourth_ack(self):
        mod=runpy.run_path(str(D/'workers/05-ticket-oracle/credit_oracle.py'))
        rows={r['case']:r for r in read(D/'TICKETS.json')['trials']};r=rows['seventh-part-over-six-tickets']
        self.assertEqual([e['count'] for e in r['source_rows']],[2,0,-1,3,1,1])
        tickets=[mod['Ticket'](e['count'] if e['count']>=0 else None,tuple(e['blocks'])) for e in r['source_rows']]
        primary=mod['Primary'](0x400,0xffd,0x45100000,0x47600000,0x47400000,0x47500000,8191,
                               1535,(r['credit_stats'],0xfffffffd))
        events=[('mmio' if a==0x47600000 else 'store',a,z,v) for op,a,z,v in r['focus']
                if op=='w' and a not in (0x3e904590,0x47600108)]
        mod['check_trace'](primary,tickets,events)
        pos=next(i for i,x in enumerate(events) if x[0]=='mmio')
        self.assertEqual(events[pos][3],0x400)
        with self.assertRaises(mod['TraceMismatch']):mod['check_trace'](primary,tickets,events[:pos]+[events[pos+1],events[pos]]+events[pos+2:])
        with self.assertRaises(mod['TraceMismatch']):mod['check_trace'](primary,tickets,events[:pos+2]+events[pos+1:])
        self.assertEqual(len(r['enqueue']),7);self.assertEqual(r['linux'],read(D/'LINUX.json')['trials'][-1]['skb']['sha256'])

    def test_source_return_is_not_block_credit_or_tx_completion(self):
        doc=read(D/'TICKETS.json');self.assertTrue(doc['all_three_equal']);self.assertFalse(doc['physical'] or doc['irq_injected'])
        rs={r['case']:r for r in doc['trials']};self.assertEqual(len(rs),15)
        busy=rs['collect-then-stage-busy'];self.assertEqual(busy['release'],[2,21,4,26,19])
        drop=rs['oversize-drop-and-next-packet'];self.assertEqual(len(drop['release']),9)
        self.assertEqual(drop['diagnostic'],[0x8401c6e4]);self.assertEqual(len(drop['enqueue']),2)
        self.assertEqual(rs['incoming-phase-miss']['rc'],1);self.assertFalse(rs['incoming-phase-miss']['focus'])
        ctrl=read(D/'CONTROLS.json');self.assertEqual(len(ctrl['credit_oracle']),14)
        self.assertEqual(sum(s['fired'] for s in ctrl['station']),4)
        self.assertEqual(ctrl['irq']['latch']['independently_evidenced_sources'],{'16':[],'17':[]})

    def test_alternate_ring_publication_keeps_both_selected_fences(self):
        p=read(D/'TYPE4.json');b=read(D/'READER_PAIR.json')['build']
        for t in p['trials']:
            if t['mode']=='held':
                self.assertEqual(t['events'],[]);self.assertEqual((t['cursor'],t['rc']),(2047,None))
                self.assertEqual(t['owner_reads'],[3,3,3])
            else:
                self.assertEqual(t['events'],[['fence'],['slot',4,4,7],['slot',8,4,644],['fence'],['slot',0,4,4]])
                self.assertEqual(t['fence_pcs'][:2],[[0x84054000,0x8405400c]]*2)
                self.assertTrue(all(b['symbols']['rxr_singleton']<=pc<b['entry']+b['body_bytes'] for pc in t['fence_pcs'][2]))
                self.assertEqual(t['cursor'],0)
        routes=read(D/'ROUTES.json');self.assertEqual(len(routes['singletons']['cases']),9)
        self.assertEqual(routes['type4'],sha(D/'TYPE4.json'))

    def test_nonlinear_packet_identity_and_incomplete_controls(self):
        doc=read(D/'LINUX.json');self.assertFalse(any(doc[k] for k in ('physical','irq_injected','installable','drain_observed','mac80211_acceptance')))
        for c in doc['cohorts'].values():self.assertEqual((c['completed'],c['retention']),(16,240))
        for x in doc['trials']:
            n=x['n'];m=x['marker'];skb=x['skb']
            data=bytes.fromhex('02000000000202000000000188b5')+b''.join(
                 hashlib.sha256(struct.pack('<III',n,m,k)).digest() for k in range(55))[:1754]
            self.assertEqual((skb['bytes'],skb['fragments'],skb['frontier'],skb['sha256']),
                             (1768,n-1,'ieee80211_rx_list',hashlib.sha256(data).hexdigest()))
            self.assertEqual(x['retention'][0],3*n);self.assertEqual(x['block_edge']['reader'],x['block_edge']['selected'])
            self.assertEqual(len(x['block_edge']['reader']['link_reads']),int(n>=5))

    def test_cold_gate_does_not_admit_the_isolated_caller(self):
        cold=read(D/'HART6.json');boot=read(D/'READER_BOOT.json');poll=read(D/'POLL.json')
        self.assertEqual(cold['boot_sha256'],sha(D/'READER_BOOT.json'))
        self.assertEqual(boot['events'],read(INGRESS/'BOOT.json')['events'])
        self.assertEqual(cold['worker'],next(w for w in boot['events']['workers'] if w['hart']==6))
        self.assertFalse(cold['ready_forced'] or cold['physical'] or cold['admission'] or cold['reader_calls'])
        self.assertEqual([e[0] for e in cold['pcs']],['poller-entry','gate_core6_startup','gate_core6_startup-body','barrier-poll'])
        self.assertEqual((cold['before'],cold['after']),([0,0,0,1,0],[0,0,0,1,1]))
        self.assertEqual(cold['stopped_pc'],0x840400b2)
        for x in poll['trials']:
            miss=x['mode']=='phase-miss'
            self.assertEqual((x['return_pc'],x['result'],x['next_gate'],x['countdown_stores']),
                             (0x8400cd92,int(miss),0x8400cd9e if miss else 0x8400cd8a,10000 if miss else 0))
            self.assertEqual(x['gate_cells_unchanged'],[0,0,0])
        self.assertFalse(poll['cold_admission'] or poll['physical'])

    def test_all_worker_sources_and_qualification_bindings(self):
        idx=read(D/'WORKERS.json')
        self.assertEqual((idx['model'],idx['effort'],len(idx['roles'])),('gpt-6.2-sol','max',12))
        self.assertEqual(sum(len(v['files']) for v in idx['roles'].values()),28)
        self.assertEqual(sum(v['completed_calls']+v.get('previous',{}).get('completed_calls',0) for v in idx['roles'].values()),96)
        self.assertEqual(idx['integrated_firmware'],{p.name:sha(p) for p in FW.iterdir() if p.is_file()})
        for name,v in idx['roles'].items():
            self.assertEqual(v['integrated_files'],{p.name:sha(p) for p in (D/'workers'/name).iterdir() if p.is_file()})
            self.assertTrue(v['qualification'])
            for receipt,h in v['qualification'].items():self.assertEqual(sha(D/receipt),h)
        self.assertTrue(all(v['passed'] and v['optional_skips']==0 for v in read(D/'UNIT_CHECKS.json').values()))
