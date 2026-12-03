"""Portable checks for the checked mt76 cold refill and radio-command qualification."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
HERE=ROOT/'research/checkpoints/2026-12-03-tx6-pci-dma'
REL='package/kernel/mt76/patches/903-w1700k-require-cold-rx-refill.patch'
PATCH=ROOT/'firmware/overlay/openwrt'/REL


class ColdRefill(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e=json.loads((HERE/'EVIDENCE.json').read_bytes())

    def test_locked_radio_patch_and_package(self):
        lock=json.loads((ROOT/'firmware/source-lock.json').read_bytes())
        pin=hashlib.sha256(PATCH.read_bytes()).hexdigest()
        self.assertEqual({r['path']:r['sha256'] for r in lock['openwrt']['changed_files']}[REL],pin)
        self.assertEqual(self.e['build']['patch'],pin)
        p=self.e['package'];b=self.e['build']
        self.assertEqual(p['version_order'],'<')
        self.assertTrue(p['parent']['version'].endswith('-r2') and p['selected']['version'].endswith('-r3'))
        self.assertEqual((p['parent']['module'],p['selected']['module']),(b['parent'],b['corrected']))
        self.assertEqual(b['repeat'],b['corrected'])
        self.assertNotEqual(p['parent']['installed'],p['selected']['installed'])
        self.assertEqual(p['parent']['depends'],p['selected']['depends'])

    @unittest.skipUnless(shutil.which('cc'),'C compiler not available')
    def test_actual_guard_for_all_cold_queue_depths(self):
        # Exercise the exact added hunk, including the unchecked legacy branch.
        code='\n'.join(l[1:] for l in PATCH.read_text().splitlines() if l.startswith('+') and not l.startswith('+++'))
        self.assertIn('READ_ONCE',code)
        src='''#include <errno.h>
#define READ_ONCE(x) (x)
struct device { struct { int hold; } npu_dma; };
struct queue { int ndesc, queued; };
static int step(struct device *dev, struct queue *q) {
    int err = 0;
''' +code+'''
    return 1;
out:
    return err;
}
int main(void) {
    struct device dev; struct queue q = {512,0};
    for (int hold=0; hold<=1; hold++) for (int posted=0; posted<512; posted++) {
        dev.npu_dma.hold=hold; q.queued=posted;
        if (step(&dev,&q)!=(hold && posted<511 ? -ENOMEM : 1)) return 1;
    }
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as t:
            exe=Path(t)/'guard'
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-x','c','-','-o',exe],
                           input=src,text=True,check=True,capture_output=True)
            subprocess.run([exe],check=True,timeout=5)

    def test_matched_native_failures(self):
        runs=self.e['runs'];a,b,c=runs['previous'],runs['partial'],runs['empty']
        self.assertEqual((a['posted'],a['npu_return'],a['npu_napi_enabled']),([511,17],0,[True,True]))
        self.assertEqual((b['posted'],b['npu_return'],b['npu_napi_enabled']),([511,17],-12,[True,False]))
        self.assertEqual((c['posted'],c['npu_return'],c['npu_napi_enabled']),([0,None],-12,[False]))
        self.assertEqual(a['rings'],b['rings'])
        self.assertEqual(a['posted_sha256'],b['posted_sha256'])
        self.assertEqual((a['tasklet_schedules'],b['tasklet_schedules'],c['tasklet_schedules']),(1,0,0))
        self.assertEqual(c['queues'],15)
        self.assertEqual(len({r['wire_sha256'] for r in runs.values()}),1)
        self.assertEqual(len({r['label'] for r in runs.values()}),5)

    def test_healthy_dma_accounting(self):
        n=self.e['normal'];rings=self.e['rings'];event,=[r for r in rings if r['event']]
        self.assertEqual((event['name'],event['dma'],event['n'],event['stride']),('txfree0',n['checked_event_dma'],512,16))
        self.assertEqual(n['event_serial'],17)
        self.assertEqual(n['mailboxes'],[0x83000000+i*4096 for i in range(8)])
        self.assertEqual(len(rings),16)
        self.assertEqual(n['provider_queue_bytes'],sum(r['n']*(40+r['stride']) for r in rings))
        self.assertEqual(n['entries_bytes'],sum(r['n']*40 for r in rings))
        self.assertEqual(n['coherent_reserved_pages'],125)
        self.assertEqual(n['posted_pages'],7670)
        self.assertEqual([n['posted'][k] for k in ('npu-rx0','npu-rx1','rro0','rro2')],[511,511,0,0])
        self.assertTrue(n['bidirectional_checks'])

    def test_radio_command_and_qualification_limits(self):
        m=self.e['radio_mcu']
        self.assertEqual((m['command_id'],m['op'],m['sequence'],m['bytes'],m['qid']),(16,'GET',1,68,17))
        self.assertEqual((m['producer_index'],m['consumer_index']),(1,0))
        self.assertTrue(m['modeled_rom_download_ready'])
        self.assertIn('mt76_dma_tx_queue_skb_raw',m['native'])
        self.assertEqual(m['native'][-1],'mt76_mcu_get_response')
        self.assertEqual((self.e['parked'],self.e['masks'],self.e['drain_state']),([1]*8,[255]*3,[0]*13))
        self.assertFalse(any(self.e[k] for k in ('board','actual_radio_firmware_reply','tx1','physical_traffic','full_fit')))
