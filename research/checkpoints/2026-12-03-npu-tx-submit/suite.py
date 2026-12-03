"""Check the selected host objects, both firmware handoffs, and ordinary v5 TXFREE returns."""
import argparse
from collections import Counter
import gc
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys

from build import AREA,CONFIG,HERE,LOCK,qualify,readback
from world_inputs import digest,need,save
import host
import peer
import enqueue as host_c

PARENT='274a8623522a185e183edc1768920bacf718e8af423c93f9d760696bd15b4df7'


def run():
    budget=qualify.admit()
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    cfg=readback()
    product=json.loads((AREA/'radio-result.json').read_bytes())
    prepared=json.loads((AREA/'prepare-result.json').read_bytes())
    need(prepared['lock']==product['lock']==cfg['lock']==LOCK and prepared['config']==cfg['config']==CONFIG and
         product['changed']==['dma.c','mt76.h','mt7996/mac.c','npu.c'],'Different source or radio build')
    prior=qualify.SCRATCH/'dec03-e5a5-tx1-audit'
    base=json.loads((prior/'module-result.json').read_bytes())
    need(base['lock']==PARENT and all(base['products'][n]==pin for n,pin in host.OLD.items()),'Wrong parent')
    modules={'tx1':host.modules(prior/'radio-b/mt76',host.OLD),
             'tx3':host.modules(AREA/'radio/mt76',product['products'])}
    pair=qualify.SCRATCH/'dec03-e5a5-audit/selected-world/current-pair-a/logical/checked-pair'
    fw=peer.Peer(pair)
    rows=[]; busy=[]
    for which,images in modules.items():
        sizes=[33,64,72,1500,4095] if which=='tx1' else [33,64,72,1500,4095,4096,4097,6143,8191]
        for group in range(2):
            for coherent in ((True,False) if which=='tx3' else (True,)):
                for ix,length in enumerate(sizes):
                    addr=(0xffffffff-length+1 if length==8191 and group==1 else host.BUFFER)
                    desc,r=host.enqueue(images,npu=True,group=group,length=length,mac=length==33,
                                        token=257+group*512+ix,fixed=which=='tx3',coherent=coherent,
                                        complete=fw.run,dma_addr=addr,mapping_owner=which=='tx3')
                    rows.append(dict(revision=which,**r))
                    if which=='tx3' and coherent and length==1500:
                        busy.append(fw.run(desc,r,busy=True))
                    gc.collect()
            for length in (33,1500):
                _,r=host.enqueue(images,npu=False,group=group,length=length,token=721+group,
                                 fixed=which=='tx3',coherent=False,mac=length==33,
                                 dma_addr=host.BUFFER if length==33 else host.BUFFER+(1<<32))
                rows.append(dict(revision=which,**r));gc.collect()
    counts=Counter((r['revision'],r['npu']) for r in rows)
    need(counts=={('tx1',True):10,('tx1',False):4,('tx3',True):36,('tx3',False):4} and
         len(busy)==2,'Incomplete old/new or generic matrix')
    new=[r for r in rows if r['revision']=='tx3' and r['npu']]
    old=[r for r in rows if r['revision']=='tx1' and r['npu']]
    need(all(r['published_length']==72 for r in old) and
         any(r['published_length']>r['length'] for r in old) and any(r['published_length']<r['length'] for r in old)
         and all(r['length']==r['published_length']==r['peer']['wire_txp_length']==r['unmapped_length']
                 and r['skb_completions']==1 for r in new),'Full/parse/mapping ownership regression')
    need(all((r['peer']['staged_token']==0 and r['peer']['wire_token']==r['token'])
             if r['form']=='mac-txp' else r['peer']['staged_token']==r['token'] for r in new),'Wrong format token')
    fixture=host_c.run(AREA/'radio/mt76',AREA)
    (qualify.ROOT/'.migration').mkdir(exist_ok=True)
    export=qualify.ROOT/'.migration/tx3-export.json'
    subprocess.run([sys.executable,'-B',qualify.ROOT/'tools/migration/verify_source_export.py','--output',export],check=True)
    transcript=AREA/'packets.json';save(transcript,rows)
    samples=[r for r in rows if r['group']==1 and r['coherent'] and r['npu'] and
             (r['length'] in (33,8191) and r['revision']=='tx3' or r['length']==1500 and r['revision']=='tx1')]
    report=dict(source_lock_sha256=LOCK,config_sha256=CONFIG,upstream=cfg['refs'],source_exports=json.loads(export.read_bytes()),
        prepared_files=product['sources'],changes_from_901=product['changed'],radio_result_sha256=digest(AREA/'radio-result.json'),
        kernel_receipt=product['kernel_receipt'],compiled_modules=product['products'],compiled_host={'module_sha256':product['products']['mt76.ko']},
        checked_firmware=dict(code=peer.CHECKED[0],data=peer.CHECKED[1],manifest=peer.MANIFEST),
        parents=dict(tx1=PARENT,tx1_core=base['products']['mt76.ko']),packet_transcript_sha256=digest(transcript),
        rows=len(rows),tx1_npu=10,tx1_generic=4,tx3_npu=36,tx3_generic=4,
        tx3_split=sum(len(r['segments'])>1 for r in new),tx3_normal_completions=len(new),
        repeated_notifications=len(new),backpressure=busy,host_c=fixture,samples=samples,budget=budget,
        hardware=False,physical_dma_retirement=False,actual_radio_notification=False,world_fit=False)
    save(AREA/'result.json',report)
    print('Verified',len(rows),'linked host paths;',len(new),'corrected NPU completions;',
          report['tx3_split'],'split-description cases; receipt:',digest(AREA/'result.json'))


if __name__=='__main__':
    run()
