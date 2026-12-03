"""Probe or build a fresh tx3 world. Never alter a running parent or consume its target files."""
import argparse
import gc
import json

from build import AREA, CONFIG, HERE, LINK, LOCK, qualify, readback
from world import Selection, execute
from world_inputs import need
import host
import peer


def world_radio(run,fit):
    stage=run/'objects/target-aarch64_cortex-a53_musl/linux-airoha_an7581/mt76-2026.10.28~0936617d'
    pins={path:fit['modules'][name]['linked_sha256'] for path,name in
          [('mt76.ko','mt76'),('mt7996/mt7996e.ko','mt7996e')]}
    pair=qualify.SCRATCH/'dec03-e5a5-audit/selected-world/current-pair-a/logical/checked-pair'
    need(fit['revision']=='r38721-merged-e5a5b349ed-tx3' and set(fit['checked_pair'].values())==
         {*peer.CHECKED,peer.MANIFEST},'FIT did not contain the checked peer')
    return radio_cases(stage,pins,pair)


def radio_cases(stage,pins,pair):
    imgs=host.modules(stage,pins); fw=peer.Peer(pair); cases=[]
    for g in range(2):
        for length in (33,1500,4096,8191):
            _,r=host.enqueue(imgs,npu=True,group=g,length=length,token=513+g,
                             fixed=True,coherent=not g,mac=length==33,complete=fw.run,mapping_owner=True)
            cases.append((g,length,r['segments'],r['peer']['wire_token'],r['unmapped_length']))
            gc.collect()
    return dict(unstripped_modules=pins,checks=cases,actual_radio_notification=False)

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    mode=cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--probe',action='store_true')
    mode.add_argument('--world',action='store_true')
    cli.add_argument('--attempt',choices=('a','b','c'),default='a')
    args=cli.parse_args()
    evidence=HERE/'EVIDENCE.json'
    doc=json.loads(evidence.read_bytes())
    modules=json.loads((AREA/'radio-result.json').read_bytes())
    need(doc['source_lock_sha256']==modules['lock']==LOCK and doc['compiled_modules']==modules['products'] and
         doc['tx3_npu']==doc['tx3_normal_completions']==36 and doc['tx3_split']==16 and
         doc['actual_radio_notification'] is False and readback()['config']==CONFIG,'Unqualified tx3 source')
    selection=Selection(linked=LINK,pin=LOCK,config=CONFIG,revision='r38721-merged-e5a5b349ed-tx3',
                        output=AREA,evidence=evidence,module=doc['compiled_modules']['mt76.ko'],
                        previous='w1700k-tx1-world-b.service',runner=HERE/'dispatch.py',radio_check=world_radio,
                        extra_helpers=(HERE/'build.py',HERE/'peer.py',HERE/'host.py',
                                       HERE.parent/'2026-12-03-host-tx/wire.py'))
    qualify.UNITS['w1700k-tx3-world-'+args.attempt+'.service']=1536<<20
    execute(args.probe,args.attempt,selection)
