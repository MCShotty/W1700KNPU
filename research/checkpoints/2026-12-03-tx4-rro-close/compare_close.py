"""Qualify an isolated kernel rebuild against the original linked provider and pinned RV32 pair."""
import argparse
import copy
import gc
import hashlib
import json
import os
from pathlib import Path
import subprocess

import held
import host_close as hc
import inputs as g
import tx5_receipts as rb
import rebuild

SHA=lambda data:hashlib.sha256(data).hexdigest()
OLD='7a9c43426924689c904eea5a9d42c08c3943b753'
NEW='ded86e7e4472ecb4bcfd93189960bf07601b4041c8983b07f376664a233328fa'
PATCH=rebuild.PATCH.relative_to(g.ROOT/'firmware/overlay/openwrt').as_posix()
CORE=g.S/'dec03-tx4-rro-close'


def source():
    def old(path):return subprocess.check_output(['git','-C',g.ROOT,'show',OLD+':'+path])
    f='firmware/source-lock.json';base=json.loads(old(f));lock=json.loads(g.j.checked(g.ROOT/f,NEW))
    label='r38721-merged-e5a5b349ed-tx5';before=old('firmware/build.config')
    cfg=(g.ROOT/'firmware/build.config').read_bytes()
    g.need(before.count(b'e5a5b349ed-tx4')==1 and before.replace(b'e5a5b349ed-tx4',b'e5a5b349ed-tx5')==cfg and
           (g.ROOT/'firmware/overlay/openwrt/version').read_text()==label+'\n','Unreviewed board configuration')
    expect=copy.deepcopy(base);exports=expect['openwrt']['changed_files']
    row,=(r for r in exports if r['path']=='version');row['sha256']=SHA((label+'\n').encode())
    exports.append(dict(path=PATCH,mode='0o644',sha256=rebuild.sha(rebuild.PATCH)));exports.sort(key=lambda r:r['path'])
    expect['snapshot']=base['snapshot'].replace('tx4','tx5')
    expect['build_directory']=base['build_directory'].replace('tx4','tx5')
    g.need(expect==lock and base['checked_npu_pair']==lock['checked_npu_pair'],'Unexpected firmware delta')
    return dict(revision=label,lock=NEW,kernel=lock['kernel'],checked_pair=lock['checked_npu_pair'],
                patch=rebuild.sha(rebuild.PATCH),config=SHA(cfg))


def run(kbuild,out):
    g.need(os.statvfs(g.ROOT).f_flag&os.ST_RDONLY and out.parent==CORE and not any(out.iterdir()),
           'Check inside a read-only checkout with a fresh proof directory')
    def save(name,doc):
        data=(json.dumps(doc,sort_keys=True,indent=2)+'\n').encode()
        with (out/name).open('xb') as f:f.write(data)
        return SHA(data)
    src=source();caller=g.recompile();build=json.loads((kbuild/'result.json').read_bytes())
    g.need(build['patch_sha256']==src['patch'] and build['reference_ko_sha256']==hc.l.PROVIDER_PIN and
           build['builds']['original']['composite_sha256']=='74e33cc6bb2c571b83869cd9b8661ecfbe1bab1e24901c9fd1193461c9088096',
           'Wrong baseline provider or patch')
    reports={};proofs={};results={}
    for key,fixed in [('original',False),('corrected',True)]:
        mod=kbuild/key/'airoha_npu.ko';pin=build['builds'][key]['ko_sha256']
        rows=hc.run(mod,pin);rb.matrix(rows,fixed)
        proofs[key]=save(key+'.json',rows);reports[key]=rows
        gc.collect()
    mod=kbuild/'corrected/airoha_npu.ko';pin=build['builds']['corrected']['ko_sha256']
    joined=[held.run(mod,pin,n) for n in ('normal','reply-lost')]
    rb.held(joined);proofs['held']=save('held.json',joined)
    for key,rows in reports.items():
        results[key]={v['case']:[v['first'],v['second']] for v in rows if v['entry']=='mt76-close'}
    controls=[]
    for index,field,value in [(0,'deliveries',2),(0,'owner_ack_slot',0),(1,'second',0),
                              (2,'completed_status_reads',1),(4,'remote_phase',3),(8,'first',0),
                              (13,'drains',1)]:
        altered=copy.deepcopy(reports['corrected']);altered[index][field]=value
        try:rb.matrix(altered,True)
        except ValueError:controls.append([index,field])
        else:raise ValueError('Receipt control accepted: '+field)
    for field,value in [('same_rv32_broker_and_queue',False),('unmaps',1),('provider_error',0)]:
        altered=copy.deepcopy(joined);altered[1][field]=value
        try:rb.held(altered)
        except ValueError:controls.append(['held',field])
        else:raise ValueError('Held receipt control accepted: '+field)
    doc=dict(source=src,initializer=caller,rebuild=build,proof_sha256=proofs,bridge_return_codes=results,
             cases_per_module=len(reports['corrected']),unregister=joined,rejected_receipt_controls=controls,
             firmware_initialization='byte-attested LIVE checkpoint; cold host prefix uses modeled replies',
             hardware=False,world=False,physical_dma_drains=False)
    save('result.json',doc)
    return doc


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('kbuild',type=Path);cli.add_argument('out',type=Path)
    a=cli.parse_args();r=run(a.kbuild.resolve(),a.out.resolve());print(json.dumps(r['proof_sha256']))
