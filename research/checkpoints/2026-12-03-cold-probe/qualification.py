"""Independently compare selected pair bytes, loader controls and native terminal receipts."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[3]
S=ROOT/'.local/npu-build-scratch/native-c2'
AREA=S/'dec03-r38728-cold-probe'
sys.path.insert(0,str(ROOT/'tools'))
import npu_image as image

sha=lambda b:hashlib.sha256(b).hexdigest()
def need(ok,why):
    if not ok:raise ValueError(why)


def main():
    prior=S/'dec03-tx5-cold-inflight/pair-a/logical/checked-pair'
    a=AREA/'pair-main-a/logical/checked-pair'; b=AREA/'pair-main-b/logical/checked-pair'
    pm,m=[json.loads((d/'manifest.json').read_bytes()) for d in (prior,a)]
    earlier=json.loads((AREA/'pair-release-a/logical/checked-pair/manifest.json').read_bytes())
    need(m.keys()==earlier.keys() and all(m[k]==earlier[k] for k in m if k!='inputs') and
         m['inputs'].keys()==earlier['inputs'].keys() and
         [k for k in m['inputs'] if m['inputs'][k]!=earlier['inputs'][k]]==['tools/npu_image.py'],
         'The final diagnostic update unexpectedly changed firmware or another build input')
    for f in ('CODE.bin','DATA.bin','manifest.json'):need((a/f).read_bytes()==(b/f).read_bytes(),'Nonreproducible '+f)
    old,od,new,nd=[(d/f).read_bytes() for d,f in [(prior,'CODE.bin'),(prior,'DATA.bin'),(a,'CODE.bin'),(a,'DATA.bin')]]
    image.validate(old,od,pm);image.validate(new,nd,m)
    need(len(old)==len(new) and len(od)==len(nd),'Raw size differs')
    newsec,=[r for r in m['sections'] if r['component']=='cold-rings']
    changed={i for i,(x,y) in enumerate(zip(old,new,strict=True)) if x!=y}
    hook=set(range(0xe37a,0xe37e)); region=range(newsec['start']-image.CODE,newsec['end']-image.CODE)
    need(changed&hook and changed&set(region) and not changed-hook-set(region) and not any(old[region.start:region.stop]),
         'Unexpected change to original or existing extensions')
    changed_data={i for i,(x,y) in enumerate(zip(od,nd,strict=True)) if x!=y}
    need(changed_data and not changed_data-set(range(image.DESCRIPTOR_OFFSET+64,image.DESCRIPTOR_OFFSET+96)),
         'Changes outside the paired CODE digest')
    need(set(m['components'])==set(pm['components'])|{'cold-rings'} and
         all(m['components'][k]==v for k,v in pm['components'].items()) and m['rro_binding']==pm['rro_binding'],
         'Existing component ELF or binding moved')
    controls=[]
    for mode,reason in [('missing','incomplete-hook-set'),('link','hook-link-register'),('symbol','wrong-cold-ring-hook'),
                        ('target','wrong-cold-ring-hook'),('section','wrong-cold-ring-target')]:
        altered=deepcopy(m);p=next(v for v in altered['hooks'] if v['site']==image.COLD_RING_CALL)
        if mode=='missing':altered['hooks'].remove(p)
        elif mode=='link':p['rd']=0
        elif mode=='symbol':p['symbol']='old_native_wait'
        elif mode=='target':p['target']+=4
        else:next(r for r in altered['sections'] if r['component']=='cold-rings')['flags']=7
        try:image.validate(new,nd,altered)
        except ValueError as e:need(reason==str(e),'Wrong rejection for '+mode+': '+str(e))
        else:raise ValueError('Invalid manifest accepted: '+mode)
        controls.append(mode)
    matched=AREA/'main-parent-a'
    fixed=AREA/'main-probe-a'
    frozen=json.loads((fixed/'inputs.json').read_bytes())
    need((matched/'inputs.json').read_bytes()==(fixed/'inputs.json').read_bytes() and
         all(sha((ROOT/n).read_bytes())==v for n,v in frozen.items()),'Not a same-harness comparison')
    repeat=json.loads((AREA/'release-rx-b/proof/result.json').read_bytes())
    actual=json.loads((fixed/'proof/result.json').read_bytes())
    need(all(repeat[k]==actual[k] for k in repeat if k not in ('manifest','loader')) and set(repeat)==set(actual),
         'Independent tx6 probe behavior differed')
    terminal={}
    for name,path in [('baseline',matched/'proof/result.json'),('probe',fixed/'proof/result.json'),
                      ('standard_raw',AREA/'main-raw-a/proof/tx6-standard/result.json'),
                      ('loader',AREA/'pair-main-a/publication/gate-loader/result.json'),
                      ('edges',AREA/'edge-main-a/edge.json'),('package',AREA/'apk-main-a/result.json')]:
        terminal[name]=sha(path.read_bytes())
    selected=json.loads((fixed/'proof/result.json').read_bytes())
    baseline=json.loads((matched/'proof/result.json').read_bytes())
    standard=json.loads((AREA/'main-raw-a/proof/tx6-standard/result.json').read_bytes())
    pack=json.loads((AREA/'apk-main-a/result.json').read_bytes())
    ld=json.loads((AREA/'pair-main-a/publication/gate-loader/result.json').read_bytes())
    image_groups={}
    for key in ('selected','previous'):
        path=AREA/('matrix-'+key)/'receipt.json'
        check=json.loads(path.read_bytes())
        need(check['passed'] and not check['skipped'] and check['test_groups']==24,'Incomplete native image matrix')
        terminal['image_matrix_'+key]=sha(path.read_bytes())
        image_groups[key]=check['test_groups']
    mf=sha((a/'manifest.json').read_bytes())
    need(selected['manifest']==mf==pack['solver']['upgraded_files'][2] and standard['passed'] and
         standard['parked']==selected['parked']==[1]*8 and not standard['synthetic_plan_identity_writes'] and
         not standard['post_load_elf_injection'] and ld['passed'] and selected['loader']==terminal['loader'] and
         len(ld['cases'])==60 and len(ld['rejected_mutants'])==8,'Incomplete selected proof')
    need(selected['result']==0 and selected['attached_rx']['retained_queues']==2 and
         [r['posted'] for r in selected['attached_rx']['rings']]==[511,511] and baseline['result']==-110 and
         baseline['parked']==[0]+[1]*7 and not any(baseline['rings']),'Missing matched counterexample')
    return dict(source_lock=sha((ROOT/'firmware/source-lock.json').read_bytes()),manifest=mf,code=sha(new),data=sha(nd),
                code_bytes=len(new),data_bytes=len(nd),original_components=len(pm['components']),
                hook=hex(image.COLD_RING_CALL),extension=[hex(newsec['start']),hex(newsec['end'])],
                changed_code_bytes=len(changed),changed_data_bytes=len(changed_data),negative_manifest_controls=controls,
                repeats_identical=True,same_probe_harness_sha256=sha((fixed/'inputs.json').read_bytes()),
                repeat_probe_behavior_identical=True,terminal_sha256=terminal,image_groups=image_groups,loader_cases=len(ld['cases']),
                loader_rejected_mutants=len(ld['rejected_mutants']),raw_parked=standard['parked'],
                actual_board=False,full_pci_probe=False,physical_drains=False)


if __name__=='__main__':print(json.dumps(main(),indent=2))
