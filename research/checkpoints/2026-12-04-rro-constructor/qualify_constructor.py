"""Qualify the complete private run and emit only a redistributable receipt."""
import argparse
import hashlib
import json
from pathlib import Path

from audit import audit, expected_journal, require

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
AREA=ROOT/'.local/maintenance-disk-20261204/rro-constructor'
LAST=AREA.parent/'radio-start-compare/stage-e'
OLD_WIRE='f5419815299273653424687c2fd4173a41b174ae41bfc7bf94868d693b70c08c'
CROSS_RUN='113006dda7d747966e4903dbb1032245c9c9650e7ef62c7220f162da9ca07545'
LOCK='644bab4d1a756a99484ce1842a1834a3f3379b8bf78e6814400061e758c3c1ee'


def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def qualify(label):
    path=(AREA/label).resolve(strict=True);require(path.parent==AREA,'Unexpected run location')
    proof=path/'proof';pins=json.loads((path/'inputs.json').read_bytes())
    require(all(sha(path/'inputs'/v)==v for v in set(pins.values())),'Changed frozen inputs')
    runtime={}
    for name in ('constructor.py','observe.c','observe.py','launch_constructor.py','build.py'):
        p=HERE/name;runtime[name]=sha(p)
        require(pins[str(p.relative_to(ROOT))]==runtime[name],'Runtime source changed: '+name)
    require(sha(LAST/'proof/wire.json')==OLD_WIRE and sha(ROOT/'firmware/source-lock.json')==LOCK,'Selected input drift')
    r=json.loads((proof/'result.json').read_bytes());rows=json.loads((proof/'wire.json').read_bytes())
    decoded=audit(rows,json.loads((LAST/'proof/wire.json').read_bytes()),True)
    require(sha(proof/'wire.json')==CROSS_RUN,'The complete wire differs between the two fresh constructors')
    build=json.loads((AREA/'build/build.json').read_bytes())
    require((AREA/'build/build.json').read_bytes()==(AREA/'build-replay/build.json').read_bytes() and
            sha(AREA/'build/constructor.o')==sha(AREA/'build-replay/constructor.o')==build['object'],
            'Independent clean-directory wrapper rebuild differs')
    require(r['lock']==LOCK and r['wrapper']==build['object'] and r['mode']=='native-reset' and
            r['independent_npu_caller'] and r['full_constructor'] and r['radio_entry_unadvanced'] and
            not r['hardware'] and not r['physical_drains'],'Incorrect provenance or endpoint')
    require(r['wire_count']==decoded['mailbox_count']==301 and expected_journal(rows)==r['journal'] and
            decoded['bytes']==sum(v[2] for v in r['rro'])
            and r['effects']=={'0':141,'49155':128,'2051':1} and
            r['journal_header']==[0x314f5252,0,2,139,129,129,1,0,0,0,0,0,0,0,0],
            'Incomplete activity or hardware exposure')
    require(len(r['tx'])==6 and len(r['rro'])==139 and
            [q['name'] for q in r['queues']]==['rro-ind','msdu0','msdu1','msdu2'] and all(q['rc']==0 for q in r['queues'])
            and len(r['mmio'])==139,'Incomplete allocations, registers or queues')
    checkpoints={}
    for slot in (0,3,4,18,34,66,98,130,138):
        p=proof/('before-extent-'+str(slot)+'.json');d=json.loads(p.read_bytes());f=d['fields']
        require(f[3]==slot and f[4]==max(0,min(slot-2,128)) and f[4]==f[5] and f[2]==1 and
                not any(f[6:]) and d['pci_stack_unchanged'] and d['radio_commands']==0 and not d['hardware'] and
                expected_journal(rows[:d['wire']])==d['journal'],
                'Incorrect intermediate journal')
        checkpoints[str(slot)]=dict(allocated=f[3],confirmed=f[4],journal=d['journal'],wire=d['wire'])
    for kind in ('registers','queues'):
        d=json.loads((proof/('before-'+kind+'.json')).read_bytes())
        require(d['journal']==r['journal'] and d['fields']==r['journal_header'] and d['wire']==301 and
                d['pci_stack_unchanged'] and not d['radio_commands'],'Activation crossed a journal or radio boundary')
    pages=json.loads((proof/'before-registers.json').read_bytes())['coherent_pages']
    actual=sum(int(k)*n for k,n in r['effects'].items())
    return dict(lock=LOCK,pair_manifest=r['manifest'],run=label,frozen_manifest=sha(path/'inputs.json'),
        result_sha256=sha(proof/'result.json'),wire_sha256=sha(proof/'wire.json'),qualified_predecessor=OLD_WIRE,
        first_complete_wire=dict(run='full-c',sha256=CROSS_RUN,three_queue_expectation_rejected=True),
        constructor_build=build,observer_sha256=pins[str((AREA/'build/observe.so').relative_to(ROOT))],
        runtime=runtime,wire=decoded,tx_bytes=[n for _,_,n in r['tx']],journal=r['journal'],
        independent_journal=expected_journal(rows),
        reset_alloc_bytes=r['reset_alloc'],checkpoints=checkpoints,hardware_journal_header=r['journal_header'],
        effects=r['effects'],native_publication_effects=actual,register_operations=len(r['mmio']),
        queues=[{k:q[k] for k in ('name','idx','n','buf','stride','bar','rc')} for q in r['queues']],
        pages_before_registers=pages,pages_after_queues=r['pages'],page_high_water=r['high_water'],
        radio_entry_unadvanced=True,physical_router=False,physical_drain=False,full_fit=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('label');p.add_argument('--write',action='store_true')
    a=p.parse_args();result=json.dumps(qualify(a.label),sort_keys=True,indent=2)+'\n'
    if a.write:(HERE/'EVIDENCE.json').write_text(result)
    else:print(result,end='')
