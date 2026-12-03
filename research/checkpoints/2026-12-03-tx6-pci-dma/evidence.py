"""Condense the independently reset runs without accepting diagnostic transcripts."""
import argparse
import hashlib
import json
from pathlib import Path

from selection import FIXED, LOCK, PARENT_LOCK
from rebuild import AREA, BASE, need, sha


def load_run(path):
    row=json.loads((path/'proof/result.json').read_bytes())
    wire=path/'proof/wire.json'
    need(row['mode']=='native-reset' and row['wire_count']==len(json.loads(wire.read_bytes()))==23 and
         row['parked']==[1]*8 and row['masks']==[255]*3 and row['drain_state']==[0]*13 and
         row['pc']==0x840474de and row['verified']['bidirectional_checks'] and
         not any(row[k] for k in ('hardware','physical_irqs')),'Non-native or unqualified firmware/PCI run')
    meta=dict(label=path.name,result_sha256=sha(path/'proof/result.json'),inputs_sha256=sha(path/'inputs.json'),
              wire_sha256=sha(wire),source_lock=row['source_lock'],core=row['modules']['mt76.ko'],
              boundary=row['boundary'],starve=row['starvation'],npu_return=row['rx_init_result'],
              queues=len(row['queues']),rings=row['windows'],rx_irqs=row['irqs'],
              npu_napi_enabled=[enabled for _,cb,enabled in row['napi'] if cb=='mt76_npu_rx_poll+0x0'],
              posted=[row['posted'].get(n) for n in ('npu-rx0','npu-rx1')],
              posted_total=row['verified']['posted_pages'],posted_sha256=row['verified']['posted_sha256'],
              retained_bytes=row['verified']['provider_queue_bytes'],tasklet_schedules=row['services'].get('__tasklet_schedule',0),
              actual_mcu_reply=False)
    return row,meta


def assemble(dirs,pack,build):
    rows={};meta={}
    for name,folder in dirs.items():rows[name],meta[name]=load_run(folder)
    previous,healthy,partial,empty,mcu=[meta[n] for n in ('previous','healthy','partial','empty','mcu')]
    need((previous['source_lock'],previous['core'])==(PARENT_LOCK,BASE) and
         all((x['source_lock'],x['core'])==(LOCK,FIXED) for x in (healthy,partial,empty,mcu)),
         'Wrong matched module or source lock')
    need(len({x['wire_sha256'] for x in meta.values()})==1 and
         len({p.resolve() for p in dirs.values()})==5,'Not five independent matching cold invocations')
    need((previous['npu_return'],previous['posted'],previous['npu_napi_enabled'])==(0,[511,17],[True,True]) and
         (partial['npu_return'],partial['posted'],partial['npu_napi_enabled'])==(-12,[511,17],[True,False]) and
         (empty['npu_return'],empty['posted'],empty['npu_napi_enabled'])==(-12,[0,None],[False]) and
         (healthy['npu_return'],healthy['posted'],healthy['npu_napi_enabled'])==(0,[511,511],[True,True]) and
         previous['posted_sha256']==partial['posted_sha256'] and previous['rings']==partial['rings'] and
         previous['boundary']==healthy['boundary']=='mt7996_mcu_init' and
         empty['boundary']==partial['boundary']=='npu-rx-init-error','Startup control did not discriminate')
    need(healthy['posted_sha256']==mcu['posted_sha256'] and mcu['boundary']=='mcu-wait' and
         mcu['tasklet_schedules']==1 and 'mt76_mcu_get_response' in rows['mcu']['radio_mcu']['native'] and
         not rows['mcu']['radio_mcu']['actual_mcu_reply'],'No isolated real command submission')
    pkg=json.loads((pack/'result.json').read_bytes());built=json.loads((build/'result.json').read_bytes())
    need(pkg['source_lock']==LOCK and pkg['version_order']=='<' and
         built['parent']==pkg['parent']['module']==BASE and
         built['corrected']==built['repeat']==pkg['selected']['module']==FIXED and
         pkg['parent']['depends']==pkg['selected']['depends'] and
         sha(build/'mt76.ko')==FIXED,'Package or linked module drift')
    for name,sub in [('parent','parent'),('selected','selected')]:
        x=pkg[name]
        need(sha(pack/sub/'out/packages'/x['archive'])==x['sha256'] and
             sha(pack/sub/'extract/lib/modules/6.18.64/mt76.ko')==x['installed'],'APK bytes changed')
    r=rows['healthy']
    return dict(runs=meta,manifest=r['manifest'],loader=r['loader'],module_pins=r['modules'],
                native_export_count=r['native_exports'],masks=r['masks'],mailbox_count=8,parked=r['parked'],
                drain_state=r['drain_state'],radio_mcu=rows['mcu']['radio_mcu'],normal=r['verified'],
                rings=[{k:r[k] for k in ('name','hw','n','stride','buf','bar','event','dma')} for r in r['queues']],
                package=pkg,build=dict(parent=BASE,corrected=FIXED,repeat=built['repeat'],patch=built['patch'],
                                       unchanged_objects=built['unchanged_objects'],receipt=sha(build/'result.json')),
                full_fit=False,board=False,actual_radio_firmware_reply=False,tx1=False,physical_traffic=False)


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name,default in [('previous','prior-matched'),('healthy','healthy-main'),('empty','fixed-empty'),
                         ('partial','fixed-partial'),('mcu','radio-command'),('package','apk-d'),('build','radio-a')]:
        p.add_argument('--'+name,type=Path,default=AREA/default)
    p.add_argument('out',type=Path);a=p.parse_args()
    doc=assemble({k:getattr(a,k) for k in ('previous','healthy','partial','empty','mcu')},a.package,a.build)
    with a.out.open('x') as f:json.dump(doc,f,indent=2);f.write('\n')
