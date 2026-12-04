"""Compare complete linked images, then execute the RX paths from the actual Linux publication windows."""
import argparse
from copy import deepcopy
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
from run_pair import AREA,BASE,HERE,PRE,ROOT,cold,get,need,pair,sha
sys.path.insert(0,str(PRE))
import rx_order as prior
from rx_publication import trial
from rx_copy import finish
import npu_image as image

OLD=get(HERE.parent/'2026-12-03-cold-probe/EVIDENCE.json')
def digest(raw):return sha256(raw).hexdigest()
def files(path):return [(path/f).read_bytes() for f in ('CODE.bin','DATA.bin')]


def images(label,repeat):
    p=pair(AREA/label);q=pair(AREA/repeat);old=pair(BASE);fresh=pair(AREA/'parent-a')
    a,m,b,pm=[get(x/'manifest.json') for x in (old,p,q,fresh)]
    oc,od=files(old);code,data=files(p)
    need(p!=q and sha(old/'manifest.json')==OLD['manifest'] and
         [digest(oc),digest(od)]==[OLD['code'],OLD['data']] and files(fresh)==[oc,od] and
         all(pm[k]==a[k] for k in a if k!='inputs'),'Unmatched independent parent')
    need(files(q)==[code,data] and (p/'manifest.json').read_bytes()==(q/'manifest.json').read_bytes(),'Independent pair builds drifted')
    image.validate(oc,od,a);image.validate(code,data,m)
    prototype=get(PRE/'RX_ORDER.json');site=prototype['site'];dst=prototype['sidecar']
    j=site-image.CODE;k=dst-image.CODE
    with tempfile.TemporaryDirectory() as t:
        body,elf=prior.build(Path(t)/'prototype');need(elf==prototype['elf'],'Changed prior isolated sidecar')
    need(oc[j:j+4]==bytes.fromhex('a2471cc0') and oc[k:k+len(body)]==bytes(16) and len(oc)==len(code) and len(od)==len(data),
         'Wrong load geometry or prior instruction')
    full=bytearray(oc);full[j:j+4]=image.jal(site,dst);full[k:k+16]=body
    expected=bytearray(od);ds=image.DESCRIPTOR_OFFSET+64;expected[ds:ds+32]=sha256(code).digest()
    need(code==full and data==expected and digest(code)==prototype['cases'][3]['image'],'Not exactly the reviewed RX candidate')
    comp,=m['components'].keys()-a['components'].keys();hook,=[v for v in m['hooks'] if v['site']==site]
    sec,=[v for v in m['sections'] if v['component']==comp]
    need(m['components'].keys()>=a['components'].keys() and all(m['components'][n]==v for n,v in a['components'].items()) and
         [v for v in m['hooks'] if v!=hook]==a['hooks'] and [v for v in m['sections'] if v!=sec]==a['sections'] and
         (hook['component'],hook['symbol'],hook['rd'],hook['target'])==(comp,'w1700k_rx_publish_owner',0,dst) and
         (sec['flags'],sec['zero_fill'],sec['start'],sec['end'],sec['sha256'])==(6,False,dst,dst+16,digest(body)) and
         all(m[key]==a[key] for key in ('rro_binding','loader_abi','initializers','loader_slots','edits','original')),
         'New code changed another binding')
    for name,row in m['components'].items():
        rel=(ROOT/m['symbol_files'][name]).relative_to(cold.LOGICAL/'checked-pair')
        need(sha(p/rel)==sha(q/rel)==row['sha256'],'Component ELF mismatch: '+name)
        if name==comp:
            image.check_rx_publish_elf(image.elf(p/rel),code[k:k+16])
    source={f:m['inputs'][f] for f in ('firmware/npu/rx-publish.S','firmware/npu/rx-publish.ld')}
    need(all(sha(ROOT/f)==pin for f,pin in source.items()),'Different selected producer sources')
    return dict(parent=OLD['manifest'],parent_rebuild=sha(fresh/'manifest.json'),manifest=sha(p/'manifest.json'),
        parent_code=digest(oc),parent_data=digest(od),code=digest(code),data=digest(data),code_bytes=len(code),data_bytes=len(data),
        changed_code_bytes=sum(x!=y for x,y in zip(oc,code)),changed_data_bytes=sum(x!=y for x,y in zip(od,data)),
        old_components=len(a['components']),components=len(m['components']),hook_count=len(m['hooks']),component=comp,
        component_elf=m['components'][comp]['sha256'],hook=hook,section=sec,production_sources=source,
        prototype_source=prototype['source'],reviewed_bytes_sha256=digest(body),
        profile=m['profile'],loader_abi=m['loader_abi']['version'],repeat_equal=True,modeled_only=True),code,data,m


def negatives(code,data,m):
    evidence={};site=prior.SITE;dst=prior.ISLAND;idx=next(i for i,h in enumerate(m['hooks']) if h['site']==site)
    component=m['hooks'][idx]['component'];sec=next(i for i,s in enumerate(m['sections']) if s['component']==component)
    for label in ('missing-hook','wrong-return','wrong-symbol','missing-component','downgraded-profile','writable-text',
                  'truncated-section','missing-first-fence','missing-second-fence','wrong-continuation','omitted-feature'):
        manifest=deepcopy(m);c=bytearray(code);d=bytearray(data);p=manifest['hooks'][idx];s=manifest['sections'][sec]
        if label=='missing-hook':manifest['hooks'].pop(idx)
        elif label=='wrong-return':p['rd']=1
        elif label=='wrong-symbol':p['symbol']='w1700k_after_rx_owner'
        elif label=='missing-component':del manifest['components'][component]
        elif label=='downgraded-profile':manifest['profile']='mt7996-native-cold-v2'
        elif label=='omitted-feature':
            manifest['hooks'].pop(idx);manifest['sections'].pop(sec);del manifest['components'][component]
            c[site-image.CODE:site-image.CODE+4]=prior.PREIMAGE;c[dst-image.CODE:dst-image.CODE+16]=bytes(16)
        elif label=='writable-text':s['flags']|=1
        elif label=='truncated-section':s['end']-=2
        else:
            off={'missing-first-fence':2,'missing-second-fence':8,'wrong-continuation':12}[label];k=dst-image.CODE+off
            c[k:k+4]=(image.jal(dst+off,site+6) if label=='wrong-continuation' else bytes.fromhex('13000000'))
        s['sha256']=digest(c[s['start']-image.CODE:s['end']-image.CODE]);manifest['code']['sha256']=digest(c)
        d[image.DESCRIPTOR_OFFSET:]=image.descriptor(c,d[:image.DESCRIPTOR_OFFSET]);manifest['data']['sha256']=digest(d)
        try:image.validate(bytes(c),bytes(d),manifest)
        except ValueError as err:evidence[label]=str(err)
        else:raise ValueError('Accepted defective RX publication profile: '+label)
    need(all(evidence[m]=='rx-publish-readback' for m in ('missing-first-fence','missing-second-fence','wrong-continuation')),
         'A digest or unrelated gate substituted for the executable-body check')
    return evidence


def runtime(label,repeat,selected,native,manifest,requested):
    from loader_check import selected_pair
    c=AREA/label;q=AREA/repeat
    mat=get(q/'matrix/result.json');boot=c/'boot/rx-standard/result.json';v=get(boot)
    old=cold.AREA/'main-raw-a/proof/tx6-standard/result.json';reference=get(old)
    need(sha(old)==OLD['terminal_sha256']['standard_raw'],'Wrong original boot reference')
    need(mat['passed'] and mat['test_groups']==25 and mat['repeat_build'] and not any(mat[k] for k in ('skipped','errors','failures'))
         and len(mat['pairs'])==2 and all(p=={'CODE.bin':manifest['code']['sha256'],'DATA.bin':manifest['data']['sha256'],
         'manifest.json':sha(pair(c)/'manifest.json')} for p in mat['pairs'].values()),'Incomplete RX image matrix')
    need(v.keys()==reference.keys() and all(v[k]==reference[k] for k in reference if k!='inputs') and
         v['passed'] and v['actual_c_publication_readback'] and v['raw_pair'] and not(v['synthetic_plan_identity_writes'] or v['post_load_elf_injection']) and
         v['parked']==[1]*8 and v['version_before_discover']['flags']==7 and v['version_before_discover']['words'][2]==0x457 and
         v['fixture_denial']['flags']==3 and len(v['strict_denials'])==3 and all(x['flags']==3 and not x['callbacks'] for x in v['strict_denials']),
         'New raw reset did not match the predecessor')
    for f in ('CODE-copied.bin','DATA-published.bin'):
        key=str((c/'publication/nominal'/f).relative_to(ROOT));need(v['inputs'][key]==sha(ROOT/key),'Boot did not consume verified loader windows')
    default=AREA/selected;default_boot=default/'boot/rx-standard/result.json';s=get(default_boot)
    frozen=(default/'build-lock.json').read_bytes();selection=requested.read_bytes()
    expected_lock='fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105'
    raw_code,raw_data=files(pair(default))
    requested_lock=selected_pair(raw_code,raw_data,manifest['profile'],frozen,selection,expected_lock)
    control=AREA/native
    need(get(control/'profile.json')=={'profile':'native-control'} and (control/'build-lock.json').read_bytes()==requested.read_bytes()
         and files(pair(control))==files(pair(BASE)) and get(pair(control)/'manifest.json')['profile']=='mt7996-native-cold-v2',
         'Explicit native override did not reproduce the predecessor under the same lock')
    rejected={}
    for name,(rc,dd,profile) in {'provisioned-data':(raw_code,(default/'publication/nominal/DATA-published.bin').read_bytes(),manifest['profile']),
                                 'native-profile':(*files(pair(control)),'mt7996-native-cold-v2')}.items():
        try:selected_pair(rc,dd,profile,frozen,selection,expected_lock)
        except ValueError as err:rejected[name]=str(err)
        else:raise ValueError('Wrong inputs qualified as selected: '+name)
    need(rejected=={'provisioned-data':'Selected raw CODE/DATA pin mismatch','native-profile':'Unexpected selected RX or startup profile'},
         'Selected negative reached the wrong gate')
    need(len({default,q,c})==3 and get(default/'profile.json')=={'profile':'selected'} and
         all((pair(default)/f).read_bytes()==(pair(c)/f).read_bytes() for f in ('CODE.bin','DATA.bin','manifest.json')) and
         s.keys()==v.keys() and all(s[k]==v[k] for k in v if k!='inputs'),'Default lock did not select and boot the same pair')
    for path in ('result.json','mixed.json','nominal/CODE-copied.bin','nominal/DATA-published.bin'):
        pin=sha(c/'publication'/path)
        need(sha(q/'publication'/path)==sha(default/'publication'/path)==pin,'Publication drift across separate builds: '+path)
        if path.startswith('nominal/'):
            need(s['inputs'][str((default/'publication'/path).relative_to(ROOT))]==pin,'Default boot did not consume selected output')
    return dict(image_groups=mat['test_groups'],image_receipt=sha(q/'matrix/result.json'),boot_receipt=sha(boot),
        predecessor_boot=sha(old),same_non_input_boot_result=True,parked=v['parked'],early_version=v['version_before_discover']['words'][2],
        strict_denials=len(v['strict_denials']),worker_entries=len(v['workers']),request_base=v['request_base'],raw_reset=True,
        default_boot_receipt=sha(default_boot),default_reset_equal=True,identical_independent_loader_runs=3,
        selected_lock=requested_lock,native_override_reproduces_parent=True,selection_rejections=rejected,
        synthetic_plan_identity_writes=False,post_load_elf_injection=False,physical=False)


def published(label,raw,data,consumer=None):
    base=AREA/label/'publication';doc=get(base/'result.json');p=base/'nominal';code=(p/'CODE-copied.bin').read_bytes()
    live=(p/'DATA-published.bin').read_bytes()
    need(code==raw and digest(code)==doc['publication_output']['CODE-copied.bin'] and
         digest(live)==doc['publication_output']['DATA-published.bin'] and len(live)==len(data) and live!=data,'Wrong loader windows')
    projected=bytearray(live)
    for off,size in ((0x6300,48),(0x63a0,8)):projected[off:off+size]=bytes(size)
    need(projected==data and not any(live[0x6380:0x6394]),'Loader modified other runtime data')
    reference=get(PRE/'RX_PUBLICATION.json')['cases'];short=[]
    for q in reference:
        result=trial(code,live,q['group'],q['head'],q['busy'],q['reloaded'])
        need(result==q,'Producer or congestion path changed');short.append(result)
    old=get(PRE/'RX_COPY.json')['cases'];cases=[];arm=[]
    for prev in old:
        g,h,early=prev['group'],prev['head'],prev['early_done'];stages={}
        def capture(phase,record,payload,index):
            stages[phase]=(record,payload,index)
        result=trial(code,live,g,h,False,False,partial(finish,early=early,capture=capture))
        need(result['publication']==['extra','info','fence','owner','fence','index'] and
             all(result[k]==prev[k] for k in prev if k not in ('publication','order')) and
             [x[1:] for x in result['order']]==[x[1:] for x in prev['order']] and
             set(stages)==({'posted','metadata-only','owner-visible','published'}|({'early-done'} if early else set())),
             'Published pair differs in packet, copy, ordering or terminal state')
        if early:need(stages['posted']==stages['early-done'],'Early visibility on incomplete copy')
        meta,owner,done=(stages[n] for n in ('metadata-only','owner-visible','published'))
        need(meta[0][:4]==bytes(4) and meta[0][4:]==owner[0][4:] and owner[0]==done[0] and
             meta[1]==owner[1]==done[1] and meta[2]==owner[2]==h and done[2]==(h+1)%512,
             'Did not sample both fences before the producer index store')
        if consumer:
            for phase,(rec,buf,cursor) in stages.items():arm.append(consumer(g,h,phase,rec,buf,cursor))
        cases.append(result)
    return dict(copied_code=digest(code),published_data=digest(live),selection_checks=len(short),congested=sum(s['busy'] for s in short),
                kernel_consumer=arm,writer=cases,no_interrupt_injected=True,physical=False,drain_witness=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('label');p.add_argument('repeat');p.add_argument('--selected',default='selected-b')
    p.add_argument('--native-control',default='native-control-a');p.add_argument('--lock',type=Path,default=ROOT/'firmware/source-lock.json')
    p.add_argument('--write',action='store_true')
    from loader_check import verify
    from linux_rx import consume
    arg=p.parse_args();doc,code,data,m=images(arg.label,arg.repeat);doc['loader']=verify(AREA/arg.label)
    doc['negative_profiles']=negatives(code,data,m)
    doc['runtime']=runtime(arg.label,arg.repeat,arg.selected,arg.native_control,m,arg.lock)
    module=get(PRE/'TX6P5.json');doc['linux_modules']={'core':module['module']['module'],'radio':module['packages']['candidate']['module']}
    doc['published_rx']=published(arg.label,code,data,consume);s=json.dumps(doc,sort_keys=True,indent=2)+'\n'
    if arg.write:(HERE/'PAIR.json').write_text(s)
    else:print(s,end='')
