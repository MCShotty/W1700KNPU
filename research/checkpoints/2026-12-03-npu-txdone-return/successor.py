"""Verify the selected tx4 pair against tx3, then qualify every changed return path."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

import check
import npu_image
from return_peer import ReturnPeer
from wire import CODE, CHECKED, checked, require
from peer import MANIFEST

LOCK='b29287ee0a47d1eda74f60d920bf223fdc90768e3194945db0b327b1ae581c8b'
NEW_MANIFEST='19e703446b8abeca69ec2b270b0f9965802dccf738498544d09e38c1ecee9d04'
BASE='48924eae1977fd3942f5875f2ef92d65b298edf0'
ROOT=check.ROOT
sha=lambda data:hashlib.sha256(data).hexdigest()


def validate_source():
    current=json.loads(checked(ROOT/'firmware/source-lock.json',LOCK))
    def old(path):return subprocess.check_output(['git','-C',ROOT,'show',BASE+':'+path])
    before=old('firmware/source-lock.json')
    require(sha(before)==check.LOCK,'Incorrect predecessor')
    previous=json.loads(before)
    label='r38721-merged-e5a5b349ed-tx4'
    version,label4=(ROOT/'firmware/overlay/openwrt/version').read_bytes(),(label+'\n').encode()
    config=(ROOT/'firmware/build.config').read_bytes()
    require(version==label4 and old('firmware/build.config').replace(b'e5a5b349ed-tx3',b'e5a5b349ed-tx4')==config,
            'Target, configuration or package selection was changed')
    previous.update(build_directory='.build/openwrt-ubi2-20261203-e5a5-tx4',
                    snapshot='ubi2-20261203-e5a5b349-checked-npu-tx4',checked_npu_pair=current['checked_npu_pair'])
    row,=[r for r in previous['openwrt']['changed_files'] if r['path']=='version'];row['sha256']=sha(version)
    require(previous==current,'Unexpected source, kernel, wireless or feed change')
    return tuple(current['checked_npu_pair'][n] for n in ('code','data'))


def compare(old,new,repeat,pins):
    manifests=[];pairs=[]
    for p,pairpins,mf in ((old,CHECKED,MANIFEST),(new,pins,NEW_MANIFEST),(repeat,pins,NEW_MANIFEST)):
        c,d=[checked(p/n,h) for n,h in zip(('CODE.bin','DATA.bin'),pairpins)]
        meta=json.loads(checked(p/'manifest.json',mf));npu_image.validate(c,d,meta)
        manifests.append(meta);pairs.append((c,d))
        if p!=old:
            pack=p.parent/'deploy/bin/npu-checked'
            for b,name in [(c,'en7581_MT7996_npu_rv32.bin'),(d,'en7581_MT7996_npu_data.bin'),((p/'manifest.json').read_bytes(),'w1700k-npu-pair.json')]:
                require((pack/name).read_bytes()==b,'Staged package differs from assembled payload')
    a,b,_=manifests
    new_hooks=[r for r in b['hooks'] if r['site']-CODE in npu_image.TXDONE_RETURN]
    require([r for r in b['hooks'] if r not in new_hooks]==a['hooks'] and len(new_hooks)==3,'Other installed hook changed')
    extra=[r for r in b['sections'] if r['section'] in ('.txdone_return_text','.txdone_return_state')]
    require(len(extra)==2 and [r for r in b['sections'] if r not in extra]==a['sections'],'Existing firmware sections changed')
    c,d=pairs[0];expected=bytearray(c);newc,newd=pairs[1]
    for hook in new_hooks:
        i=hook['site']-CODE;before=bytes.fromhex(hook['before']);after=bytes.fromhex(hook['after'])
        require(c[i:i+len(before)]==before,'Wrong original instruction');expected[i:i+len(after)]=after
    for sec in extra:
        lo,hi=sec['start']-CODE,sec['end']-CODE
        require(c[lo:hi]==bytes(hi-lo),'New section overwrites live predecessor');expected[lo:hi]=newc[lo:hi]
    require(bytes(expected)==newc and d[:npu_image.DESCRIPTOR_OFFSET]==newd[:npu_image.DESCRIPTOR_OFFSET] and
            len(d)==len(newd)==npu_image.DESCRIPTOR_OFFSET+npu_image.DESCRIPTOR_BYTES and
            pairs[1]==pairs[2] and b==manifests[2],'Unexpected raw delta or non-reproducible build')
    return dict(old_manifest=MANIFEST,new_manifest=NEW_MANIFEST,hooks_preserved=len(a['hooks']),added_hooks=new_hooks,
                sections_preserved=len(a['sections']),new_sections=extra,identical_builds=2,
                raw_data_change='loader pair descriptor only',staged_both=True)


def run(old,new,repeat,kbuild,radio):
    pins=validate_source();delta=compare(old,new,repeat,pins)
    baseline=json.loads(checked(check.HERE/'BASELINE.json','266424e7c3faf83fb1f30cb79055d8f7f6e0aabad4e7e4ece3b17c5a49a51f30'))
    proof=check.verify(new,kbuild,radio,lock_pin=LOCK,firmware=pins,manifest_pin=NEW_MANIFEST,
                       retry=True,originals=old.parents[1]/'originals')
    for previous,current in zip(baseline['rows'],proof['rows'],strict=True):
        require({k:v for k,v in previous.items() if k!='returned'}=={k:v for k,v in current.items() if k!='returned'},
                'TX submission changed unexpectedly')
    def worker():return ReturnPeer(new,pins=pins,manifest_pin=NEW_MANIFEST,retry=True)
    fw=worker();test_tokens=[8191,8192,13,24575]
    _,interleaved=fw.receive(test_tokens,mode='both-busy',host_slot=511,followup=True)
    _,other=fw.receive(test_tokens,mode='ready',host_slot=7,other_queue=True)
    _,old_other=ReturnPeer(old).receive(test_tokens,mode='ready',host_slot=7,other_queue=True)
    require(other['rx1_control']==old_other['rx1_control'],'RX1 regression')
    controls={}
    stops={0xb0a8:'Pending record did not transfer exactly once',
           0xb1e8:'Full private FIFO lost or overwrote old owner',0xa5b6:'Full host ring retired an unforwarded packet'}
    for off,(name,preimage) in npu_image.TXDONE_RETURN.items():
        bad=worker();raw=bytes.fromhex(preimage);bad.code=bad.code[:off]+raw+bad.code[off+len(raw):]
        try:bad.receive(test_tokens,mode='both-busy')
        except ValueError as exc:
            require(str(exc)==stops[off],'Mutation failed at a different boundary: '+str(exc))
            controls[name]=str(exc)
        else:raise ValueError('Restoring an old path did not fail: '+name)
    return dict(delta=delta,return_matrix=proof,interleaved=interleaved,unchanged_rx1=other['rx1_control'],
                rejected_controls=controls,host_radio_source_lock=check.LOCK,new_world=False,board_test=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for n in ('old','new','repeat','kbuild','radio','output'):cli.add_argument(n,type=Path)
    a=cli.parse_args();doc=run(a.old,a.new,a.repeat,a.kbuild,a.radio)
    with a.output.open('x') as f:json.dump(doc,f,sort_keys=True,indent=2);f.write('\n')
    print('Verified both builds,',len(doc['return_matrix']['rows']),'Linux chains and',len(doc['rejected_controls']),'controls.')
