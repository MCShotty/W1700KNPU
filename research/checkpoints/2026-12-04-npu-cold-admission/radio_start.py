"""Compare the actual TX7 modules and historical generic package members without contacting a radio."""
import argparse
import json
from pathlib import Path
import sys
from capture_gate import HERE,owner,get,need,sha
from radio_typed import historical_poll,source_view,start_frame,transport_source

sys.path.insert(0,str(HERE/'workers/07-radio-ready'))
import compare_start as v


def run():
    from radio_poll_path import run as prove_poll
    root=HERE.parents[2];selected={p.name:(p,d) for p,d,*_ in owner.cohort7.modules(True) if p.name in v.R7_MODULES}
    ids={k:d for k,(_,d) in selected.items()};need(ids==v.R7_MODULES,'Unexpected radio input cohort')
    current={k:v.Code(p.read_bytes(),d) for k,(p,d) in selected.items()}
    before=v.HIST;src=root/v.SELECTED;archive_path=root/'.build/openwrt/dl'/(v.ARCHIVE+'.tar.zst')
    with v.pinned_fd(root/v.SQUASH,before['rootfs']) as fs,v.pinned_fd(archive_path,before['source_archive']) as tar:
        assets={}
        for tag in ('ROM_PATCH',*v.TAGS):
            name=v.fname(tag);rel='firmware/mt7996/'+name;raw=v.read(src/rel,v.FILES[name]['bytes'])
            v.same_image(tag,raw,v.extract(root,fs,'lib/firmware/mediatek/mt7996/'+name),v.extract(root,tar,rel,archive=True))
            assets[tag]=raw
        old={}
        for name in selected:
            raw=v.extract(root,fs,'lib/modules/6.18.52/'+name)
            pin={'mt7996e.ko':before['mt7996e'],'mt76.ko':before['mt76'],
                 'mt76-connac-lib.ko':'7fa29e6ff93e216ebedc038244e67e49f4b28a347d2829e1850effd262e26b20'}[name]
            old[name]=v.Code(raw,pin)
        old_view=source_view(v,{name:v.extract(root,tar,name,archive=True,limit=1<<20) for name in v.SOURCE_FILES})
    new_view=source_view(v,{name:v.read(src/name,1<<20) for name in v.SOURCE_FILES});out={}
    for label,view,code in [('r7',new_view,current),('september',old_view,old)]:
        plan=v.recipe(view,assets);lib=code['mt76-connac-lib.ko'];radio=code['mt7996e.ko'];typed={}
        for tag,rec in plan['images'].items():
            typed[tag]=start_frame(lib,rec['start_addr'],rec['option'],plan['cid'])
        asymmetric=start_frame(lib,0x12345678,0x01020304,plan['cid'])
        polls=(prove_poll(selected['mt7996e.ko'][0].read_bytes(),radio) if label=='r7' else historical_poll(radio))
        out[label]=dict(module_sha256={k:o.sha256 for k,o in code.items()},images=plan['images'],source_files=view.hashes,
                        start_source={k:plan['source'][k] for k in ('file','line','symbol')},transport_source=transport_source(view),
                        options=plan['option_bits'],typed=typed,non_symmetric_control=asymmetric,poll=polls)
    keys=('cid','addr','option','payload_le','payload_bytes','wait','reply_pointer')
    comparison={tag:all(out['r7']['typed'][tag][k]==out['september']['typed'][tag][k] for k in keys) for tag in v.TAGS}
    return dict(selected_lock=owner.I['LOCK'],cohorts=out,typed_payloads_match=comparison,
                old_source_archive=before['source_archive'],old_rootfs=before['rootfs'],identical_generic_files=v.FILES,
                historical_receipt_sha256=sha(root/v.CHECK),scope='Source-derived typed operands and generic image identity; actual module packer prefixes and branch-to-poll arguments. Not a source rebuild or executed device launch.',
                physical=False,radio_send_executed=False,radio_response_injected=False,poll_executed=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();r=run()
    s=json.dumps(r,sort_keys=True,indent=2)+'\n';out=HERE/'RADIO_START.json'
    if a.write:out.write_text(s)
    else:need(out.read_bytes()==s.encode(),'Different radio START observation')
    print('Compared selected TX7 and historical START packers and after-WA poll')
