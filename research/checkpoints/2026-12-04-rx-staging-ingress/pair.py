"""Build the two-source experimental pair and exercise the actual checked Linux C publication boundary."""
import json
import os
from pathlib import Path
import shutil
import subprocess
from elftools.elf.elffile import ELFFile
from ingress_inputs import HERE,ROOT,PRE,parent,need,sha,get,digest

FW=ROOT/'firmware/npu/rx-staging';SITE=0x8400ac30;ENTRY=0x84054200;END=0x8400aedc
BODY='025ee4fd3d208150941aa4e1999f7c6dc2541cabf1d3e3d5873318581dffa567'
STOCK='985d0992d07b08c46a19df1565905eda19a550855165fe86c3a0631d5ac54175'
image=parent.image

def build_elf(out):
    ld=shutil.which('ld.lld') or str(ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld')
    subprocess.run(['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-Wall','-Wextra','-Werror',
                    '-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pic','-mno-relax','-msmall-data-limit=0',
                    '-nostdlib','--ld-path='+ld,'-Wl,--no-relax,--build-id=none','-Wl,-T,'+str(FW/'enqueue.ld'),
                    FW/'enqueue.c','-o',out],check=True,timeout=55)
    with out.open('rb') as fd:
        e=ELFFile(fd);sy=e.get_section_by_name('.symtab');s,=[s for s in e.iter_sections() if s['sh_flags']&2 and s['sh_size']]
        n,=sy.get_symbol_by_name('w1700k_rx_enqueue');body=s.data()
        need(e.elfclass==32 and e.little_endian and e['e_machine']=='EM_RISCV' and e['e_type']=='ET_EXEC' and
             e['e_entry']==n['st_value']==s['sh_addr']==ENTRY and n['st_info']['type']=='STT_FUNC' and
             n['st_shndx']==e.get_section_index('.rx_enqueue') and n['st_size']==len(body)==358 and
             s.name=='.rx_enqueue' and s['sh_flags']==6 and digest(body)==BODY,'Wrong compiled ingress/section')
        for name,value in (('w1700k_fifo_acquire',0x840064b4),('w1700k_fifo_release',0x8400651c)):
            f,=sy.get_symbol_by_name(name);need(f['st_shndx']=='SHN_ABS' and f['st_value']==value,'Different lock ABI')
    return body


def validate(ring,body,code,data):
    m=get(PRE/'SCHEDULER.json')['build'];base,raw=ring;pre=SITE-image.CODE;offset=ENTRY-image.CODE;off=image.DESCRIPTOR_OFFSET
    need((digest(base),digest(raw))==(m['code'],m['data']) and
         digest(base[pre:END-image.CODE])==STOCK and base[pre:pre+4]==bytes.fromhex('797122d4') and
         digest(body)==BODY and base[offset:offset+len(body)]==bytes(len(body)) and parent.ENTRY+308<=ENTRY and
         all(not image.overlaps((ENTRY,ENTRY+len(body)),(r['start'],r['end'])) for r in
             get(parent.i['RAW']/'manifest.json')['memory_layout']['occupied']),'Different parent or occupied ingress region')
    image.boundary(base[pre:pre+4],SITE);image.boundary(body,ENTRY)
    jump=image.jal(SITE,ENTRY);w=int.from_bytes(jump,'little')
    rel=(w>>31<<20)|((w>>12&255)<<12)|((w>>20&1)<<11)|((w>>21&1023)<<1)
    need((w&0xfff)==0x6f and SITE+rel-(1<<21 if rel&(1<<20) else 0)==ENTRY,'Wrong RV jump')
    expected=base[:pre]+jump+base[pre+4:offset]+body+base[offset+len(body):]
    need(code==expected and data==raw[:off]+image.descriptor(code,raw[:off]) and
         data[:off+64]==raw[:off+64] and data[off+96:]==raw[off+96:],'Unaccounted pair delta')


def build(tmp):
    p=tmp/'scheduler';p.mkdir();stock,ring,prev=parent.build(p)
    a,b=tmp/'ingress.elf',tmp/'repeat.elf';body=build_elf(a);need(build_elf(b)==body and sha(a)==sha(b),'Nonrepeatable native link')
    start=SITE-image.CODE;offset=ENTRY-image.CODE;base,raw=ring;off=image.DESCRIPTOR_OFFSET
    new=bytearray(base);new[start:start+4]=image.jal(SITE,ENTRY);new[offset:offset+len(body)]=body
    code=bytes(new);data=raw[:off]+image.descriptor(code,raw[:off]);validate(ring,body,code,data)
    neg=[]
    for label in ('raw-data','raw-code','extra-code','extra-data','missing-ring-hook','altered-ingress'):
        x=bytearray(code);y=bytearray(data)
        if label=='raw-data':y[:]=raw
        if label=='raw-code':x[:]=base
        if label=='extra-code':x[start+6]^=1
        if label=='extra-data':y[0x124]^=1
        if label=='missing-ring-hook':x[parent.SITE-image.CODE:parent.SITE-image.CODE+4]=parent.PRE
        if label=='altered-ingress':x[offset+16]^=1
        if label not in ('raw-data','raw-code'):y[off:]=image.descriptor(x,y[:off])
        try:validate(ring,body,bytes(x),bytes(y))
        except ValueError:neg.append(label)
        else:raise ValueError('Accepted off-scope candidate: '+label)
    lock=(ROOT/'firmware/source-lock.json').read_bytes()
    try:parent.checker.selected_pair(code,data,'mt7996-native-cold-v3',lock,lock,prev['parent']['lock'])
    except ValueError as ex:need(str(ex)=='Selected raw CODE/DATA pin mismatch','Unexpected production rejection')
    else:raise ValueError('Experimental pair admitted under TX7 production lock')
    return stock,ring,(code,data),dict(selected=prev['parent'],scheduler_code=prev['code'],scheduler_data=prev['data'],
                code=digest(code),data=digest(data),source={n:sha(FW/n) for n in ('enqueue.c','enqueue.ld')},
                native_body=BODY,original_body=STOCK,elf=sha(a),native_bytes=len(body),original_bytes=END-SITE,
                entry=ENTRY,site=SITE,hook=image.jal(SITE,ENTRY).hex(),code_changed=sum(a!=b for a,b in zip(base,code,strict=True)),
                data_changed=sum(a!=b for a,b in zip(raw,data,strict=True)),negatives=neg,selected_by_production_lock=False)


def published(tmp):
    stock,ring,new,meta=build(tmp);folder=tmp/'publish';folder.mkdir();old,live,loader=parent.publication(folder,stock,new)
    other=tmp/'scheduler-publish';other.mkdir();ref,middle,sched_loader=parent.publication(other,stock,ring)
    need(ref==old and sched_loader['rows']['candidate']==get(PRE/'SCHEDULER.json')['loader']['rows']['candidate'],
         'Different qualified intermediate pair')
    mixed={}
    binary=parent.BASE/'publication/gate-loader/test';env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:detect_stack_use_after_return=1')
    for label,pair in [('new-code-ring-data',(new[0],ring[1])),('ring-code-new-data',(ring[0],new[1]))]:
        f=tmp/label;f.mkdir();c,d=f/'CODE.bin',f/'DATA.bin';c.write_bytes(pair[0]);d.write_bytes(pair[1])
        r=subprocess.run([binary,c,d,f,label,'-22'],check=True,capture_output=True,text=True,env=env,timeout=40);row=json.loads(r.stdout)
        need(row['result']==-22 and row['requests']==2 and not any(row[k] for k in
             ('copies','exposed','published','io_writes','io_reads','module_pins','random_calls')) and
             (f/'CODE-copied.bin').read_bytes()==b'\xa5'*len(pair[0]) and (f/'DATA-published.bin').read_bytes()==b'\xa5'*len(pair[1]),
             'Mixed intermediate reached a side effect')
        mixed[label]=dict(code=digest(pair[0]),data=digest(pair[1]),**row)
    return (old,middle,live),dict(build=meta,loader=loader,intermediate_cross=mixed,production=False,physical=False)
