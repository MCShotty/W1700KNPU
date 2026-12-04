"""Link a staging consumer at its native admission boundary without selecting a new production image."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];CK=HERE.parent
READER=CK/'2026-12-04-rx-reader';sys.path.insert(0,str(READER))
import reader_build as reader
from reader_build import parent,get,sha,digest,need,image,INGRESS,WORK

FW=ROOT/'firmware/npu/rx-consumer'
SITE,ENTRY,RESUME,END,LIMIT=0x8400e51e,0x84054b00,0x8400e636,0x8400e7f0,0x84056000
ORIGINAL='f64c6aaabafeff9f07f55e680cb3435a449c44cc4d9bb07a3241aa9035270877'
SOURCE=('entry.S','consume.c','gather.c','attempt.c','retire.c')
FUN=('w1700k_stage_enter','rxs_consume','rxs_gather','rxs_attempt','rxs_retire','rxs_delay')
ABI={'rxs_free':0x84004d0e,'rxs_publish':0x8400f8be,'rxs_worker_tail':RESUME}
GATES={0x8400e440:0x84045ad0,0x8400e4d4:0x84045bdc}


def compile_elf(out):
    ld=shutil.which('ld.lld') or str(ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld')
    subprocess.run(['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-Wall','-Wextra','-Werror',
                    '-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pic','-fno-jump-tables','-ffunction-sections',
                    '-msmall-data-limit=0','-mno-relax','-nostdlib','--ld-path='+ld,'-Wl,--no-relax,--build-id=none',
                    '-Wl,-T,'+str(FW/'stage.ld'),*(FW/p for p in SOURCE),'-o',out],check=True,timeout=90)
    with out.open('rb') as fd:
        e=ELFFile(fd);s,=[s for s in e.iter_sections() if s['sh_flags']&2 and s['sh_size']]
        sy=e.get_section_by_name('.symtab');index=e.get_section_index(s.name);body=s.data();symbols={};sizes={}
        need((e.elfclass,e.little_endian,e['e_machine'],e['e_type'])==(32,True,'EM_RISCV','ET_EXEC') and
             s.name=='.rx_consumer' and (s['sh_type'],s['sh_flags'],s['sh_addr'])==('SHT_PROGBITS',6,ENTRY) and
             e['e_entry']==ENTRY and e.get_section_by_name('.riscv.attributes') is not None and
             0<len(body)<=LIMIT-ENTRY,'Wrong staging ELF')
        for n in FUN:
            x,=sy.get_symbol_by_name(n);v,z=x['st_value'],x['st_size']
            need((x['st_shndx'],x['st_info']['type'])==(index,'STT_FUNC') and ENTRY<=v<v+z<=ENTRY+len(body),n)
            symbols[n]=v;sizes[n]=z
        for n,v in ABI.items():
            x,=sy.get_symbol_by_name(n);need(x['st_shndx']=='SHN_ABS' and x['st_value']==v,'Wrong helper: '+n);symbols[n]=v
        need(not any(x.name and x['st_shndx']=='SHN_UNDEF' for x in sy.iter_symbols()) and
             len(set(symbols.values()))==len(symbols) and symbols[FUN[0]]==ENTRY,'Unbound stage ABI')
        image.boundary(body,ENTRY)
        last=sizes[FUN[0]]-4
        need(body[last:last+4]==image.jal(ENTRY+last,RESUME),'Bridge does not rejoin the selected work/idle tail')
        return body,symbols,sizes


def validate(prior,child,body):
    base,raw=prior;code,data=child;ref=get(READER/'READER_PAIR.json')['build']
    a=SITE-image.CODE;o=ENTRY-image.CODE;k=image.DESCRIPTOR_OFFSET
    need((digest(base),digest(raw))==(ref['code'],ref['data']) and digest(base[a:END-image.CODE])==ORIGINAL and
         base[a:a+4]==bytes.fromhex('174b8fba') and base[RESUME-image.CODE:RESUME-image.CODE+8]==bytes.fromhex('c257e39a07e8d1b7'),
         'Not the checked parent worker')
    image.boundary(base[a:a+4],SITE)
    m=get(parent.i['RAW']/'manifest.json')
    need({h['site']:h['target'] for h in m['hooks'] if 0x8400e3fc<=h['site']<END}==GATES and
         all(base[p-image.CODE:p-image.CODE+4]==image.jal(p,t) for p,t in GATES.items()),'Core3 gates changed')
    need(ref['entry']+ref['body_bytes']<=ENTRY<ENTRY+len(body)<=LIMIT and
         all(not image.overlaps((ENTRY,ENTRY+len(body)),(v['start'],v['end'])) for v in m['memory_layout']['occupied']) and
         base[o:o+len(body)]==bytes(len(body)),'Occupied staging placement')
    expect=base[:a]+image.jal(SITE,ENTRY)+base[a+4:o]+body+base[o+len(body):]
    need(code==expect and data==raw[:k]+image.descriptor(code,raw[:k]) and data[:k+64]==raw[:k+64] and
         data[k+96:]==raw[k+96:],'Off-scope staging image delta')


def build(tmp):
    scope=tmp/'reader';scope.mkdir();stock,_,prior,ref=reader.build(scope)
    need(ref==get(READER/'READER_PAIR.json')['build'],'Earlier reader source no longer reproduces')
    elf=tmp/'stage.elf';repeat=tmp/'repeat.elf';body,sy,sz=compile_elf(elf)
    need((body,sy,sz)==compile_elf(repeat) and sha(elf)==sha(repeat),'Non-repeatable stage build')
    code=bytearray(prior[0]);s=SITE-image.CODE;o=ENTRY-image.CODE;code[s:s+4]=image.jal(SITE,ENTRY)
    code[o:o+len(body)]=body;code=bytes(code);p=prior[1][:image.DESCRIPTOR_OFFSET];data=p+image.descriptor(code,p)
    validate(prior,(code,data),body)
    lock=(ROOT/'firmware/source-lock.json').read_bytes()
    try:parent.checker.selected_pair(code,data,'mt7996-native-cold-v3',lock,lock,ref['production_lock_sha256'])
    except ValueError as ex:need(str(ex)=='Selected raw CODE/DATA pin mismatch','Unexpected production rejection')
    else:raise ValueError('Production selection accepted the staging experiment')
    return stock,prior,(code,data),dict(code=digest(code),data=digest(data),site=SITE,entry=ENTRY,resume=RESUME,
        hook=image.jal(SITE,ENTRY).hex(),original_sha256=ORIGINAL,original_span_bytes=END-SITE,body_sha256=digest(body),
        body_bytes=len(body),symbols=sy,sizes=sz,elf=sha(elf),parent_code=ref['code'],parent_data=ref['data'],
        production_lock_sha256=digest(lock),source={n:sha(FW/n) for n in (*SOURCE,'stage.h','stage.ld')},production_selected=False)


def published(tmp):
    stock,prior,child,meta=build(tmp);p=tmp/'new';p.mkdir();q=tmp/'old';q.mkdir()
    st,new,proof=parent.publication(p,stock,child);st2,old,prev=parent.publication(q,stock,prior)
    need(st==st2 and prev['rows']['candidate']==get(READER/'READER_PAIR.json')['loader']['rows']['candidate'],
         'Earlier reader actual loader publication differs')
    exe=parent.BASE/'publication/gate-loader/test';cross={}
    for name,(code,data) in (('consumer-code-reader-data',(child[0],prior[1])),('reader-code-consumer-data',(prior[0],child[1]))):
        base=tmp/name;base.mkdir();c=base/'CODE.bin';d=base/'DATA.bin';c.write_bytes(code);d.write_bytes(data)
        res=subprocess.run([exe,c,d,base,name,'-22'],env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:detect_stack_use_after_return=1'),
                           capture_output=True,text=True,check=True,timeout=50);row=json.loads(res.stdout)
        need(row['result']==-22 and row['requests']==2 and not any(row[k] for k in
             ('copies','exposed','published','io_reads','io_writes','module_pins','random_calls')) and
             (base/'CODE-copied.bin').read_bytes()==b'\xa5'*len(code) and (base/'DATA-published.bin').read_bytes()==b'\xa5'*len(data),
             'Mixed adjacent images produced a loader side effect')
        cross[name]=dict(code=digest(code),data=digest(data),**row)
    return (st,old,new),dict(build=meta,loader=proof,reader_cross=cross,physical=False,installable=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');opts=ap.parse_args()
    with TemporaryDirectory(dir='/dev/shm') as t:_,result=published(Path(t))
    raw=json.dumps(result,sort_keys=True,indent=2)+'\n';p=HERE/'STAGE_PAIR.json'
    if opts.write:p.write_text(raw)
    else:need(p.read_bytes()==raw.encode(),'Stage pair/loader bytes differ')
    print(result['build']['code'],result['build']['body_bytes'],'stage bytes; checked raw pair passed')
