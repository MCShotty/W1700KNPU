"""Build a proposed primary RX service on the qualified secondary pair; never select or install it."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent;STAGE=HERE.with_name('2026-12-04-npu-stage-consumer')
sys.path.insert(0,str(STAGE))
import stage_build as stage
from stage_build import ROOT,parent,image,sha,digest,get,need
FW=ROOT/'firmware/npu/rx-primary'
SITE,END,ENTRY,LIMIT=0x8400a3f6,0x8400a5fa,0x84055200,0x84056000
PREIMAGE='7bf324e1f768330910bd31936686b70d5f9f3ea9f2f47d7372e174577cafbec6'
ABS={'rxp_publish':0x8400f8be,'rxp_free':0x84004d0e,'rxp_defer_site':0x8400a5b6}


def compile_elf(dst):
    ld=shutil.which('ld.lld') or str(ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld')
    subprocess.run(['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-std=c11','-Wall','-Wextra','-Werror',
                    '-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pic','-fno-jump-tables','-ffunction-sections',
                    '-msmall-data-limit=0','-mno-relax','-nostdlib','--ld-path='+ld,'-Wl,--no-relax,--build-id=none',
                    '-Wl,-T,'+str(FW/'primary.ld'),FW/'primary.c',FW/'defer0.S','-o',dst],check=True,timeout=90)
    with dst.open('rb') as f:
        elf=ELFFile(f);sec,=[s for s in elf.iter_sections() if s['sh_flags']&2 and s['sh_size']]
        sy=elf.get_section_by_name('.symtab');body=sec.data()
        need((elf.elfclass,elf.little_endian,elf['e_machine'],elf['e_type'],elf['e_entry'])==
             (32,True,'EM_RISCV','ET_EXEC',ENTRY) and (sec.name,sec['sh_type'],sec['sh_flags'],sec['sh_addr'])==
             ('.rx_primary','SHT_PROGBITS',6,ENTRY) and 0<len(body)<=LIMIT-ENTRY,'Invalid primary ELF')
        x,=sy.get_symbol_by_name('rxp_consume')
        need(x['st_shndx']==elf.get_section_index(sec.name) and (x['st_value'],x['st_info']['type'])==(ENTRY,'STT_FUNC')
             and 0<x['st_size']<=len(body),'Invalid public function')
        for name,addr in ABS.items():
            a,=sy.get_symbol_by_name(name);need((a['st_shndx'],a['st_value'])==('SHN_ABS',addr),'Unbound helper '+name)
        need(not any(t.name and t['st_shndx']=='SHN_UNDEF' for t in sy.iter_symbols()),'Unresolved primary helper')
        adapter,=sy.get_symbol_by_name('rxp_selected_defer0');a,z=adapter['st_value'],adapter['st_size']
        need(adapter['st_shndx']==x['st_shndx'] and adapter['st_info']['type']=='STT_FUNC' and
             ENTRY+x['st_size']<=a<a+z<=ENTRY+len(body) and z>=32 and
             body[a+z-4-ENTRY:a+z-ENTRY]==image.jal(a+z-4,ABS['rxp_defer_site']),'Wrong native defer adapter')
        image.boundary(body,ENTRY)
        return body


def build(tmp):
    p=tmp/'stage';p.mkdir();stock,_,prior,info=stage.build(p)
    need(info==get(STAGE/'STAGE_PAIR.json')['build'],'Secondary source/ELF no longer reproduces')
    elf=tmp/'primary.elf';repeat=tmp/'primary-repeat.elf';body=compile_elf(elf)
    need(body==compile_elf(repeat) and sha(elf)==sha(repeat),'Primary ELF not reproducible')
    base,data=prior;s=SITE-image.CODE;o=ENTRY-image.CODE;k=image.DESCRIPTOR_OFFSET
    manifest=get(parent.i['RAW']/'manifest.json')
    need(digest(base[s:END-image.CODE])==PREIMAGE and base[s:s+4]==bytes.fromhex('5d7166d2') and
         info['entry']+info['body_bytes']<=ENTRY and all(not image.overlaps((ENTRY,ENTRY+len(body)),(v['start'],v['end']))
         for v in [*manifest['memory_layout']['occupied'],*manifest['sections']]) and base[o:o+len(body)]==bytes(len(body)),
         'Unexpected public prologue, parent, or occupied text')
    hook,=[h for h in manifest['hooks'] if h['site']==ABS['rxp_defer_site']]
    need((hook['symbol'],hook['target'],hook['rd'])==('w1700k_rx0_defer',0x840528bc,0) and
         base[0xa5b6:0xa5ba]==image.jal(0x8400a5b6,0x840528bc) and
         base[0x528bc:0x528cc].hex()=='63940c006f70bbc383270d006f703bcf','Selected lane-zero retain hook changed')
    detour=image.jal(SITE,ENTRY);code=base[:s]+detour+base[s+4:o]+body+base[o+len(body):]
    raw=data[:k]+image.descriptor(code,data[:k]);need(raw[:k+64]==data[:k+64] and raw[k+96:]==data[k+96:],'Off-scope raw DATA')
    lock=(ROOT/'firmware/source-lock.json').read_bytes()
    try:parent.checker.selected_pair(code,raw,'mt7996-native-cold-v3',lock,lock,info['production_lock_sha256'])
    except ValueError as ex:need(str(ex)=='Selected raw CODE/DATA pin mismatch','Unexpected production rejection')
    else:raise ValueError('Production selected the primary experiment')
    return stock,prior,(code,raw),dict(code=digest(code),data=digest(raw),elf=sha(elf),body_sha256=digest(body),body_bytes=len(body),
        site=SITE,entry=ENTRY,hook=detour.hex(),original_sha256=PREIMAGE,original_bytes=END-SITE,helpers=ABS,
        production_lock_sha256=digest(lock),stage_pair=sha(STAGE/'STAGE_PAIR.json'),parent_code=info['code'],parent_data=info['data'],
        source={s:sha(FW/s) for s in ('primary.c','primary.h','defer0.S','primary.ld')},production_selected=False)


def published(tmp):
    stock,stage_raw,primary,meta=build(tmp);p=tmp/'pub';p.mkdir()
    old,new,doc=parent.publication(p,stock,primary);exe=parent.BASE/'publication/gate-loader/test';cross={}
    for key,(code,data) in {'primary-code-stage-data':(primary[0],stage_raw[1]),'stage-code-primary-data':(stage_raw[0],primary[1])}.items():
        path=tmp/key;path.mkdir();c=path/'CODE.bin';d=path/'DATA.bin';c.write_bytes(code);d.write_bytes(data)
        r=subprocess.run([exe,c,d,path,key,'-22'],capture_output=True,text=True,check=True,timeout=45,
                         env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:detect_stack_use_after_return=1'))
        row=json.loads(r.stdout)
        need(row['result']==-22 and row['requests']==2 and not any(row[k] for k in
             ('copies','exposed','published','io_reads','io_writes','module_pins','random_calls')) and
             (path/'CODE-copied.bin').read_bytes()==b'\xa5'*len(code) and (path/'DATA-published.bin').read_bytes()==b'\xa5'*len(data),
             'Mixed primary/stage pair had a loader side effect')
        cross[key]=dict(code=digest(code),data=digest(data),**row)
    return (old,new),dict(build=meta,loader=doc,stage_cross=cross,hardware=False,installable=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');a=ap.parse_args()
    with TemporaryDirectory(dir='/dev/shm') as t:_,row=published(Path(t))
    p=HERE/'PRIMARY_PAIR.json';blob=json.dumps(row,indent=2,sort_keys=True)+'\n'
    if a.write:p.write_text(blob)
    else:need(blob.encode()==p.read_bytes(),'Different primary publication')
    print(row['build']['body_bytes'],'primary bytes;',row['build']['code'])
