"""Link only the pre-gate initialization; the production call, release conditions and post-gate stores stay native."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent;PRIMARY=HERE.with_name('2026-12-04-primary-rx-workers')
sys.path.insert(0,str(PRIMARY))
import primary_build as previous
from primary_build import ROOT,parent,image,need,digest,sha,get
FW=ROOT/'firmware/npu/cold-prefix'
PUBLIC,SITE,REJOIN,END,ENTRY,LIMIT=0x8400e330,0x8400e336,0x8400e37a,0x8400e3f4,0x84055600,0x84056000
GATE=0x84047000;GATE_ELF='4f5e632c9cb981f7efd8024c36103f044034e6ae3830282b5370331f34b9d65e'
ORIGINAL='5c509687871faa5dc11ada636f25e1b34ee65d62bfeede0ad22da18b1b43b40d'
ABI={'w17_first':0x8400d1a0,'w17_second':0x8400d1d4,'w17_lookup':0x8400fab2,'w17_diag':0x840048f4,
     'w17_primary_init':0x8400a3bc,'w17_aux_init':0x8400981c,'w17_rx_init':0x84009fc8,'w17_rejoin':REJOIN}
SOURCE=('prefix.c','prefix.h','prefix.ld','enter.S')


def compile_elf(dst):
    ld=shutil.which('ld.lld') or str(ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld')
    subprocess.run(['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-Wall','-Wextra','-Werror',
        '-fomit-frame-pointer','-ffixed-x8','-DW17_FIXED_S0','-ffreestanding','-fno-builtin','-fno-stack-protector',
        '-fno-pic','-fno-jump-tables','-msmall-data-limit=0','-mno-relax','-nostdlib','--ld-path='+ld,
        '-Wl,--no-relax,--build-id=none','-Wl,-T,'+str(FW/'prefix.ld'),FW/'prefix.c',FW/'enter.S','-o',dst],check=True,timeout=90)
    with dst.open('rb') as fd:
        e=ELFFile(fd);sec,=[s for s in e.iter_sections() if s['sh_flags']&2 and s['sh_size']]
        t=e.get_section_by_name('.symtab');index=e.get_section_index(sec.name);body=sec.data();symbols={};sizes={}
        need((e.elfclass,e.little_endian,e['e_machine'],e['e_type'],e['e_entry'])==(32,True,'EM_RISCV','ET_EXEC',ENTRY) and
             (sec.name,sec['sh_type'],sec['sh_flags'],sec['sh_addr'])==('.cold_prefix','SHT_PROGBITS',6,ENTRY)
             and e.get_section_by_name('.riscv.attributes') is not None and 0<len(body)<=LIMIT-ENTRY,'Wrong pre-gate ELF')
        for n in ('w17_enter','w17_setup_prefix'):
            x,=t.get_symbol_by_name(n);v,z=x['st_value'],x['st_size']
            need(x['st_info']['type']=='STT_FUNC' and x['st_shndx']==index and ENTRY<=v<v+z<=ENTRY+len(body),n)
            symbols[n]=v;sizes[n]=z
        for n,v in ABI.items():
            x,=t.get_symbol_by_name(n);need((x['st_shndx'],x['st_value'])==('SHN_ABS',v),'Wrong '+n)
        need(not any(s.name and s['st_shndx']=='SHN_UNDEF' for s in t.iter_symbols()),'Unresolved prefix helper')
        z=sizes['w17_enter'];need(symbols['w17_enter']==ENTRY and symbols['w17_setup_prefix']>=ENTRY+z and
             body[z-4:z]==image.jal(ENTRY+z-4,REJOIN),'Bridge did not tail-jump to the original gate callsite')
        image.boundary(body,ENTRY)
    return body,symbols,sizes


def build(tmp):
    p=tmp/'primary';p.mkdir();stock,_,prior,pm=previous.build(p)
    need(pm==get(PRIMARY/'PRIMARY_PAIR.json')['build'],'Primary source/loader lineage diverged')
    elf=tmp/'cold.elf';repeat=tmp/'cold-repeat.elf';body,symbols,sizes=compile_elf(elf)
    need((body,symbols,sizes)==compile_elf(repeat) and sha(elf)==sha(repeat),'Nonrepeatable prefix build')
    base,data=prior;ofs=lambda pc:pc-image.CODE;s,o,k=ofs(SITE),ofs(ENTRY),image.DESCRIPTOR_OFFSET
    m=get(parent.i['RAW']/'manifest.json');gate,=[h for h in m['hooks'] if PUBLIC<=h['site']<END]
    need(gate['site']==REJOIN and gate['target']==GATE and gate['rd']==1 and gate['component']=='cold-rings'
         and m['components']['cold-rings']['sha256']==GATE_ELF and
         base[ofs(REJOIN):ofs(REJOIN)+4]==image.jal(REJOIN,GATE,1),'Not the real selected gate')
    need(digest(base[ofs(PUBLIC):ofs(END)])==ORIGINAL and base[ofs(PUBLIC):s].hex()=='411106c622c4' and
         base[s:s+4]==image.jal(SITE,ABI['w17_first'],1),'Wrong native interior prologue')
    need(pm['entry']+pm['body_bytes']<=ENTRY and base[o:o+len(body)]==bytes(len(body)) and
         all(not image.overlaps((ENTRY,ENTRY+len(body)),(v['start'],v['end'])) for v in
             [*m['sections'],*m['memory_layout']['occupied']]),'Occupied cold placement')
    detour=image.jal(SITE,ENTRY);code=base[:s]+detour+base[s+4:o]+body+base[o+len(body):]
    raw=data[:k]+image.descriptor(code,data[:k])
    need(raw[:k+64]==data[:k+64] and raw[k+96:]==data[k+96:] and
         code[ofs(REJOIN):ofs(END)]==base[ofs(REJOIN):ofs(END)],'Changed gate/after-gate bytes or payload')
    lock=(ROOT/'firmware/source-lock.json').read_bytes()
    try:parent.checker.selected_pair(code,raw,'mt7996-native-cold-v3',lock,lock,pm['production_lock_sha256'])
    except ValueError as ex:need(str(ex)=='Selected raw CODE/DATA pin mismatch','Unexpected production rejection')
    else:raise ValueError('Production selected the prefix experiment')
    return stock,prior,(code,raw),dict(code=digest(code),data=digest(raw),elf=sha(elf),body_sha256=digest(body),body_bytes=len(body),
        site=SITE,entry=ENTRY,public=PUBLIC,resume=REJOIN,rejoin=REJOIN,gate=GATE,gate_elf=GATE_ELF,hook=detour.hex(),
        symbols={**symbols,**ABI},sizes=sizes,helpers=ABI,original_sha256=ORIGINAL,original_bytes=END-PUBLIC,
        production_lock_sha256=digest(lock),primary_pair=sha(PRIMARY/'PRIMARY_PAIR.json'),parent_code=pm['code'],
        parent_data=pm['data'],source={s:sha(FW/s) for s in SOURCE},production_selected=False)


def published(tmp):
    stock,prior,child,meta=build(tmp);p=tmp/'publication';p.mkdir()
    old,new,proof=parent.publication(p,stock,child);exe=parent.BASE/'publication/gate-loader/test';cross={}
    for name,(code,data) in {'cold-code-primary-data':(child[0],prior[1]),'primary-code-cold-data':(prior[0],child[1])}.items():
        d=tmp/name;d.mkdir();c=d/'CODE.bin';v=d/'DATA.bin';c.write_bytes(code);v.write_bytes(data)
        r=subprocess.run([exe,c,v,d,name,'-22'],capture_output=True,text=True,check=True,timeout=50,
                         env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:detect_stack_use_after_return=1'))
        row=json.loads(r.stdout)
        need(row['result']==-22 and row['requests']==2 and not any(row[k] for k in
             ('copies','exposed','published','io_reads','io_writes','module_pins','random_calls')) and
             (d/'CODE-copied.bin').read_bytes()==b'\xa5'*len(code) and (d/'DATA-published.bin').read_bytes()==b'\xa5'*len(data),
             'Mixed adjacent pair had a loader side effect')
        cross[name]=dict(code=digest(code),data=digest(data),**row)
    return (old,new),dict(build=meta,loader=proof,primary_cross=cross,hardware=False,installable=False)


if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--write',action='store_true');args=a.parse_args()
    with TemporaryDirectory(dir='/dev/shm') as td:_,proof=published(Path(td))
    b=json.dumps(proof,sort_keys=True,indent=2)+'\n';path=HERE/'COLD_PAIR.json'
    if args.write:path.write_text(b)
    else:need(path.read_bytes()==b.encode(),'Different cold loader result')
    print(proof['build']['code'],proof['build']['body_bytes'],'prefix bytes')
