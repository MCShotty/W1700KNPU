"""Relink only three calls inside the experimental cold wrapper, then run the actual checked C loader."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile

from leaf_machine import HERE,COLD,ROOT,FW,ORIG,ROLES,BASE,sandbox,need,get,sha,digest,machine
import cold_build as cold

LEAF=0x84055800
PARENT=cold.ENTRY
BIND={'w17_first':'l2','w17_second':'tables','w17_aux_init':'aux'}


def compile_pair(td):
    src=['/firmware/'+n+'_init.c' for n in ORIG]
    need(sha(FW/'pair.ld')==sha(HERE/'pair.ld') and sha(FW/'leaf_io.h')==sha(HERE/'leaf_io.h') and
         all(sha(FW/(n+'_init.c'))==sha(HERE/'workers'/role/(n+'_init.c')) for n,role in zip(ORIG,ROLES[:3],strict=True)),
         'Firmware source or linker differs from qualified proposal')
    for f in ('pair.elf','repeat.elf'):
        sandbox(td,['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-Wall','-Wextra','-Werror',
            '-ffixed-x8','-DW17_FIXED_S0','-ffreestanding','-fomit-frame-pointer','-fno-builtin','-fno-stack-protector',
            '-fno-pic','-fno-jump-tables','-mno-relax','-msmall-data-limit=0','-nostdlib','--ld-path=/linker/ld.lld',
            '-Wl,--no-relax,--build-id=none','-Wl,-T,/firmware/pair.ld','-I/firmware','/prefix/prefix.c','/prefix/enter.S',*src,'-o','/work/'+f])
    f=td/'pair.elf';need(f.read_bytes()==(td/'repeat.elf').read_bytes(),'Nonreproducible firmware ELF')
    with f.open('rb') as fp:
        elf=ELFFile(fp);t=elf.get_section_by_name('.symtab')
        ss={s.name:s for s in elf.iter_sections() if s['sh_flags']&2 and s['sh_size']}
        need(set(ss)=={'.cold_prefix','.cold_leaf'} and elf['e_machine']=='EM_RISCV' and elf['e_entry']==PARENT and
             all(s['sh_type']=='SHT_PROGBITS' and s['sh_flags']==6 for s in ss.values()) and
             (ss['.cold_prefix']['sh_addr'],ss['.cold_leaf']['sh_addr'])==(PARENT,LEAF),'Unexpected linked sections')
        spans={}
        for n in ORIG:
            row,=t.get_symbol_by_name('w18_'+n+'_init');addr=row['st_value'];size=row['st_size']
            need(LEAF<=addr<addr+size<=LEAF+ss['.cold_leaf']['sh_size'],'Leaf is outside checked section')
            spans[n]=dict(pc=addr,bytes=size)
        return ss['.cold_prefix'].data(),ss['.cold_leaf'].data(),spans,sha(f)


def decode(code,pc):
    u,j=struct.unpack_from('<II',code,pc-BASE-4)
    need(u&0xfff==0x97 and j&0xfffff==0x80e7,'Not an AUIPC/JALR ra,ra call')
    imm=j>>20;return (pc-4+(u&0xfffff000)+((imm^2048)-2048))&0xfffffffe


def build(td):
    pr=td/'parent';pr.mkdir();stock,_,pair,pm=cold.build(pr)
    need(pm==get(COLD/'COLD_PAIR.json')['build'],'Parent cold pair changed')
    prefix,leaf,syms,elf=compile_pair(td);old,data=pair;m=get(cold.parent.i['RAW']/'manifest.json')
    calls=get(COLD/'RAW.json')['evidence']['text']['helper_call_sites']
    i=PARENT-BASE;j=LEAF-BASE;end=LEAF+len(leaf);desc=cold.image.DESCRIPTOR_OFFSET
    need(len(prefix)==pm['body_bytes'] and i+len(prefix)<=j and end<=cold.LIMIT and
         old[j:j+len(leaf)]==bytes(len(leaf)) and
         all(not cold.image.overlaps((LEAF,end),(s['start'],s['end'])) for s in [*m['sections'],*m['memory_layout']['occupied']]),
         'Leaf overlaps an occupied or selected reservation')
    code=old[:i]+prefix+old[i+len(prefix):j]+leaf+old[j+len(leaf):];mask=set();sites={}
    for sym,targets in calls.items():
        for pc in targets:
            prior=decode(old,pc);after=decode(code,pc)
            need(prior==cold.ABI[sym],'Wrong prior helper call')
            if sym in BIND:
                need(len(targets)==1 and after==syms[BIND[sym]]['pc'],'Unbound new helper call')
                mask.update(range(pc-4-BASE,pc+4-BASE));sites[sym]=dict(jalr=pc,old=prior,new=after)
            else:need(after==prior,'Another live helper target changed')
    need(set(sites)==set(BIND) and all(old[k]==code[k] for k in range(i,i+len(prefix)) if k not in mask),'Extra prefix code delta')
    need(all(code[lo-BASE:hi-BASE]==old[lo-BASE:hi-BASE] and digest(code[lo-BASE:hi-BASE])==pin
             for lo,hi,pin in ORIG.values()),'Changed native helper body')
    raw=data[:desc]+cold.image.descriptor(code,data[:desc])
    need(len(code)==len(old) and len(raw)==len(data) and raw[:desc+64]==data[:desc+64] and raw[desc+96:]==data[desc+96:],'Payload delta')
    lock=(ROOT/'firmware/source-lock.json').read_bytes()
    try:cold.parent.checker.selected_pair(code,raw,'mt7996-native-cold-v3',lock,lock,pm['production_lock_sha256'])
    except ValueError as exc:need(str(exc)=='Selected raw CODE/DATA pin mismatch','Unexpected production rejection')
    else:raise ValueError('Production accepted a new experimental pair')
    return stock,pair,(code,raw),dict(elf=elf,code=digest(code),raw_data=digest(raw),parent_code=digest(old),parent_data=digest(data),
        prefix=digest(prefix),leaf=digest(leaf),leaf_bytes=len(leaf),symbols=syms,redirected=sites,
        source={k:sha(HERE/'workers'/role/(k+'_init.c')) for k,role in zip(ORIG,ROLES[:3],strict=True)},
        linker=sha(HERE/'pair.ld'),header=sha(HERE/'leaf_io.h'),production_lock=pm['production_lock_sha256'])


def publish(td):
    stock,prefix,child,meta=build(td);work=td/'loader';work.mkdir()
    left,right,receipt=cold.parent.publication(work,stock,child);negative={}
    exe=cold.parent.BASE/'publication/gate-loader/test'
    for label,(code,data) in {'prefix-code-leaf-data':(prefix[0],child[1]),'leaf-code-prefix-data':(child[0],prefix[1])}.items():
        dest=td/label;dest.mkdir();p=dest/'CODE';d=dest/'DATA';p.write_bytes(code);d.write_bytes(data)
        call=subprocess.run([exe,p,d,dest,label,'-22'],check=True,capture_output=True,text=True,timeout=60,
                            env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:detect_stack_use_after_return=1'))
        z=json.loads(call.stdout)
        need(z['requests']==2 and z['result']==-22 and not any(z[n] for n in ('copies','published','exposed','module_pins','random_calls','io_reads','io_writes')) and
             (dest/'CODE-copied.bin').read_bytes()==b'\xa5'*len(code) and (dest/'DATA-published.bin').read_bytes()==b'\xa5'*len(data),'Mixed sibling reached loader I/O')
        negative[label]=z
    tests={}
    for n,(start,_,_) in ORIG.items():
        tests[n]=[]
        for seed in (1,2,7):
            clear=n=='l2' and seed==7;a,x=machine(n,left[0],None,start,seed,clear)
            b,y=machine(n,right[0],None,meta['symbols'][n]['pc'],seed,clear)
            need(a==b and x==y,'Loader-published leaf differs from selected native effects: '+n)
            tests[n].append(dict(seed=seed,events=len(b),event_digest=digest(json.dumps(b,separators=(',',':')).encode()),clear_words=y['clear_words']))
    return (left,right),dict(build=meta,loader=receipt,adjacent_negative=negative,selected_native=tests,physical=False,production_selected=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');p.add_argument('--export',type=Path);args=p.parse_args()
    with TemporaryDirectory(dir='/dev/shm') as temp:views,result=publish(Path(temp))
    txt=json.dumps(result,sort_keys=True,indent=2)+'\n';dest=HERE/'PAIR.json'
    if args.write:dest.write_text(txt)
    else:need(dest.read_bytes()==txt.encode(),'Different checked loader proof')
    if args.export:
        args.export.mkdir(mode=0o700,exist_ok=False)
        for role,pair in zip(('selected','leaves'),views,strict=True):
            folder=args.export/role;folder.mkdir()
            for n,b in zip(('CODE','DATA'),pair,strict=True):(folder/n).write_bytes(b)
    print(result['build']['leaf_bytes'],'linked leaf bytes;',result['build']['code'])
