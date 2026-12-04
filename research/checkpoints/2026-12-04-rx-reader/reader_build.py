"""Assemble only a third, experimental RX function above the two independently qualified source components."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent;CK=HERE.parent;ROOT=CK.parents[1]
INGRESS=CK/'2026-12-04-rx-staging-ingress';WORK=CK/'2026-12-04-npu-api-workers'
sys.path[:0]=[str(INGRESS),str(WORK)]
from ingress_inputs import parent,need,sha,get,digest
import pair as ingress

FW=ROOT/'firmware/npu/rx-reader';SITE=0x8400c284;END=0x8400c9b0;ENTRY=0x84054400;LIMIT=0x84056000
ORIGINAL='cad4b6015942db0a5081f8dd1e1a29ae1937349937ed228ab64b676607da3449'
SOURCES=('reader.c','blocks.c','records.c','singleton.c','discard.S')
EXTERNAL=dict(rxr_enqueue=0x8400ac30,rxr_release=0x84004d0e,rxr_diagnostic=0x840048f4)
FUNCTIONS=('w1700k_rx_read','rxr_span','rxr_return_block','rxr_record','rxr_singleton','rxr_discard')
image=parent.image


def compile_elf(out):
    ld=shutil.which('ld.lld') or str(ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld')
    subprocess.run(['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-Wall','-Wextra','-Werror',
                    '-ffunction-sections','-fno-jump-tables','-ffreestanding','-fno-builtin','-fno-stack-protector',
                    '-fno-pic','-mno-relax','-msmall-data-limit=0','-nostdlib','--ld-path='+ld,
                    '-Wl,--no-relax,--build-id=none','-Wl,-T,'+str(FW/'reader.ld'),*(FW/n for n in SOURCES),'-o',out],
                   check=True,timeout=80)
    with out.open('rb') as fd:
        e=ELFFile(fd);s,=[s for s in e.iter_sections() if s['sh_flags']&2 and s['sh_size']];body=s.data()
        need((e.elfclass,e.little_endian,e['e_machine'],e['e_type'])==(32,True,'EM_RISCV','ET_EXEC') and
             (s.name,s['sh_flags'],s['sh_type'],s['sh_addr'])==('.rx_reader',6,'SHT_PROGBITS',ENTRY)
             and e['e_entry']==ENTRY and 0<len(body)<=LIMIT-ENTRY,'Wrong reader ELF layout')
        sy=e.get_section_by_name('.symtab');sec=e.get_section_index(s.name);symbols={}
        for n in FUNCTIONS:
            p,=sy.get_symbol_by_name(n);a=p['st_value'];z=p['st_size']
            need(p['st_info']['type']=='STT_FUNC' and p['st_shndx']==sec and z>0 and ENTRY<=a<a+z<=ENTRY+len(body),n)
            symbols[n]=a
        need(symbols['w1700k_rx_read']==ENTRY and len(set(symbols.values()))==len(symbols),'Aliased entry')
        for n,v in EXTERNAL.items():
            p,=sy.get_symbol_by_name(n);need((p['st_value'],p['st_shndx'])==(v,'SHN_ABS'),n);symbols[n]=v
        off=symbols['rxr_discard']-ENTRY
        need(body[off:off+6]==bytes.fromhex('730025fc8280'),'Wrong cache instruction or ABI')
        need(not any(s.name and s['st_shndx']=='SHN_UNDEF' for s in sy.iter_symbols()),'Unresolved reader dependency')
        # Capstone does not decode the SiFive extension. Only this exact word
        # at its linked function entry is recognized outside its decoder.
        image.boundary(body[:off],ENTRY)
        image.boundary(body[off+4:],ENTRY+off+4)
        return body,symbols


def validate(base,child,body):
    code,data=base;cc,dd=child;meta=get(INGRESS/'PAIR.json')['build']
    cap=ENTRY-image.CODE;site=SITE-image.CODE;end=cap+len(body);desc=image.DESCRIPTOR_OFFSET
    need((digest(code),digest(data))==(meta['code'],meta['data']) and
         digest(code[site:END-image.CODE])==ORIGINAL and code[site:site+4]==bytes.fromhex('31716ac9'),
         'Unrecognized selected reader/ingress parent')
    selected=get(parent.i['RAW']/'manifest.json');hooks=[h for h in selected['hooks'] if SITE<=h['site']<END]
    need([(h['site'],h['symbol'],h['target']) for h in hooks]==[(0x8400c96c,'npu_emulation_ring_publish',0x84054000)] and
         code[0x54000:0x54014]==bytes.fromhex('0f00f00f232287002324f7000f00f00f6f801b96'),
         'Unexpected selected singleton publication order')
    need(0<len(body)<=LIMIT-ENTRY and end<=len(code) and not any(code[cap:end]) and
         meta['entry']+meta['native_bytes']<=ENTRY and all(not image.overlaps((ENTRY,ENTRY+len(body)),(v['start'],v['end']))
         for v in selected['memory_layout']['occupied']),'Not a free reader extent')
    jump=image.jal(SITE,ENTRY);image.boundary(code[site:site+4],SITE)
    need(cc==code[:site]+jump+code[site+4:cap]+body+code[end:] and dd==data[:desc]+image.descriptor(cc,data[:desc])
         and data[:desc+64]==dd[:desc+64] and data[desc+96:]==dd[desc+96:],'Off-scope reader image delta')


def build(tmp):
    p=tmp/'previous';p.mkdir();stock,_,prev,prev_meta=ingress.build(p)
    need(prev_meta==get(INGRESS/'PAIR.json')['build'],'Earlier source build differs')
    elf=tmp/'reader.elf';body,sy=compile_elf(elf);again=tmp/'again.elf'
    need(compile_elf(again)==(body,sy) and sha(again)==sha(elf),'Independent link differs')
    code=bytearray(prev[0]);a=ENTRY-image.CODE;s=SITE-image.CODE
    code[s:s+4]=image.jal(SITE,ENTRY);code[a:a+len(body)]=body;code=bytes(code)
    payload=prev[1][:image.DESCRIPTOR_OFFSET];data=payload+image.descriptor(code,payload);child=code,data
    validate(prev,child,body)
    lock=(ROOT/'firmware/source-lock.json').read_bytes()
    try:parent.checker.selected_pair(code,data,'mt7996-native-cold-v3',lock,lock,prev_meta['selected']['lock'])
    except ValueError as ex:need(str(ex)=='Selected raw CODE/DATA pin mismatch','Unexpected production rejection')
    else:raise ValueError('Production lock admitted the research image')
    return stock,prev,child,dict(code=digest(code),data=digest(data),entry=ENTRY,site=SITE,hook=image.jal(SITE,ENTRY).hex(),
             parent_code=prev_meta['code'],parent_data=prev_meta['data'],body_sha256=digest(body),body_bytes=len(body),
             original_sha256=ORIGINAL,original_bytes=END-SITE,elf=sha(elf),symbols=sy,production_lock_sha256=digest(lock),
             source={n:sha(FW/n) for n in (*SOURCES,'reader.h','reader.ld')},production_selected=False)


def published(tmp):
    stock,prior,child,info=build(tmp);a=tmp/'stock-reader';b=tmp/'stock-ingress';a.mkdir();b.mkdir()
    st,new,proof=parent.publication(a,stock,child);st2,pre,old=parent.publication(b,stock,prior)
    need(st2==st and old['rows']['candidate']==get(INGRESS/'PAIR.json')['loader']['rows']['candidate'],
         'Ingress loader publication differs')
    binary=parent.BASE/'publication/gate-loader/test';extra={}
    for n,(code,data) in (('reader-code-ingress-data',(child[0],prior[1])),('ingress-code-reader-data',(prior[0],child[1]))):
        p=tmp/n;p.mkdir();c=p/'CODE.bin';d=p/'DATA.bin';c.write_bytes(code);d.write_bytes(data)
        out=subprocess.run([binary,c,d,p,n,'-22'],env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:detect_stack_use_after_return=1'),
                           capture_output=True,text=True,check=True,timeout=60)
        row=json.loads(out.stdout)
        need(row['result']==-22 and row['requests']==2 and not any(row[k] for k in
             ('exposed','copies','published','io_writes','io_reads','module_pins','random_calls')) and
             (p/'CODE-copied.bin').read_bytes()==b'\xa5'*len(code) and
             (p/'DATA-published.bin').read_bytes()==b'\xa5'*len(data),'Cross-pair reached checked loader effects')
        extra[n]=dict(code=digest(code),data=digest(data),**row)
    return (st,pre,new),dict(build=info,loader=proof,ingress_cross=extra,physical=False,installable=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    with TemporaryDirectory(dir='/dev/shm') as t:_,proof=published(Path(t))
    raw=json.dumps(proof,sort_keys=True,indent=2)+'\n';p=HERE/'READER_PAIR.json'
    if args.write:p.write_text(raw)
    else:need(p.read_bytes()==raw.encode(),'Reader pair/loader replay differs')
    print(proof['build']['code'],proof['build']['body_bytes'],'bytes; actual loader and four mixed directions checked')
