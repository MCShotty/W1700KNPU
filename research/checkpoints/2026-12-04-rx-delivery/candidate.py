"""Build and qualify a non-selected RX scheduler against the selected TX7 bundle."""
from hashlib import sha256
from pathlib import Path
import json
import os
import runpy
import shutil
import struct
import subprocess
import sys

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];CK=HERE.parent
JOINT=CK/'2026-12-04-tx7-joint-irq';FW=CK/'2026-12-04-rx-order-pair'
SRC=ROOT/'firmware/npu/rx-ring';i=runpy.run_path(str(JOINT/'inputs.py'))
sys.path.insert(0,str(FW));import loader_check as checker
from run_pair import BASE,cold
import npu_image as image
from elftools.elf.elffile import ELFFile

SITE=0x8400f8be;END=0x8400fab2;ENTRY=0x8405403c;WRITER=0x8400f528;DIAG=0x840048f4;FMT=0x8401cf04
SYMBOL='w1700k_rx_ring_publish';BODY='4468234fbc2d87e7884b457c00adf71169e38d7b1e9b2af8c99a133c933372c0'
PRE=bytes.fromhex('011106ce');get=i['get'];need=i['need'];sha=i['sha']
def digest(b):return sha256(b).hexdigest()


def build_elf(out):
    ld=shutil.which('ld.lld') or str(ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld')
    subprocess.run(['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-Wall','-Wextra','-Werror',
                    '-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pic','-mno-relax','-msmall-data-limit=0',
                    '-nostdlib','--ld-path='+ld,'-Wl,--no-relax,--build-id=none','-Wl,-T,'+str(SRC/'schedule.ld'),
                    SRC/'schedule.c','-o',out],check=True,timeout=60)
    with out.open('rb') as fd:
        elf=ELFFile(fd);sy=elf.get_section_by_name('.symtab');f,=sy.get_symbol_by_name(SYMBOL)
        sections=[s for s in elf.iter_sections() if s['sh_size'] and s['sh_flags']&2];s,=sections;body=s.data()
        need(elf['e_machine']=='EM_RISCV' and elf['e_type']=='ET_EXEC' and elf.elfclass==32 and elf.little_endian and
             s.name=='.rx_ring' and s['sh_flags']==6 and s['sh_type']=='SHT_PROGBITS' and
             f['st_shndx']==elf.get_section_index(s.name) and f['st_info']['type']=='STT_FUNC' and
             f['st_value']==elf['e_entry']==s['sh_addr']==ENTRY and f['st_size']==len(body)==308 and digest(body)==BODY,
             'Different scheduler ELF, entry or code')
        for name,addr in (('w1700k_rx_write_slot',WRITER),('w1700k_rx_diagnostic',DIAG),('w1700k_rx_invalid_group',FMT)):
            target,=sy.get_symbol_by_name(name);need(target['st_value']==addr and target['st_shndx']=='SHN_ABS','Changed ABI binding')
        return body


def validate(base_code,base_data,manifest,body,code,data):
    ident=i['identity']();image.validate(base_code,base_data,manifest)
    need(digest(base_code)==ident['code'] and digest(base_data)==ident['data'] and
         manifest==get(i['RAW']/'manifest.json') and sha(ROOT/'firmware/source-lock.json')==ident['lock'],
         'Wrong selected parent for RX candidate')
    site=SITE-image.CODE;offset=ENTRY-image.CODE;end=offset+len(body)
    need(digest(body)==BODY and len(body)==308 and base_code[site:site+4]==PRE and
         base_code[FMT-image.CODE:FMT-image.CODE+19]==b'Ring Index error!\n\0' and end<=len(base_code) and
         all(not image.overlaps((ENTRY,ENTRY+len(body)),(s['start'],s['end'])) for s in manifest['memory_layout']['occupied']) and
         base_code[offset:end]==bytes(len(body)) and not any(SITE<=h['site']<END for h in manifest['hooks']),
         'Occupied reservation or different original routine')
    image.boundary(PRE,SITE);image.boundary(body,ENTRY)
    expected=bytearray(base_code);expected[site:site+4]=image.jal(SITE,ENTRY);expected[offset:end]=body
    off=image.DESCRIPTOR_OFFSET;expected_data=base_data[:off]+image.descriptor(code,base_data[:off])
    need(code==expected and data==expected_data and data[:off+64]==base_data[:off+64] and
         data[off+96:]==base_data[off+96:] and (digest(code),digest(data))!=(ident['code'],ident['data']),
         'Unaccounted CODE/DATA delta')


def build(tmp):
    base_code,base_data=[(i['RAW']/n).read_bytes() for n in ('CODE.bin','DATA.bin')];manifest=get(i['RAW']/'manifest.json')
    a,b=tmp/'first.elf',tmp/'repeat.elf';body=build_elf(a)
    need(build_elf(b)==body and sha(a)==sha(b),'Independent RX ELF build differs')
    raw=bytearray(base_code);site=SITE-image.CODE;offset=ENTRY-image.CODE
    raw[site:site+4]=image.jal(SITE,ENTRY);raw[offset:offset+len(body)]=body;code=bytes(raw)
    payload=base_data[:image.DESCRIPTOR_OFFSET];data=payload+image.descriptor(code,payload)
    validate(base_code,base_data,manifest,body,code,data)
    locked=(ROOT/'firmware/source-lock.json').read_bytes()
    args=(manifest['profile'],locked,locked,i['identity']()['lock'])
    checker.selected_pair(base_code,base_data,*args)
    try:checker.selected_pair(code,data,*args)
    except ValueError as error:need(str(error)=='Selected raw CODE/DATA pin mismatch','Unexpected selection error')
    else:raise ValueError('Production lock admitted the experimental scheduler')
    neg=[]
    for changed in ('mixed-code','mixed-data','extra-code','extra-data','missing-hook','changed-routine'):
        x=bytearray(code);y=bytearray(data)
        if changed=='mixed-code':x[:]=base_code
        if changed=='mixed-data':y[:]=base_data
        if changed=='extra-code':x[site+4]^=1
        if changed=='extra-data':y[0x124]^=1
        if changed=='missing-hook':x[site:site+4]=PRE
        if changed=='changed-routine':x[offset+12]^=1
        if changed not in ('mixed-code','mixed-data'):y[image.DESCRIPTOR_OFFSET:]=image.descriptor(x,y[:image.DESCRIPTOR_OFFSET])
        try:validate(base_code,base_data,manifest,body,bytes(x),bytes(y))
        except ValueError:neg.append(changed)
        else:raise ValueError('Unexpectedly accepted: '+changed)
    return (base_code,base_data),(code,data),dict(parent=i['identity'](),code=digest(code),data=digest(data),body=BODY,
        elf=sha(a),entry=ENTRY,site=SITE,preimage=PRE.hex(),hook=image.jal(SITE,ENTRY).hex(),section_bytes=len(body),
        original_function_bytes=END-SITE,exact_delta=True,changed_code_bytes=sum(x!=y for x,y in zip(code,base_code,strict=True)),
        changed_data_bytes=sum(x!=y for x,y in zip(data,base_data,strict=True)),negative=neg,
        sources={n:sha(SRC/n) for n in ('schedule.c','schedule.ld')},default_selected=False,production_lock_rejected=True)


def publication(tmp,old,new):
    binary=BASE/'publication/gate-loader/test';sel=get(i['PAIR']/'publication/result.json')
    need(sha(binary)==sel['binary_sha256'] and sha(cold.SRC)==sel['inputs'][str(cold.SRC.relative_to(ROOT))] and
         sha(ROOT/'tests/npu/checked-loader-harness.c')==sel['inputs']['tests/npu/checked-loader-harness.c'],
         'Not the qualified Linux C loader')
    env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:detect_stack_use_after_return=1')
    rows={};pub={}
    damaged=bytearray(new[1]);damaged[0x124]^=1
    for label,(code,data,expected) in {'parent':(*old,0),'candidate':(*new,0),'mixed-code':(new[0],old[1],-22),
         'mixed-data':(old[0],new[1],-22),'corrupt-data-payload':(new[0],bytes(damaged),-22),'repeated':(*new,0)}.items():
        d=tmp/label;d.mkdir();c,dta=d/'CODE.bin',d/'DATA.bin';c.write_bytes(code);dta.write_bytes(data)
        test=subprocess.run([binary,c,dta,d,'nominal' if not expected else label,str(expected)],env=env,check=True,
                            text=True,capture_output=True,timeout=45)
        row=json.loads(test.stdout);copied=(d/'CODE-copied.bin').read_bytes();live=(d/'DATA-published.bin').read_bytes()
        if not expected:
            need(row=={k:v for k,v in sel['cases'][0].items() if k!='name'},'Changed nominal publication')
            checker.nominal(code,data,copied,live);pub[label]=(copied,live)
        else:need(row['result']==expected and row['requests']==2 and not any(row[k] for k in
                  ('exposed','copies','published','io_writes','module_pins','random_calls')) and
                  copied==b'\xa5'*len(code) and live==b'\xa5'*len(data),'Mixed revision reached publication')
        rows[label]=dict(code=digest(code),data=digest(data),copied=digest(copied),runtime_data=digest(live),**row)
    expected=(i['PUB']/'DATA-published.bin').read_bytes()
    need(pub['parent'][1]==expected and pub['candidate']==pub['repeated'] and
         pub['candidate'][1][:image.DESCRIPTOR_OFFSET]==expected[:image.DESCRIPTOR_OFFSET],'Nonrepeatable publication')
    return pub['parent'],pub['candidate'],dict(binary=sha(binary),kernel_source=sha(cold.SRC),rows=rows,production_selected=False)
