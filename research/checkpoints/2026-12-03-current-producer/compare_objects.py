"""Verify which bytes of the current AArch64 driver composites differ from their pinned predecessors."""
import hashlib
import json
from collections import Counter
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile
import kernel_native as kernel
from producer_env import SCRATCH,HOST,TC_REL,digest,directory,path_under,read_pinned,require

OLD='synced-9fdf-kernel-b'
OLD_INPUT='228168b7758f0cb3183626cb5bb5a7e9165d60b9b528d784d9839e0d3d6d07a4'
OLD_RESULT='a5a0a2aab1ba41c015337b3c4f47c2de15ac7729cc77e11e4b2421cec1d9c5b1'
NEW='current-2cca-kernel-c'
NEW_INPUT='f8bce804cf8c9b933d8eac6aa454ed3f1a84c46bec53e276da4bf169a9ae258c'
NEW_OBJECTS='94afb89559714ae10b6cf5cd5e1f2090918c00c8285232ac92fdd660238e9a7e'
PRIOR={'airoha_npu.o':'d450a08600a7e929c768e0d65169fa6d16714846a72ccf85b8abb3a550181f72',
       'airoha-eth.o':'f9bf6519bf82229a5a2e450b5acf29fb7b527d5f5a49d4bb299a45abd0f17b68'}
ALLOWED={'.debug_line_str','.rela.debug_info','.rela.debug_line'}


def normal(value,roots):
    for root,label in roots:
        if value==root or value.startswith(root+b'/'):return label+value[len(root):]
    return value


def describe(path,src,obj):
    roots=[(str(src).encode(),b'@source'),(str(obj).encode(),b'@objects')]
    with path.open('rb') as stream:
        elf=ELFFile(stream)
        require(elf['e_machine']=='EM_AARCH64' and elf['e_type']=='ET_REL','Wrong target ELF')
        sections=list(elf.iter_sections());by_name={s.name:s for s in sections}
        require(len(by_name)==len(sections),'Duplicate section name')
        strings=by_name['.debug_line_str'].data()
        def name_at(offset):
            require(0<=offset<len(strings),'DWARF string reference out of bounds')
            return normal(strings[offset:strings.index(0,offset)],roots)
        reloc={}
        for name in ('.rela.debug_info','.rela.debug_line'):
            sec=by_name[name];symtab=sections[sec['sh_link']];entries=[]
            for r in sec.iter_relocations():
                sym=symtab.get_symbol(r['r_info_sym']);sid=sym['st_shndx'];value=r['r_addend']
                ref=sections[sid].name if isinstance(sid,int) else sid
                if ref=='.debug_line_str':value=name_at(value)
                entries.append((r['r_offset'],r['r_info_type'],r['r_info_sym'],ref,value))
            reloc[name]=entries
        raw={s.name:(s['sh_type'],s['sh_flags'],s['sh_addralign'],s['sh_entsize'],s['sh_size'],
                     None if s['sh_type']=='SHT_NOBITS' else hashlib.sha256(s.data()).hexdigest()) for s in sections}
        return raw,[normal(v,roots) for v in strings.split(b'\0')],reloc


def compare():
    old=directory(SCRATCH,OLD);new=directory(SCRATCH,NEW)
    prior,_=read_pinned(old/'inputs.json',OLD_INPUT);latest,_=read_pinned(new/'inputs.json',NEW_INPUT)
    prev,_=read_pinned(old/'kernel-result.json',OLD_RESULT);first,_=read_pinned(new/'driver-objects.json',NEW_OBJECTS)
    require(prev['inputs_sha256']==OLD_INPUT and first['inputs_sha256']==NEW_INPUT and
            first['objects']==kernel.objects(directory(new,'kbuild')) and not first['terminal_kernel'],'Wrong composite receipt')
    tc=directory(HOST,TC_REL);exe=(tc/'bin/aarch64-openwrt-linux-musl-objcopy').resolve(strict=True)
    require(exe.is_relative_to(tc) and exe.is_file(),'Unbound objcopy')
    result={}
    with TemporaryDirectory() as t:
        for n,row in first['objects'].items():
            original,newfile=[path_under(run/'kbuild',n) for run in (old,new)]
            spec=Path(n).name
            require(digest(original)==PRIOR[spec] and digest(newfile)==row['sha256'] and
                    digest(path_under(old/'kbuild',n[:-2]+'.ko'))==prev['outputs'][n[:-2]+'.ko'],'Driver input drift')
            a,ss,rr=describe(original,prior['paths']['kernel'],old/'kbuild')
            b,tt,qq=describe(newfile,latest['paths']['kernel'],new/'kbuild')
            diff={key for key in a.keys()|b.keys() if a.get(key)!=b.get(key)}
            # DWARF pooled strings can move; compare multiplicity and every referencing relocation separately.
            require(diff==ALLOWED and Counter(ss)==Counter(tt) and rr==qq,'Debug paths or references have changed meaning')
            for key in ALLOWED:
                require(a[key][:4]==b[key][:4],'Debug section properties changed')
            stripped=[]
            for i,f in enumerate((original,newfile)):
                target=Path(t)/(str(i)+'-'+spec)
                subprocess.run([exe,'--strip-debug',f,target],check=True,timeout=60)
                stripped.append(target.read_bytes())
            require(stripped[0]==stripped[1] and digest(original)==PRIOR[spec] and digest(newfile)==row['sha256'],
                    'Non-debug bytes differ or source changed')
            result[spec]=dict(old=PRIOR[spec],current=row['sha256'],stripped_sha256=hashlib.sha256(stripped[0]).hexdigest(),
                              stripped_bytes=len(stripped[0]),differing_sections=sorted(diff),compared_sections=len(a),
                              resolved_debug_relocations=sum(map(len,rr.values())),string_pool_reordered=ss!=tt,
                              checked_definitions=row['checked_definitions'])
    return dict(kernel_inputs_sha256=NEW_INPUT,driver_objects_sha256=NEW_OBJECTS,previous_kernel_sha256=OLD_RESULT,
                objcopy_sha256=digest(exe),objects=result,terminal_kernel=False,modules_packaged=False,hardware=False)


if __name__=='__main__':print(json.dumps(compare(),indent=2))
