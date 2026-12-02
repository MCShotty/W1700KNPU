"""Compare complete relocatable object contents, permitting only relocated DWARF path strings."""
from collections import Counter
from io import BytesIO
import struct

from elftools.elf.elffile import ELFFile


def equal_object(old, new, rewrite):
    if old == new:
        if not old.startswith(b'\x7fELF'):
            return False
    l,r = ELFFile(BytesIO(old)), ELFFile(BytesIO(new))
    if any(x.elfclass!=64 or not x.little_endian or x['e_type']!='ET_REL' or x['e_machine']!='EM_AARCH64'
           or x.num_segments()!=0 or x.num_sections()==0 for x in (l,r)):
        return False
    if {k:v for k,v in l.header.items() if k!='e_shoff'}!={k:v for k,v in r.header.items() if k!='e_shoff'}:
        return False

    def table(elf,raw):
        end=elf['e_shoff']+elf['e_shentsize']*elf.num_sections()
        if end!=len(raw):
            raise ValueError('Truncated ELF section table or trailing data')
        sections=list(elf.iter_sections())
        occupied=[(0,elf['e_ehsize']),(elf['e_shoff'],end)]
        data=[]
        for s in sections:
            if s['sh_type']=='SHT_NOBITS':
                data.append(b'')
                continue
            off,n=s['sh_offset'],s['sh_size']
            if off+n>len(raw):
                raise ValueError('Truncated ELF section')
            data.append(raw[off:off+n])
            if n: occupied.append((off,off+n))
        prev=0
        for start,stop in sorted(occupied):
            if start<prev or any(raw[prev:start]):
                raise ValueError('Unexpected ELF padding/overlap')
            prev=stop
        return sections,data

    ls,ld=table(l,old)
    rs,rd=table(r,new)
    if old==new:
        return True
    strings={i for i,s in enumerate(ls) if s.name in ('.debug_str','.debug_line_str')}
    for i,(a,b) in enumerate(zip(ls,rs,strict=True)):
        omitted={'sh_offset'}|({'sh_size'} if i in strings else set())
        if a.name!=b.name or {k:v for k,v in a.header.items() if k not in omitted}!={k:v for k,v in b.header.items() if k not in omitted}:
            return False
        x,y=ld[i],rd[i]
        if i in strings:
            if a['sh_type']!='SHT_PROGBITS' or a['sh_flags']&0x32!=0x30 or not x.endswith(b'\0') or not y.endswith(b'\0'):
                return False
            if Counter(rewrite(v) for v in x.split(b'\0'))!=Counter(y.split(b'\0')):
                return False
        elif a['sh_type']=='SHT_RELA' and a.name.startswith('.rela.debug'):
            sym=a['sh_link']
            if ls[sym]['sh_type']!='SHT_SYMTAB' or ld[sym]!=rd[sym] or ls[sym]['sh_entsize']!=24 or a['sh_entsize']!=24:
                return False
            cache=set()
            for (off,info,add),(off2,info2,add2) in zip(struct.iter_unpack('<QQq',x),struct.iter_unpack('<QQq',y),strict=True):
                if off!=off2 or info!=info2:
                    return False
                idx=info>>32
                _,kind,_,target,value,_=struct.unpack_from('<IBBHQQ',ld[sym],24*idx)
                if target not in strings:
                    if add!=add2:return False
                    continue
                if kind&15!=3 or value!=0 or add<0 or add2<0:
                    return False
                key=target,add,add2
                if key not in cache:
                    old_end=ld[target].index(0,add);new_end=rd[target].index(0,add2)
                    if rewrite(ld[target][add:old_end])!=rd[target][add2:new_end]:
                        return False
                    cache.add(key)
        elif x!=y:
            return False
    return True
