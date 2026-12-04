"""Get the exact allocator-owned prefix from the same ARM64 kernel headers as the r7 poll."""
from hashlib import sha256
from pathlib import Path
import shlex
from struct import unpack
import subprocess
from elftools.elf.elffile import ELFFile
from primary_build import HERE,need


def layout(tmp,radio):
    src=radio.K/'source/net/core/skbuff.c';raw=src.read_bytes()
    need(b'memset(shinfo, 0, offsetof(struct skb_shared_info, dataref));' in raw and
         b'atomic_set(&shinfo->dataref, 1);' in raw,'Changed native Linux skb initialization')
    args=shlex.split((radio.MT/'mt7996/.init.o.cmd').read_text().splitlines()[0].split(' := ',1)[1])
    obj=Path(tmp)/'primary_shared_info.o'
    cmd=[*[a for a in args[:-4] if not a.startswith('-Wp,-MMD,')],'-g0','-iquote',str(radio.MT/'mt7996'),
         '-c','-o',obj,HERE/'primary_allocator_layout.c']
    subprocess.run(cmd,cwd=radio.MT,check=True,timeout=60)
    with obj.open('rb') as fd:
        e=ELFFile(fd);sym,=e.get_section_by_name('.symtab').get_symbol_by_name('primary_shared_info')
        sec=e.get_section(sym['st_shndx']);off=sym['st_value']-sec['sh_addr']
        need(e['e_machine']=='EM_AARCH64' and sym['st_size']==12 and sym['st_info']['type']=='STT_OBJECT','Wrong typed layout')
        frag,ref,size=unpack('<3I',sec.data()[off:off+12])
    need(0<=frag<ref<=size-4,'Unexpected shared-info geometry')
    return dict(nr_frags=frag,dataref=ref,bytes=size,source_sha256=sha256(raw).hexdigest())
