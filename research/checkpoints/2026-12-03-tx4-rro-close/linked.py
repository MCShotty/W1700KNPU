"""Relocate the two selected AArch64 driver modules with binutils for a bounded offline close call."""
import hashlib
from pathlib import Path
import subprocess

from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM
from unicorn import arm64_const as ar

import inputs as g

RADIO=g.MT/'mt76.ko'
WIFI=g.MT/'mt7996/mt7996e.ko'
WIFI_PIN='1499984eba34da20010c9e46c40b01dc92cf04a7bd7be2972a8ee279883add57'
PROVIDER=g.S/'current-2cca-kernel-c/kbuild/drivers/net/ethernet/airoha/airoha_npu.ko'
RADIO_PIN='810b7312d3cce8ea7c7f61067638a1ee1acf83f76c54c240b6d04cb0298790df'
PROVIDER_PIN='0b935a423e0166b04747da8e3baea477647ac6cf23ae548bd20a7bce3d37e680'
TEXT=(0x11000000,0x12000000,0x15000000);SERV=0x13000000;END=0x14000000
A=[getattr(ar,'UC_ARM64_REG_X'+str(i)) for i in range(31)]
PC=ar.UC_ARM64_REG_PC;SP=ar.UC_ARM64_REG_SP
P,MT,LIFE,OWNER,BUF,STACK,TASK,REGMAP,WORK=(0x48500000,0x40000000,0x41300000,0x41400000,
    0x41500000,0x41600000,0x41700000,0x41800000,0x41900000)


def put(u,addr,val,n=4):u.mem_write(addr,int(val).to_bytes(n,'little'))
def rd(u,addr,n=4):return int.from_bytes(u.mem_read(addr,n),'little')


def make(out,provider=PROVIDER,provider_pin=PROVIDER_PIN):
    pins=(RADIO_PIN,provider_pin,WIFI_PIN);mods=(RADIO,provider,WIFI)
    undefined=set()
    for path,pin in zip(mods,pins):
        g.j.checked(path,pin)
        with path.open('rb') as f:
            e=ELFFile(f);g.need(e['e_machine']=='EM_AARCH64' and e['e_type']=='ET_REL','Unexpected module architecture')
            undefined.update(s.name for s in e.get_section_by_name('.symtab').iter_symbols()
                             if s['st_shndx']=='SHN_UNDEF' and s.name)
    hooks={name:SERV+16*i for i,name in enumerate(sorted(undefined))}
    outputs=[];bridge=None
    for base,p in zip(TEXT,mods):
        path=out/(p.stem+'.elf')
        # The system linker owns all internal relocations. Only kernel facilities
        # external to these objects get symbolic service addresses.
        args=['aarch64-linux-gnu-ld','--no-relax','-Ttext-segment='+hex(base-65536),'-Ttext='+hex(base),'-e',
              {RADIO:'mt76_npu_rro_close',WIFI:'mt7996_cleanup_device'}.get(p,'airoha_npu_wlan_rro_close_session')]
        with p.open('rb') as f:
            elf=ELFFile(f);sym=elf.get_section_by_name('.symtab')
            own=sorted({s.name for s in sym.iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF'})
        subprocess.run([*args,*['--defsym='+n+'='+hex(bridge if p==WIFI and n=='mt76_npu_rro_close' else hooks[n])
                               for n in own],'-o',path,p],check=True,
                       capture_output=True,timeout=60)
        if p==RADIO:
            with path.open('rb') as f:
                bridge=ELFFile(f).get_section_by_name('.symtab').get_symbol_by_name('mt76_npu_rro_close')[0]['st_value']
        outputs.append(path)
    return outputs,hooks


def install(u,elfpath):
    with elfpath.open('rb') as f:
        e=ELFFile(f);syms=e.get_section_by_name('.symtab');pages={}
        for seg in e.iter_segments():
            if seg['p_type']!='PT_LOAD' or not seg['p_memsz']:continue
            a=seg['p_vaddr'];z=a+seg['p_memsz'];flags=seg['p_flags']
            perm=((flags&4)>>2)|(flags&2)|((flags&1)<<2)
            for addr in range(a&~4095,(z+4095)&~4095,4096):pages[addr]=pages.get(addr,0)|perm
        for a,perm in pages.items():u.mem_map(a,4096,perm)
        for seg in e.iter_segments():
            if seg['p_type']=='PT_LOAD' and seg['p_filesz']:u.mem_write(seg['p_vaddr'],seg.data())
        return {s.name:(s['st_value'],s['st_size']) for s in syms.iter_symbols()
                if s['st_info']['type']=='STT_FUNC' and s['st_shndx']!='SHN_UNDEF' and s.name}
