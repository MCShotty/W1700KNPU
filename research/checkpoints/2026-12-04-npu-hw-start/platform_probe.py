"""Check the original provider probe's managed-allocation prologue and both ENOMEM exits."""
from hashlib import sha256
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm64_const as arm

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
KO=ROOT/'.local/npu-build-scratch/native-c2/dec03-tx4-rro-close/kbuild-a/corrected/airoha_npu.ko'
PIN='b25e74a7abd43348317c1356d74d49fc26919f8a718bbec226470bfc6da20e29'


def check(v,why):
    if not v:raise ValueError(why)


def verify(path=KO):
    check(sha256(path.read_bytes()).hexdigest()==PIN,'Different provider')
    with path.open('rb') as fd:
        elf=ELFFile(fd);symbols=elf.get_section_by_name('.symtab');sym,=symbols.get_symbol_by_name('airoha_npu_probe')
        offset=sym['st_value'];section=elf.get_section(sym['st_shndx']);code=section.data()[offset:offset+sym['st_size']]
        rel=elf.get_section_by_name('.rela'+section.name)
        services={x['r_offset']-offset:symbols.get_symbol(x['r_info_sym']).name for x in rel.iter_relocations()
                  if offset<=x['r_offset']<offset+0x68}
        check(services=={0x20:'devm_platform_ioremap_resource',0x44:'devm_kmalloc',0x5c:'devm_kmalloc'},
              'Different probe kernel calls')
    base,pdev,priv,lease,sp,end=0x10000,0x30000,0x32000,0x34040,0x3c000,0x3e000
    results=[]
    for fail in (0,1,2):
        cpu=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);cpu.mem_map(base,((len(code)+4095)//4096)*4096,5)
        cpu.mem_write(base,code);cpu.mem_map(pdev,0xf000,3);cpu.mem_write(lease-64,b'\xa5'*4096)
        for reg,value in [(arm.UC_ARM64_REG_X0,pdev),(arm.UC_ARM64_REG_LR,end),(arm.UC_ARM64_REG_SP,sp)]:
            cpu.reg_write(reg,value)
        seen=[]
        def call(u,pc,n,_):
            delta=pc-base
            a,b,c=[u.reg_read(t) for t in (arm.UC_ARM64_REG_X0,arm.UC_ARM64_REG_X1,arm.UC_ARM64_REG_X2)]
            if delta==0x20:
                check((a,b)==(pdev,0),'Unexpected resource mapping');value=0x40000
            else:
                i=1 if delta==0x44 else 2
                check((a,b,c)==(pdev+16,(1472,2320)[i-1],(3520,3264)[i-1]),'Wrong probe devres arguments')
                seen.append((b,c));value=0 if fail==i else (priv,lease)[i-1]
            u.reg_write(arm.UC_ARM64_REG_X0,value);u.reg_write(arm.UC_ARM64_REG_LR,pc+4);u.reg_write(arm.UC_ARM64_REG_PC,pc+4)
        for d in services:cpu.hook_add(uc.UC_HOOK_CODE,call,begin=base+d,end=base+d)
        stop=end if fail else base+0x68
        cpu.emu_start(base,stop,count=100,timeout=1000000)
        ptr=struct.unpack('<Q',cpu.mem_read(priv+1296,8))[0]
        check(cpu.reg_read(arm.UC_ARM64_REG_PC)==stop and ptr==(0 if fail else lease) and
              bytes(cpu.mem_read(lease-64,4096))==b'\xa5'*4096,'Wrong lease or ownership')
        if fail:
            check(cpu.reg_read(arm.UC_ARM64_REG_X0)&0xffffffff==0xfffffff4 and
                  cpu.reg_read(arm.UC_ARM64_REG_SP)==sp,'Allocation failure did not unwind with ENOMEM')
        results.append(dict(failed_allocation=fail,requests=seen,lease_stored=bool(ptr),
                            return_value=-12 if fail else None,stopped_before_mutex=not fail))
    return dict(provider=PIN,cases=results,device=False)


if __name__=='__main__':print(json.dumps(verify(),sort_keys=True,indent=2))
