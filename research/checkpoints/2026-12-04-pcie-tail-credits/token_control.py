"""Check the linked kernel IDR body used for TX1 independently of any firmware reply."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import unicorn as uc
from unicorn import arm64_const as arm
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
BUILD=ROOT/'.local/maintenance-disk-20261204/npu-hw-start/build'
PIN='33c842f2f2cfd43264625e6665e08339aa7ce5f2498e846b67e2887282f38745'


def run():
    so=BUILD/'kernel.elf'
    if sha256(so.read_bytes()).hexdigest()!=PIN:raise ValueError('Wrong linked kernel')
    u=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM)
    with so.open('rb') as fd:
        e=ELFFile(fd);sym={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()
                           if s.name and isinstance(s['st_shndx'],int)}
        secs=[s for s in e.iter_sections() if s['sh_flags']&2 and s['sh_size']]
        pages={i for s in secs for i in range(s['sh_addr']>>12,1+((s['sh_addr']+s['sh_size']-1)>>12))}
        for i in sorted(pages):u.mem_map(i*4096,4096)
        for s in secs:u.mem_write(s['sh_addr'],s.data())
    services={a:n for n,a in json.loads((BUILD/'packet-layout.json').read_bytes())['service'].items()}
    u.mem_map(0x17700000,4096,5);u.mem_map(0x20000000,0x10000,3)
    root=0x20000000;cache=root+0x100;data=root+0x200;stack=root+0xf000;sentinel=0x17700ff0
    # The selected MT76 caller holds token_lock with bottom halves disabled.
    task=root+0x400;u.reg_write(arm.UC_ARM64_REG_SP_EL0,task);u.mem_write(task+16,struct.pack('<I',512))
    u.mem_write(root+4,struct.pack('<I',0x2000004));u.mem_write(sym['radix_tree_node_cachep'],struct.pack('<Q',cache))
    nodes=[];names=[];regs=[getattr(arm,'UC_ARM64_REG_X'+str(i)) for i in range(8)]
    def service(cpu,pc,n,_):
        name=services[pc];names.append(name);a,b,k=[cpu.reg_read(r) for r in regs[:3]]
        if name=='kmem_cache_alloc_noprof' and a==cache and len(nodes)<8:
            result=root+0x1000+len(nodes)*0x300;nodes.append(result)
            cpu.mem_write(result+24,struct.pack('<QQ',result+24,result+24))
        elif name=='memset' and not b and any(p<=a and a+k<=p+576 for p in nodes):
            cpu.mem_write(a,bytes(k));result=a
        else:raise ValueError('Unmodeled kernel service '+name+' '+str((a,b,k)))
        cpu.reg_write(regs[0],result);cpu.reg_write(arm.UC_ARM64_REG_PC,cpu.reg_read(arm.UC_ARM64_REG_LR))
    u.hook_add(uc.UC_HOOK_CODE,service,begin=0x17700000,end=0x17700fef)
    def call(name,*args):
        u.reg_write(arm.UC_ARM64_REG_SP,stack);u.reg_write(arm.UC_ARM64_REG_LR,sentinel)
        for r,v in zip(regs,args):u.reg_write(r,v)
        try:u.emu_start(sym[name],sentinel,count=100000,timeout=1000000)
        except BaseException as e:raise ValueError(f'{name} at {u.reg_read(arm.UC_ARM64_REG_PC):#x}, services={names}') from e
        if u.reg_read(arm.UC_ARM64_REG_SP)!=stack or u.reg_read(arm.UC_ARM64_REG_PC)!=sentinel:raise ValueError('IDR did not return')
        return u.reg_read(regs[0])
    token=call('idr_alloc',root,data,8192,24576,0x820)
    if token!=8192 or call('idr_find',root,token)!=data or call('idr_find',root,token+1)!=0 or not nodes:
        raise ValueError('Selected IDR did not retain the exact data pointer')
    return dict(elf=PIN,token=token,slab_nodes=len(nodes),services=names,lookup=True,neighbor_empty=True,packet=False)


if __name__=='__main__':print(json.dumps(run(),sort_keys=True))
