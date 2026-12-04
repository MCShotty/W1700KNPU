"""Run the two retail adapter-init register programming blocks with the actual retail kernel store helper."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn.arm64_const import UC_ARM64_REG_X0,UC_ARM64_REG_X1,UC_ARM64_REG_X30,UC_ARM64_REG_SP,UC_ARM64_REG_PC
from cold_build import ROOT,HERE,need,sha,get

MOD='eef9e68ff3c7ef603ac36506dfdd0db832ad55cd3e17b709f46087ab9deba261'
# The retail kernel link has zero symbol sizes; stop the accessor at its decoded return.
KERNEL='a51e6d0a6deee620a5f715c9469f193906cdf3fcea28b97ce01cf88383aa704e'
BASE=0x12000000;FUN=0x100d0d60;MAP=0x23000000;REG=MAP+0x30d000;SP=0x20001800
RX=[0x184,0x194,0x18c,0x19c,0x188,0x198,0x180,0x190]
TX=[0xa4,0xb4,0xac,0xbc,0xa8,0xb8,0xa0,0xb0]
SLICE=[('rx',0x207c,0x20e0,0x48,RX),('tx',0x23bc,0x2420,0x58,TX)]


def run():
    stock=ROOT/'research/stock/elf';module=stock/'stock_hostadpt.ko';kernel=stock/'stock-kernel.vmlinux.elf'
    need(sha(module)==MOD and sha(kernel)==KERNEL,'Different retail ELF input')
    raw=module.read_bytes();ko=ELFFile(BytesIO(raw));sym=ko.get_section_by_name('.symtab');rel=ko.get_section_by_name('.rela.text')
    init,=sym.get_symbol_by_name('init_module');lo=init['st_value'];end=lo+init['st_size']
    calls={x['r_offset'] for x in rel.iter_relocations() if x['r_info_type']==283 and
           sym.get_symbol(x['r_info_sym']).name=='set_npu_hostadpt_reg' and lo<=x['r_offset']<end}
    need(len(calls)==18 and all(sum(a<=v<b for v in calls)==8 for _,a,b,_,_ in SLICE),'Different relocations inside init_module')
    undef=sorted(s.name for s in sym.iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF')
    definitions=[f'--defsym={name}={FUN if name=="set_npu_hostadpt_reg" else 0x12800000+16*i:#x}' for i,name in enumerate(undef)]
    with TemporaryDirectory(dir='/dev/shm') as t:
        path=Path(t)/'host.elf';layout=HERE.with_name('2026-12-04-tx7-joint-irq')/'retail-host.ld'
        subprocess.run(['aarch64-linux-gnu-ld','--no-relax','--build-id=none','-T',layout,*definitions,'-o',path,module],
                       check=True,timeout=30,capture_output=True)
        with path.open('rb') as f:
            e=ELFFile(f);text=e.get_section_by_name('.text');linked=text.data();need(text['sh_addr']==BASE,'Changed retail link')
            sy=e.get_section_by_name('.symtab')
            fn={x['st_value'] for x in sy.get_symbol_by_name('init_module') if x['st_info']['type']=='STT_FUNC' and
                x['st_shndx']==e.get_section_index('.text')}
            need(BASE+lo in fn and linked[lo:lo+4]==ko.get_section_by_name('.text').data()[lo:lo+4],'Wrong linked init')
        linked_hash=sha(path)
    with kernel.open('rb') as f:
        e=ELFFile(f);sec=e.get_section_by_name('.kernel');s,=e.get_section_by_name('.symtab').get_symbol_by_name('set_npu_hostadpt_reg')
        need(s['st_value']&0xffffffff==FUN,'Wrong retail kernel accessor');f.seek(sec['sh_offset']+s['st_value']-sec['sh_addr']);body=f.read(36)
    need(body[-4:]==bytes.fromhex('c0035fd6'),'Wrong kernel accessor RET')
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u.mem_map(BASE,(len(linked)+4095)&~4095,5);u.mem_write(BASE,linked)
    u.mem_map(FUN&~4095,4096,5);u.mem_write(FUN,body)
    for addr,n in ((0x10c6c000,4096),(0x20000000,8192),(0x20100000,4096),(REG,4096)):u.mem_map(addr,n,3)
    u.mem_write(0x10c6c1a0,pack('<Q',0x20100000));u.mem_write(0x20100010,pack('<Q',MAP))
    supplied={'rx':0x83040000,'tx':0x83080000};trace=[];pending=None;invoked=None;retired=set()
    def step(vm,pc,n,_):
        nonlocal pending,invoked
        if pending is not None:
            addr,val=pending;need(int.from_bytes(vm.mem_read(addr,4),'little')==val,'Unretired stock MMIO store')
            retired.add(len(trace)-1);pending=None
        if pc==FUN:
            ra=vm.reg_read(UC_ARM64_REG_X30);need(ra-BASE-4 in calls,'Unbound stock register call')
            invoked=(ra-4,vm.reg_read(UC_ARM64_REG_X0),vm.reg_read(UC_ARM64_REG_X1))
        elif pc==FUN+32:need(invoked is not None,'Unmatched stock return');invoked=None
    def store(vm,op,addr,n,v,_):
        nonlocal pending
        pc=vm.reg_read(UC_ARM64_REG_PC);need(pc==FUN+24 and n==4 and invoked and (addr-REG,v)==invoked[1:] and not pending,
                                             'MMIO test did not come from the native helper')
        trace.append(dict(caller=invoked[0],kernel_pc=pc,width=n,offset=addr-REG,value=v));pending=(addr,v)
    u.hook_add(UC_HOOK_CODE,step);u.hook_add(UC_HOOK_MEM_WRITE,store,begin=REG,end=REG+4095)
    results={}
    for name,start,stop,slot,offsets in SLICE:
        u.reg_write(UC_ARM64_REG_SP,SP);u.mem_write(SP+slot,pack('<Q',supplied[name]));first=len(trace)
        u.emu_start(BASE+start,BASE+stop,count=300)
        need(u.reg_read(UC_ARM64_REG_PC)==BASE+stop and u.reg_read(UC_ARM64_REG_SP)==SP and not pending and invoked is None,
             'Incomplete stock register-programming block')
        obs=trace[first:];count=512 if name=='rx' else 1024;stride=24 if name=='rx' else 208
        need([(row['offset'],row['value']) for row in obs]==list(zip(offsets,[count,count,0,0,0,0,supplied[name],supplied[name]+count*stride])),
             'Different stock register geometry')
        results[name]=dict(entry=BASE+start,stop=BASE+stop,bytes=stop-start,code_sha256=sha256(linked[start:stop]).hexdigest(),
                           allocator_stack_offset=slot,supplied_dma=supplied[name],count=count,stride=stride,trace=obs)
    need(retired==set(range(16)),'Unconfirmed store')
    return dict(module=MOD,kernel=KERNEL,linked_module=linked_hash,accessor=dict(entry=FUN,bytes=len(body),sha256=sha256(body).hexdigest()),
                slices=results,physical=False,full_module_init=False,scope='two native normal post-allocation blocks; synthetic DMA and mapped MMIO')


if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--write',action='store_true');v=a.parse_args();r=run()
    txt=json.dumps(r,indent=2,sort_keys=True)+'\n';p=HERE/'RETAIL_RINGS.json'
    if v.write:p.write_text(txt)
    else:need(txt.encode()==p.read_bytes(),'Different stock ring writes')
    print('16 retired register writes; TX1 count',r['slices']['tx']['count'])
