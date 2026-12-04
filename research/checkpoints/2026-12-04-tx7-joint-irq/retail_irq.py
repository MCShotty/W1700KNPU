"""Execute the retail NPU resource/IRQ probe and hostadpt's two actual RX registrations."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import subprocess
import tempfile

from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from elftools.elf.elffile import ELFFile
from irq_window import l,rd,put,reply,need
import copy_platform as cp

HOST='eef9e68ff3c7ef603ac36506dfdd0db832ad55cd3e17b709f46087ab9deba261'
BASE=0x12000000;END=0x30000000


def run(board,virqs,load):
    raw=subprocess.check_output(['unsquashfs','-processors','1','-mem','16M','-o',str(cp.SQ),'-cat',cp.IMAGE,
                                 'lib/modules/5.4.55/hostadpt.ko'],timeout=30)
    need(sha256(raw).hexdigest()==HOST,'Different retail host adaptor')
    image=cp.ROOT/'research/stock/elf/stock-kernel.vmlinux.elf';u=cp.Kernel().cpu
    with image.open('rb') as fd:
        elf=ELFFile(fd);ss=elf.get_section_by_name('.kernel');offset=0xffffffc0100d0000-ss['sh_addr']
        fd.seek(ss['sh_offset']+offset);u.mem_map(0x100d0000,0x3000,5);u.mem_write(0x100d0000,fd.read(0x3000))
        sy=elf.get_section_by_name('.symtab')
        symbols={n:sy.get_symbol_by_name(n)[0]['st_value']&0xffffffff for n in
                 ('get_npu_irq','set_npu_hostadpt_reg','get_npu_hostadpt_reg','request_threaded_irq','platform_get_irq',
                  'devm_kmalloc','platform_get_resource','devm_ioremap_resource','ecnt_npu_drv_probe')}
    file=ELFFile(BytesIO(raw));needs=sorted(s.name for s in file.get_section_by_name('.symtab').iter_symbols()
                                           if s.name and s['st_shndx']=='SHN_UNDEF')
    with tempfile.TemporaryDirectory() as scratch:
        tmp=Path(scratch);module=tmp/'hostadpt.ko';module.write_bytes(raw);linked=tmp/'hostadpt.elf'
        defs=[f'--defsym={n}={symbols.get(n,0x12800000+16*k):#x}' for k,n in enumerate(needs)]
        subprocess.run(['aarch64-linux-gnu-ld','--no-relax','--build-id=none','-T',Path(__file__).with_name('retail-host.ld'),*defs,'-o',linked,module],
                       check=True,capture_output=True,timeout=20)
        entries=load(u,linked,BASE);need(entries['init_module']==BASE+0x1f20,'Wrong stock module linkage')
    pdev=0x20100000;priv=pdev+0x1000;sp=0x20002000;u.mem_map(pdev,8192,3);put(u,pdev+0x278,pdev+0x800,8)
    bases=(0x22000000,0x23000000);mmio=bases[1]+0x30d000;u.mem_map(mmio,4096,3)
    order=[];stores=[];calls=[];writes=[];regs=board['regs'];need(len(regs)==8 and len(virqs)==6,'Wrong stock platform inputs')
    for k in range(2):
        res=pdev+0x400+64*k;first=regs[4*k+1];put(u,res,first,8);put(u,res+8,first+regs[4*k+3]-1,8)
    for k in range(6):put(u,priv+40+4*k,0xdeadbeef)
    def service(name):
        def call(*_):
            a,b,x,d,e,dev=[u.reg_read(reg) for reg in l.A[:6]]
            if name=='devm_kmalloc':
                need((a,b,x)==(pdev+16,104,0xdc0),'Wrong stock device allocation');val=priv
            elif name=='platform_get_resource':
                need(a==pdev and b==0x200 and x in (0,1),'Wrong retail MMIO resource');order.append(['resource',x]);val=pdev+0x400+64*x
            elif name=='devm_ioremap_resource':
                k=(b-pdev-0x400)//64;need(k in (0,1) and b==pdev+0x400+64*k and a==pdev+16,'Wrong stock mapping')
                order.append(['map',k]);val=bases[k]
            elif name=='platform_get_irq':
                k=sum(v[0]=='irq' for v in order)
                need(a==pdev and b==k<6 and rd(u,0x10c6c1a0,8)==priv,'Wrong stock IRQ source')
                order.append(['irq',k]);val=virqs[k]
            else:
                k=len(calls);need(k<2 and (a,b,x,d,dev)==(virqs[k],BASE+(0x70,0x20)[k],0,0,0),'Wrong stock RX dispatch')
                label=bytes(u.mem_read(e,16)).split(b'\0',1)[0].decode('ascii');calls.append([a,b-BASE,label]);val=0
            reply(u,val)
        return call
    services=('devm_kmalloc','platform_get_resource','devm_ioremap_resource','platform_get_irq','request_threaded_irq')
    for page in sorted({symbols[n]&~4095 for n in services}):u.mem_map(page,4096,5)
    for n in services:u.hook_add(UC_HOOK_CODE,service(n),begin=symbols[n],end=symbols[n])
    def slot(_,op,a,n,v,k):
        need(n==4 and u.reg_read(l.PC)==0x100d141c,'Non-native stock IRQ slot write');stores.append([a-priv,v])
    def store(_,op,a,n,v,k):
        need(n==4 and u.reg_read(l.PC)==symbols['set_npu_hostadpt_reg']+24,'Wrong stock MMIO writer');writes.append([a-mmio,v])
    u.hook_add(UC_HOOK_MEM_WRITE,slot,begin=priv+40,end=priv+63);u.hook_add(UC_HOOK_MEM_WRITE,store,begin=mmio,end=mmio+4095)
    def start(pc,stop,args):
        for reg,v in zip(l.A,args):u.reg_write(reg,v)
        u.reg_write(l.SP,sp);u.reg_write(l.A[30],END);u.emu_start(pc,stop,count=2048)
        need(u.reg_read(l.PC)==stop and (stop!=END or u.reg_read(l.SP)==sp),'Incomplete retail call')
        return u.reg_read(l.A[0])
    start(symbols['ecnt_npu_drv_probe'],0x100d1428,(pdev,))
    need(order==[['resource',0],['map',0],['resource',1],['map',1],*[['irq',k] for k in range(6)]] and
         stores==[[40+4*k,v] for k,v in enumerate(virqs)] and rd(u,priv+16,8)==bases[1],'Retail probe did not bind actual IRQs')
    values=[start(symbols['get_npu_irq'],END,(k,)) for k in range(6)];need(values==list(virqs),'Different stock IRQ lookup')
    start(BASE+0x2164,BASE+0x21ac,())
    need(len(calls)==2 and writes==[[0x34,1<<16],[0x38,1<<17]],'Stock RX registration or mask offset changed')
    for k,(v,func,_) in enumerate(calls):
        need(start(BASE+func,END,(v,0))==1 and writes[-1]==[0x30,1<<(16+k)],'Wrong stock source acknowledgement')
    need(len(writes)==4,'Unexpected hostadpt writes with callbacks absent')
    return dict(kernel=cp.KERNEL_SHA,hostadpt=HOST,platform=order,irq_slots=stores,lookups=values,registered=calls,
                register_writes=writes,physical_resource=regs[5],callbacks_installed=False,physical_delivery=False,
                scope='stock probe through six IRQs; linked hostadpt registration slice and two scheduled callback-free handlers')
