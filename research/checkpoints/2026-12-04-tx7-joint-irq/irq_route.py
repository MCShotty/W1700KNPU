"""Join board DT cells, the linked GIC translator, and the native provider/mt76 IRQ consumers."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
from struct import pack,unpack
import subprocess
import sys
import tempfile

from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_WRITE

HERE=Path(__file__).resolve().parent;i=runpy.run_path(str(HERE/'inputs.py'));sys.path.insert(0,str(i['R6']))
import r6_cohort as six
from irq_window import l,rd,put,reply,MT,need
from smoke import Tape,World
import copy_platform as cp
import retail_irq
from bus import PLATFORM

c=six.c;ROOT=i['ROOT'];K=i['SCRATCH']/'current-2cca-kernel-c/kbuild'
DTS=i['SCRATCH']/'dec03-r38728-cold-probe/selected/.build/openwrt-ubi2-20261203-3e26-tx6/target/linux/airoha/dts'
OBJ='7e1e3004f9962a785bb173a6138929b7dd271d46664e8dd242815e5d7b874aa4'
KERNEL='ee174f4ed26826147661bf19eeaf3c7d239358e35f8d8bd4c335179ee546b482'
LINKED='2fcfb91367712faa4e4cbed6bf6e0865e9614533ea9fc0b710bad0049742a9bf'
RETAIL=(118,119,120,121,122,123,125,103,109,113,117,134,135,136,137)
SELECTED=RETAIL[6:]+RETAIL[:6]


def gic_code():
    obj=K/'drivers/irqchip/irq-gic-v3.o';image=K/'vmlinux';need(i['sha'](obj)==OBJ and i['sha'](image)==KERNEL,'Wrong kernel inputs')
    def extract(path,linked):
        with path.open('rb') as fd:
            elf=l.ELFFile(fd);syms=elf.get_section_by_name('.symtab')
            need(elf['e_machine']=='EM_AARCH64' and elf.little_endian,'Wrong kernel architecture')
            s,=[s for s in syms.get_symbol_by_name('gic_irq_domain_translate') if s['st_size']==384 and s['st_info']['type']=='STT_FUNC']
            sec=elf.get_section(s['st_shndx']);addr=s['st_value'];off=addr-sec['sh_addr']
            need(sec.name=='.text' and 0<=off<=sec['sh_size']-384,'Wrong GIC function section')
            fd.seek(sec['sh_offset']+off);code=fd.read(384)
            if linked:
                ops=[syms.get_symbol_by_name(n)[0]['st_value'] for n in ('of_fwnode_ops','irqchip_fwnode_ops')]
                return code,addr,ops
            need(addr==0xe0,'Wrong GIC object entry')
            rel=elf.get_section_by_name('.rela.text')
            fields=[(r['r_offset']-addr,r['r_info_type']) for r in rel.iter_relocations() if addr<=r['r_offset']<addr+384]
            return code,fields
    body,fields=extract(obj,False);code,entry,ops=extract(image,True)
    need(sha256(code).hexdigest()==LINKED and fields==[(0x20,275),(0x24,277),(0x30,275),(0x34,277),
         (0x164,275),(0x16c,277),(0x170,283)] and
         [k for k in range(0,384,4) if body[k:k+4]!=code[k:k+4]]==[x for x,_ in fields],
         'Different linked GIC-v3 translator')
    return code,entry,ops


def translate(code,entry,ops,cells,kind='of'):
    # Rebase text and identity-only objects by the same page-aligned delta; the instructions are unchanged.
    text=0x100000;slide=text-(entry&~4095);pc=entry+slide;spec=0x2000000;node=spec+256;out=spec+512
    stack=spec+0x4000;stop=spec+0x8000;other=spec+0x300;of,irq=[x+slide for x in ops]
    need(len({of,irq,other})==3 and pc+len(code)<=text+4096,'Invalid translation fixture')
    u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u.mem_map(text,4096,5);u.mem_write(pc,code);u.mem_map(spec,4096,3)
    u.mem_map(stack-4096,4096,3);u.mem_map(stop,4096,5);sentinel=(0xdeadbeefcafebabe,0xa5a5a5a5)
    u.mem_write(spec,pack(f'<QI{len(cells)}I',node,len(cells),*cells));u.mem_write(node+8,pack('<Q',of if kind=='of' else other))
    u.mem_write(out,pack('<QI',*sentinel))
    for reg,x in zip((*l.A[:4],l.SP,l.A[30]),(0,spec,out,out+8,stack,stop)):u.reg_write(reg,x)
    trace=[];u.hook_add(UC_HOOK_CODE,lambda _,a,n,k:trace.append(a-pc));u.emu_start(pc,stop,count=512)
    edges=set(zip(trace,trace[1:]));short=kind=='of' and len(cells)==2
    rc=c.hc.s32(u.reg_read(l.A[0]));hw,trigger=unpack('<QI',u.mem_read(out,12))
    need(u.reg_read(l.PC)==stop and u.reg_read(l.SP)==stack and all(0<=k<384 and k%4==0 for k in trace) and
         ((0x2c,0x6c) in edges)==(kind=='of') and ((0x70,0x44) in edges)==short and
         (rc,hw,trigger)==((0,cells[1]+32,4) if kind=='of' and not short else (-22,*sentinel)),
         'GIC route, invalid OF, or non-OF discriminator changed')
    return dict(cells=list(cells),rc=rc,hwirq=hw if not rc else None,trigger=trigger if not rc else None,
                outputs_unchanged=(hw,trigger)==sentinel)


def board(path,node,gic,want,selected,code):
    run=lambda *a:subprocess.check_output(a,text=True,timeout=10).strip()
    properties=lambda n:run('fdtget','-p',path,n).split()
    cells=lambda n,k:list(map(int,run('fdtget','-t','u',path,n,k).split()))
    owner=Path(node)
    while 'interrupt-parent' not in properties(str(owner)):
        need(owner!=owner.parent,'No interrupt parent');owner=owner.parent
    props=properties(node);status=run('fdtget',path,node,'status') if 'status' in props else 'absent'
    regs=cells(node,'reg');parent=cells(str(owner),'interrupt-parent')
    need(parent==cells(gic,'phandle') and len(parent)==1 and 'interrupt-controller' in properties(gic) and
         'arm,gic-v3' in run('fdtget',path,gic,'compatible').split() and cells(gic,'#interrupt-cells')==[3] and
         run('fdtget',path,node,'compatible')==('airoha,en7581-npu' if selected else 'econet,ecnt-npu') and
         status==('okay' if selected else 'absent') and regs==([] if selected else [0,0x1e800000,0,0x78000])+[0,0x1e900000,0,0x313000],
         'Not the expected board NPU/GIC binding')
    values=cells(node,'interrupts');need(values==[v for spi in want for v in (0,spi,4)],'Unexpected NPU interrupts')
    return dict(dtb=i['sha'](path),node=node,regs=regs,status=status,gic=gic,parent=str(owner),phandle=parent[0],
                entries=[translate(*code,values[k:k+3]) for k in range(0,len(values),3)])


def provider():
    mods=six.modules(True);mods[0]=(i['CORE'],i['identity']()['core'],*mods[0][2:])
    tape_path=i['AREA']/'current-a/proof/trial-01/wire.json'
    need(i['sha'](tape_path)==i['get'](i['R5']/'CURRENT.json')['wire'],'Wrong PCI prefix fixture')
    virqs=(701,449,883,607,731,509);writes=[];registrations=[]
    with tempfile.TemporaryDirectory() as tmp:
        elfs,exports,_=c._dma.make(Path(tmp),mods);tape=Tape(i['get'](tape_path))
        h=c.Host(elfs,exports,(i['PUB']/'DATA-published.bin').read_bytes(),'mt7996_mcu_init',peer=tape)
        w=h.queue_fixture=World(h,None);w.mcu=c.st.ProviderTransport(w);u=h.u;old=w.external
        base=h.sym['airoha_npu_probe'][0];slots=c.P+0x210;end=slots+4*len(virqs)
        need(rd(u,base+0x4f4)==0xb8377b00,'Changed native provider IRQ store')
        for p in range(slots,end,4):put(u,p,0xdeadbeef)
        def store(_,op,addr,n,v,k):
            need(n==4 and u.reg_read(l.PC)==base+0x4f4 and addr==slots+len(writes)*4,'Non-provider IRQ slot write')
            writes.append([addr-slots,v])
        hook=u.hook_add(UC_HOOK_MEM_WRITE,store,begin=slots,end=end-1)
        def service(name,v):
            if name=='platform_get_irq' and w.platform:
                j=len(w.irq_sources);need(j<6 and tuple(v[:2])==(PLATFORM,9+j),'Different Linux platform index')
                w.irq_sources.append(v[1]);return reply(u,virqs[j])
            if name=='devm_request_threaded_irq' and v[1] in virqs:
                j=len(registrations);need(j<2 and tuple(v)==(c.EP,virqs[j],h.sym['mt76_npu_irq_handler'][0],0,0x280000,
                     w.names[j],MT+13416+(19+j)*128),'Wrong RX queue, handler or VIRQ')
                registrations.append([v[1],v[2],v[6]]);w.irqs.append(v[1]);return reply(u)
            return old(name,v)
        w.external=service
        try:w.prepare();h.execute()
        finally:u.hook_del(hook);w.external=old
        need(writes==[[4*k,v] for k,v in enumerate(virqs)] and [rd(u,slots+4*k) for k in range(6)]==list(virqs)
             and tape.pos==23 and h.reached and len(registrations)==2 and w.irqs==list(virqs[:2]),'Invalid Linux IRQ registration')
        return dict(indices=w.irq_sources,slot_offset=0x210,stores=writes,virqs=list(virqs),registrations=registrations,
                    pci_replay=23,provider_module=next(d for path,d,_,_ in mods if path.name=='airoha_npu.ko'))


def run():
    code=gic_code();lock=i['get'](ROOT/'firmware/source-lock.json');files={v['path']:v['sha256'] for v in lock['openwrt']['changed_files']}
    need(i['sha'](ROOT/'firmware/source-lock.json')==i['LOCK'] and all(i['sha'](DTS/n)==files['target/linux/airoha/dts/'+n]
         for n in ('an7581-w1700k-ubi.dts','an7581.dtsi')),'Different selected NPU board source')
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp);ret=cp.stock(p);dt=p/'selected.dtb'
        pp=subprocess.check_output(['cpp','-nostdinc','-undef','-x','assembler-with-cpp','-D__DTS__','-I',str(K/'source/include'),
                                    str(DTS/'an7581-w1700k-ubi.dts')],timeout=25)
        subprocess.run(['dtc','-q','-I','dts','-O','dtb','-o',dt,'-'],input=pp,check=True,timeout=25)
        a=board(p/'board.dtb','/npu@1e800000','/interrupt-controller@09000000',RETAIL,False,code)
        b=board(dt,'/soc/npu@1e900000','/soc/interrupt-controller@9000000',SELECTED,True,code)
    proof=provider();retail=retail_irq.run(a,proof['virqs'],runpy.run_path(str(i['HW']/'packet_lane.py'))['load']);mapping=[]
    for k in range(2):
        idx=proof['indices'][k];row=b['entries'][idx];spi=row['cells'][1]
        need(RETAIL.index(spi)==k and row['hwirq']==a['entries'][k]['hwirq']==150+k and
             retail['registered'][k][0]==proof['registrations'][k][0] and retail['register_writes'][k][1]==1<<(16+k),
             'Different selected/retail RX source')
        mapping.append(dict(rx=k,regmap_bit=16+k,selected_dt_index=idx,retail_dt_index=RETAIL.index(spi),spi=spi,
                            gic_intid=row['hwirq'],trigger=row['trigger'],alternate_virq=proof['virqs'][k]))
    wrong=[a['entries'][k]['hwirq'] for k in proof['indices'][:2]]
    need(wrong==[145,149] and wrong!=[v['gic_intid'] for v in mapping],'Mixed IRQ tables unexpectedly agree')
    return dict(source_lock=i['LOCK'],retail_upgrade=ret['upgrade'],retail_config=ret['fit'],retail=a,selected=b,
                kernel=KERNEL,kernel_object=OBJ,gic_body=LINKED,provider=proof,retail_driver=retail,rx=mapping,
                negative=[translate(*code,(0,118)),translate(*code,(0,118,4),'unrelated')],
                mixed_layout=dict(selected_indices=proof['indices'][:2],retail_hwirqs=wrong,board_run=False),
                wire_delivery_observed=False,physical=False,drain=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');a=ap.parse_args()
    data=json.dumps(run(),sort_keys=True,indent=2)+'\n'
    if a.write:(HERE/'IRQ_ROUTE.json').write_text(data)
    else:print(data,end='')
