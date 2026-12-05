"""Observe the current normally constructed paired PCI caller, stopping at the provider's real inner return."""
import struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from scalar_pair import need,sha,digest
import provider_run as prior

SESSION="airoha_npu_wlan_init_session";MEM="airoha_npu_wlan_init_memory";CMD="airoha_npu_wlan_cmd_with_retry"
PROBE="mt7996_pci_probe";CORE="mt76_npu_init";LOOK="airoha_npu_get"
NAMES=(PROBE,"mt7996_mmio_probe","mt76_alloc_device",CORE,LOOK,SESSION,MEM,CMD)
DENIED=("airoha_npu_wlan_bind_endpoint_session","mt7996_register_device","mt7996_dma_init","mt7996_mcu_init")

def symbols(elfs,mods):
    found={};allfunc=[]
    for f,(obj,pin,_,_) in zip(elfs,mods,strict=True):
        with f.open("rb") as fp:
            e=ELFFile(fp);need(e["e_machine"]=="EM_AARCH64" and e.elfclass==64 and e.little_endian,"Wrong host ELF")
            for sym in e.get_section_by_name(".symtab").iter_symbols():
                pc=sym["st_value"];n=sym["st_size"];name=sym.name
                if not isinstance(sym["st_shndx"],int) or sym["st_info"]["type"]!="STT_FUNC" or not n:continue
                allfunc.append((pc,pc+n,name))
                if name not in NAMES:continue
                sec=e.get_section(sym["st_shndx"]);off=pc-sec["sh_addr"];body=sec.data()[off:off+n]
                need(name not in found and len(body)==n,"Unexpected native function")
                found[name]=dict(pc=pc,bytes=n,module=obj.name,module_sha256=pin,elf=sha(f),sha256=digest(body))
    need(set(found)==set(NAMES),"Missing current compiled functions");return found,allfunc

def execute(elfs,hooks,mods,parts,ranges,peer,data,cp,pa,*,extra=None):
    import pci_owner as po
    import paired
    from probe import Peer
    OS=("__of_parse_phandle_with_args","of_find_device_by_node","device_link_add")
    out=[];calls=[];services=[];field=[];entries=[];returns=[];receipt=[];begun={};got=[];cpu_reads=[];phase={"cmd":None,"lookup":False}
    class PrefixHost(paired.PairHost):
        def external(self,name,args):
            active=phase["lookup"] and name in OS
            rc=super().external(name,args)
            if active:
                val=self.u.reg_read(pa.l.A[0]);services.append(dict(service=name,returned=rc,result=("success" if val==0 else "object"),link=self.u.reg_read(pa.l.A[30])))
            if phase["cmd"] is not None and name=="__const_udelay":phase["cmd"]["delays"]+=1
            return rc
        def reg(self,op,reg,arg):
            c=phase["cmd"];rc=super().reg(op,reg,arg)
            if c is not None:
                if op=="regmap_write" and reg==pa.hc.SERIAL:
                    need(not c["replied"] and self.wires[-1]["bytes"]==12,"Unexpected command publication");c["replied"]=True;c["reply"]=digest(bytes(self.u.mem_read(pa.BUF,12)))
                elif c["replied"] and op=="regmap_read" and reg==pa.hc.FLAGS:c["status"].append(int.from_bytes(self.u.mem_read(arg,4),"little"))
            return rc
    host=PrefixHost(elfs,hooks,data,"w30-inner-resume",peer=peer);u=host.u;A=pa.l.A;sp=pa.l.SP
    peer.arm=host;peer.pa=pa;peer.peer_type=Peer
    audit=extra(host,peer,parts,pa) if extra is not None else None
    need(not any(u.mem_read(pa.MT,65536)) and int.from_bytes(u.mem_read(po.PLATFORM+136,8),"little")==pa.P,"Radio is not fresh or platform is not published")
    def owner(pc):
        hits=sorted((end-start,n) for start,end,n in ranges if start<=pc<end)
        return hits[0][1] if hits else "outside-linked-text"
    def hit(pc,fn):u.hook_add(UC_HOOK_CODE,fn,begin=pc,end=pc)
    def entry(vm,pc,n,_,name):
        ra=vm.reg_read(A[30]);stack=vm.reg_read(sp);entries.append(name);out.append(["enter",name])
        if name==PROBE:
            k="companion" if vm.reg_read(A[0])==paired.P2 else "primary" if vm.reg_read(A[0])==po.PDEV else "unknown"
            need(k!="unknown" and ra==pa.l.END,"Wrong PCI invocation");out[-1].append(k);return
        ins=int.from_bytes(vm.mem_read(ra-4,4),"little");target=None;kind=None
        if ins>>26==0x25:target=ra-4+((((ins&0x3ffffff)^0x2000000)-0x2000000)<<2);kind="BL"
        elif ins&0xfffffc1f==0xd63f0000:
            rn=(ins>>5)&31;need(rn<30,"Unsupported host branch register");target=vm.reg_read(A[rn]);kind="BLR"
        # A native tail can borrow an enclosing link. Keep that separate from a decoded direct call.
        calls.append(dict(to=name,entry=pc,caller=owner(ra-4),call_pc=ra-4,word=ins,kind=kind or "borrowed-link",target_matches=target==pc,link=ra))
        if name==CORE:need(vm.reg_read(A[0])==pa.MT,"Different compiled radio object")
        if name==LOOK:need(vm.reg_read(A[0])==pa.EP,"Different primary device");phase["lookup"]=True;begun[LOOK]=(ra,stack)
        if name==SESSION:need(vm.reg_read(A[0])==pa.P and got,"Incorrect lookup result at native provider")
        if name==MEM:need(vm.reg_read(A[0])==pa.P and calls[-1]["target_matches"] and calls[-1]["caller"]==SESSION,"Not the real nested provider call");begun[MEM]=(ra,stack)
        if name==CMD:
            need(phase["cmd"] is None and len(receipt)<6 and calls[-1]["target_matches"] and calls[-1]["caller"]==MEM,"Unexpected SET command")
            phase["cmd"]=dict(entry=pc,link=ra,sp=stack,delays=0,status=[],source_reads=0,replied=False)
    for name,s in parts.items():
        pc=s["pc"];need(host.sym[name][0]==pc and digest(bytes(u.mem_read(pc,s["bytes"])))==s["sha256"],"VM is not running the checked module bytes")
        hit(pc,lambda vm,at,n,x,name=name:entry(vm,at,n,x,name))
    for name in DENIED:
        hit(host.sym[name][0],lambda *_,name=name:need(False,"Crossed stop boundary: "+name))
    def transfer(vm,pc,size,_,name):
        if name==CORE and phase["lookup"] and pc==begun[LOOK][0]:
            need(vm.reg_read(A[0])==pa.P and vm.reg_read(sp)==begun[LOOK][1] and got,"Lookup did not return its platform object");phase["lookup"]=False;out.append(["lookup-resume",CORE])
        c=phase["cmd"]
        if name==MEM and c is not None and pc==c["link"]:
            need(c.get("ret") and c["replied"] and vm.reg_read(sp)==c["sp"] and pa.hc.s32(vm.reg_read(A[0]))==0,"Lost true command return")
            c["resume"]=pc;receipt.append(c);phase["cmd"]=None
        if name==SESSION and MEM in begun and pc==begun[MEM][0]:
            need(len(receipt)==6 and returns and returns[-1]["result"]==0 and vm.reg_read(sp)==begun[MEM][1] and pa.hc.s32(vm.reg_read(A[0]))==0,"No successful provider return")
            out.append(["inner-resume",name])
            if audit is not None:audit.resume(vm,pc)
            else:host.reached=True;host.retargs=[];vm.emu_stop()
            return
        if name not in (LOOK,CMD,MEM):return
        word=int.from_bytes(vm.mem_read(pc,4),"little")
        if word!=0xd65f03c0:return
        ra=vm.reg_read(A[30]);stack=vm.reg_read(sp)
        if name==LOOK and phase["lookup"] and (ra,stack)==begun[LOOK]:
            need(vm.reg_read(A[0])==pa.P,"Unexpected platform lookup result");got.append(dict(pc=pc,link=ra,object="published-provider"));out.append(["lookup-ret",LOOK])
        if name==CMD and c is not None and (ra,stack)==(c["link"],c["sp"]):c["ret"]=pc;c["result"]=pa.hc.s32(vm.reg_read(A[0]))
        if name==MEM and (ra,stack)==begun[MEM]:returns.append(dict(pc=pc,link=ra,result=pa.hc.s32(vm.reg_read(A[0]))))
    for name in (CORE,LOOK,CMD,MEM,SESSION):
        s=parts[name];u.hook_add(UC_HOOK_CODE,lambda vm,pc,n,_,name=name:transfer(vm,pc,n,_,name),begin=s["pc"],end=s["pc"]+s["bytes"]-1)
    def platform(vm,op,addr,n,val,_):
        if phase["lookup"]:field.append(dict(pc=vm.reg_read(pa.l.PC),owner=owner(vm.reg_read(pa.l.PC)),width=n,object="published-provider" if int.from_bytes(vm.mem_read(addr,n),"little")==pa.P else "other"))
    u.hook_add(UC_HOOK_MEM_READ,platform,begin=po.PLATFORM+136,end=po.PLATFORM+143)
    def read(vm,op,addr,n,val,_):
        c=phase["cmd"]
        if c is not None and c["replied"]:c["source_reads"]+=1
    u.hook_add(UC_HOOK_MEM_READ,read,begin=pa.BUF,end=pa.BUF+11)
    def radio(vm,op,addr,n,v,_):
        if n==8 and v==pa.EP:cpu_reads.append(dict(owner=owner(vm.reg_read(pa.l.PC)),pc=vm.reg_read(pa.l.PC),width=n,identity="primary-device"))
    u.hook_add(UC_HOOK_MEM_WRITE,radio,begin=pa.MT,end=pa.MT+65535)
    host.execute()
    need(host.reached and len(got)==len(returns)==len(field)==1 and field[0]["object"]=="published-provider" and
         entries.count(PROBE)==2 and len(receipt)==6 and all(v["delays"]==10 and v["status"]==[7] and v["source_reads"]==v["result"]==0 for v in receipt),"Incorrect outer completion")
    need(len(peer.frames)==6 and not host.allocated and not host.functions[DENIED[0]],"Unexpected continuing host work")
    return dict(functions=parts,module_pins={f.name:d for f,d,*_ in mods},events=out,calls=calls,services=services,platform_field=field,lookup_return=got[0],radio_object_writes=cpu_reads,
                commands=receipt,inner_return=returns[0],frames=peer.frames,discovery=peer.discovery,trace=entries,
                zero_radio_before_pci=True,companion_returned=True,primary_returned=False,endpoint_entered=False,physical=False)
