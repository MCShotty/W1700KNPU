"""Observe the outbound legacy START ABI; no send, response, or device register is executed."""
import re
import struct
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm64_const as a
from cold_build import need


def start_frame(lib, addr, option, cid):
    base, stack, device = 0x15000000, 0x2f000000, 0x32000000
    name = 'mt76_connac_mcu_start_firmware'
    off, end = [(p, p + n) for s,p,n in lib.funcs if s == name][0]
    calls = [p for p in lib.calls('mt76_mcu_send_and_get_msg') if off <= p < end]
    need(len(calls) == 1 and lib.rel[calls[0]][0] == 283 and lib.word(calls[0]) == 0x94000000,
         'Unrecognized waiting START send boundary')
    call, = calls
    need(cid == 2 and all(type(x) is int and 0 <= x < 2**32 for x in (addr, option)),
         'Unsupported START command inputs')
    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    u.mem_map(base, (len(lib.text)+4095)&~4095, UC_PROT_READ|UC_PROT_EXEC)
    u.mem_write(base,lib.text)
    u.mem_map(stack,4096,UC_PROT_READ|UC_PROT_WRITE)
    regs = [getattr(a,'UC_ARM64_REG_X'+str(i)) for i in range(6)]
    for i, word in enumerate((device, addr, option)):
        u.reg_write(regs[i],word)
    u.reg_write(a.UC_ARM64_REG_SP,stack+4096)
    stores=[]
    def check_store(vm, op, where, size, value, unused):
        need(stack<=where<where+size<=stack+4096,'START wrote outside stack')
        stores.append([vm.reg_read(a.UC_ARM64_REG_PC)-base,where-stack,size])
    u.hook_add(UC_HOOK_MEM_WRITE,check_store)
    u.emu_start(base+off,base+call,count=40)
    x0,x1,buf,n,wait,reply=(u.reg_read(r) for r in regs)
    need(u.reg_read(a.UC_ARM64_REG_PC)==base+call and (x0,x1,n,wait,reply)==(device,cid,8,1,0) and
         stack<=buf<=stack+4096-8,'Native outbound START registers differ')
    payload=bytes(u.mem_read(buf,8))
    need(payload==struct.pack('<II',option,addr),'Native START fields differ')
    return dict(symbol=name,entry=off,stop=call,send='mt76_mcu_send_and_get_msg',cid=x1,addr=addr,option=option,
                payload_le=payload.hex(),payload_bytes=n,wait=wait,reply_pointer=reply,stack_stores=stores,
                send_executed=False)


def source_view(worker, files):
    class View(worker.View):
        def expr(self,code,bound=None,seen=()):
            m=re.fullmatch(r'\s*FIELD_PREP\(\s*(\w+)\s*,\s*(\w+)\s*\)\s*',code)
            if not m:return super().expr(code,bound,seen)
            mask,value=(self.constant(k,seen) for k in m.groups())
            need(mask>0,'Invalid source field mask')
            low=mask&-mask;bits=mask//low
            need(not bits&(bits+1) and 0<=value<=bits,'Unsupported non-contiguous/overflowed source field')
            return low*value
    return View(files)


def transport_source(view):
    # These are source landmarks, not proof that a device reached any of them.
    routes={
        'header':('mt7996_mcu_send_message',('msg_seq','mcu_txd->seq','*wait_seq','FW_SCATTER')),
        'radio_rx':('mt7996_mcu_rx_event',('mt76_mcu_rx_event(',)),
        'queue':('mt76_mcu_rx_event',('skb_queue_tail(','wake_up(')),
        'parse':('mt7996_mcu_parse_response',('seq != rxd->seq','-EAGAIN','-ETIMEDOUT')),
    }
    result={}
    for k,(func,needles) in routes.items():
        row=view.function(func);lines=row.code.splitlines()
        sites={n:[row.line+i for i,s in enumerate(lines) if n in s] for n in needles}
        need(all(sites.values()),'Unrecognized source landmark: '+k)
        result[k]=dict(row.ref(),lines=sites,source_sha256=view.hashes[row.file])
    return result


def historical_poll(radio):
    first, stop=0xff80,0xffac
    need(radio.sha256=='678a4f350a7349ee28ef3585812381d106f0c31104634d2739b21cad75279ecd' and
         stop in radio.calls('____mt76_poll_msec') and radio.word(stop)==0x94000000 and
         {r['pc'] for r in radio.literal_sites('mediatek/mt7996/mt7996_wa.bin')}=={'.text+0xff48'} and
         all(radio.word(pc)==w for pc,w in ((0xff60,0x9a801042),(0xff6c,0x52800023),(0xff74,0x97ffef3b),
             (0xff7c,0x35001440),(0xff80,0xb966e6a1),(0x103a8,0x52800063),(0x103ac,0x17fffefa),
             (0xffb0,0x36002e60),(0x10584,0x12800094))),'Changed September WA load or poll')
    result={}
    for chip,value in ((0x7996,7),(0x7993,3)):
        base,dev=0x15000000,0x2f000000
        u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
        u.mem_map(base,(len(radio.text)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC);u.mem_write(base,radio.text)
        u.mem_map(dev,0x8000,UC_PROT_READ);u.mem_write(dev+0x4000+0x26e4,(chip<<16).to_bytes(4,'little'))
        u.reg_write(a.UC_ARM64_REG_X19,dev);u.reg_write(a.UC_ARM64_REG_X21,dev+0x4000)
        u.emu_start(base+first,base+stop,count=40)
        actual=[u.reg_read(getattr(a,'UC_ARM64_REG_X'+str(i))) for i in range(6)]
        need(u.reg_read(a.UC_ARM64_REG_PC)==base+stop and actual==[dev,0xe00f0,7,value,1000,10],
             'Different September chip path')
        result[hex(chip)]=dict(register=actual[1],mask=actual[2],target=actual[3],timeout_ms=actual[4],tick_ms=actual[5],stop=stop)
    return dict(module=radio.sha256,cases=result,helper='____mt76_poll_msec',poll_executed=False)
