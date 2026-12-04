"""Execute the selected chip-specific after-load poll argument block without executing a radio poll or response."""
from hashlib import sha256
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_MEM_READ,UC_HOOK_CODE,UC_PROT_READ,UC_PROT_EXEC
from unicorn import arm64_const as a
from cold_build import need

MOD='257f54d17723c75dd3508550e838f73b12e5459d9c5ef446a8fb0e693b2e525d'
BLOCK=0x12d24;SPLIT=0x12f2c;COMMON=0x12f30;CALL=0x12f48;DEV=0x26000000;CODE=0x14000000


def run(raw,obj):
    need(sha256(raw).hexdigest()==MOD and obj.site(CALL)['symbol']=='mt7996_mcu_init_firmware' and
         CALL in obj.calls('____mt76_poll_msec') and obj.word(CALL)>>26==0x25,'Not the selected r7 polling code')
    wa='mediatek/mt7996/mt7996_wa.bin'
    need([s['pc'] for s in obj.literal_sites(wa)]==['.text+0x131b4'] and
         obj.site(0xe180)['symbol']=='__mt7996_load_ram' and
         all(obj.word(pc)==word for pc,word in ((0x131b4,0x90000002),(0x131bc,0x91000042),
             (0x131cc,0x9a801042),(0x131d0,0x17fffece),(0x12d10,0x52800023),(0x12d18,0x97ffed1a),
             (0x12d1c,0x2a0003f4),(0x12d20,0x35000b80),(0x12f4c,0x360020a0))),
         'Changed generic WA choice, loader, success fallthrough or post-poll failure branch')
    hi,lo=(obj.rel[pc] for pc in (0x131b4,0x131bc))
    need((hi[0],lo[0])==(275,277) and all(r[1]['st_shndx']==hi[1]['st_shndx'] and
         r[1]['st_value']+r[2]==hi[1]['st_value']+hi[2] for r in (hi,lo)),'WA relocations do not pair')
    result={}
    for part,target in ((0x7996,7),(0x7993,3)):
        u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);u.mem_map(CODE,(len(obj.text)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC)
        u.mem_write(CODE,obj.text);u.mem_map(DEV,0x8000,UC_PROT_READ);ident=DEV+0x4000+0x275c
        u.mem_write(ident,(part<<16).to_bytes(4,'little'))
        u.reg_write(a.UC_ARM64_REG_X19,DEV);u.reg_write(a.UC_ARM64_REG_X21,DEV+0x4000)
        reads=[];pcs=[]
        def read(_,op,addr,n,val,data):reads.append([addr,n])
        u.hook_add(UC_HOOK_MEM_READ,read)
        u.hook_add(UC_HOOK_CODE,lambda vm,p,n,c:pcs.append(p-CODE))
        u.emu_start(CODE+BLOCK,CODE+CALL,count=50)
        regs=[u.reg_read(getattr(a,'UC_ARM64_REG_X'+str(i))) for i in range(6)]
        need(u.reg_read(a.UC_ARM64_REG_PC)==CODE+CALL and regs==[DEV,0xe00f0,7,target,1000,10] and reads==[[ident,4]] and
             pcs[:4]==[BLOCK,BLOCK+4,BLOCK+8,BLOCK+12] and pcs[-6:]==list(range(COMMON,CALL,4)) and
             (SPLIT in pcs)==(part==0x7993) and (BLOCK+16 in pcs)==(part==0x7996),'Unrecognized selected chip arm')
        result[hex(part)]=dict(target=target,register=regs[1],mask=regs[2],timeout_ms=regs[4],tick_ms=regs[5],
                               pcs=pcs,stop=CALL,reads=reads,helper='____mt76_poll_msec')
    return dict(module=MOD,site=obj.site(CALL),cases=result,
                static_input=dict(generic_wa_literal=wa,select=0x131cc,to_loader=0x131d0,wa_type=1,loader_call=0x12d18,
                                  callee=0xe180,on_zero_fallthrough=BLOCK,post_poll_failure_test=0x12f4c),
                scope='isolated chip check before shared poll; no prior load return, MCU reply or radio state simulated')


if __name__=='__main__':
    import argparse,json
    from radio_start import HERE,owner,v
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    (p,d),=[(p,d) for p,d,*_ in owner.cohort7.modules(True) if p.name=='mt7996e.ko']
    raw=p.read_bytes();obs=run(raw,v.Code(raw,d));report=json.dumps(obs,indent=2,sort_keys=True)+'\n';dst=HERE/'RADIO_POLL.json'
    if args.write:dst.write_text(report)
    else:need(dst.read_bytes()==report.encode(),'Different radio poll argument path')
    print('Both selected chip-specific argument paths stopped at .text+0x12f48')
