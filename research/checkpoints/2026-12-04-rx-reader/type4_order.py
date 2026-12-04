"""Validate the selected type-4 detour and source fences on the same ordinary station singleton."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ

from reader_build import HERE,SITE,ENTRY,get,published,sha,need
from reader_guest import Reader,r,FENCE

ALT=0x45400000;STATION=0x45300000;SEL=0x23;IDENT=7;LENGTH=80;HEAD=2047;SERIAL=0x415
META=(LENGTH<<3)|4;SLOT=ALT+16*HEAD


def validate(events,held=False):
    wanted=[] if held else [['fence'],['slot',4,4,IDENT],['slot',8,4,META],['fence'],['slot',0,4,4]]
    need(events==wanted,'Type-4 fence/payload/ownership order differs')


def trial(images,mode):
    d=Reader(*images);d.prepare(37,2,0);u=d.u
    u.mem_map(ALT,32768,r.RW);u.mem_map(STATION,65536,r.RW);target=STATION+8*(((SEL&7)<<10)|(SERIAL&1023))
    r.put(u,r.DATA+0x1fdc+4*(SEL>>3),STATION);r.put(u,r.DATA+0x2a78,0,1)
    r.put(u,r.DATA+0x1f3c,ALT);r.put(u,r.DATA+0x46e4,HEAD,2);r.put(u,SLOT,0xfe if mode=='available' else 3)
    r.put(u,d.rxd,(SERIAL<<16)|SEL);r.put(u,target,d.blocks[0]);r.put(u,target+4,1<<24|16)
    r.put(u,d.blocks[0]+4,(LENGTH<<16)|(1<<30));r.put(u,d.blocks[0]+12,1<<25);r.put(u,d.blocks[0]+16,IDENT,2)
    wait=r.rd(u,r.DATA+0x1f04)+0x110;count=wait+0x24;r.put(u,wait,0);r.put(u,count,0xfffffffe)
    pending=[];events=[];fences=[];polls=[];retries=[];actions=[]
    def boundary(vm,pc,z,_):
        if pending:
            a,size,v=pending.pop()
            need(r.rd(vm,a,size)==v,'Type-4 store did not retire')
            if SLOT<=a<SLOT+16:events.append(['slot',a-SLOT,size,v])
            if a==wait:
                retries.append(v)
                if v==3 and mode!='available':
                    need(not events and r.rd(vm,SLOT)==3 and not d.abi_inputs and not d.chip,'Premature transfer')
                    if mode=='held':actions.append('stop');vm.emu_stop();return
                    actions.append('fixture-offers-slot');r.put(vm,SLOT,0xfe)
        if z==4 and d.code[pc-r.CODE:pc-r.CODE+4]==FENCE.to_bytes(4,'little'):
            fences.append(pc);events.append(['fence'])
    def memory(vm,op,a,z,v,_):
        if op==UC_MEM_READ:
            if a==SLOT:polls.append(r.rd(vm,a,z))
        elif SLOT<=a<SLOT+16 or a==wait:
            need(not pending,'Multiple stores without a next instruction')
            pending.append((a,z,v&((1<<(8*z))-1)))
    hooks=[u.hook_add(UC_HOOK_CODE,boundary),u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory)]
    d.phase='indication';d.hart=0
    try:
        try:rc=d.call(SITE,count=100000)
        except ValueError as ex:
            pc=u.reg_read(r.PC);need(mode=='held' and actions==['stop'] and str(ex)==f'Incomplete indication at {pc:#x}',
                                      'Unexpected guest stop: '+str(ex));rc=None
    finally:
        for h in hooks:u.hook_del(h)
    held=mode=='held';validate(events,held)
    need(not pending and rc==(None if held else 0) and retries==([] if mode=='available' else [1,2,3]) and
         polls==({'available':[0xfe],'delayed':[3,3,3,0xfe],'held':[3,3,3]}[mode]) and
         r.rd(u,r.DATA+0x46e4,2)==(HEAD if held else 0) and r.rd(u,count)==(0xfffffffe if held else 0xffffffff)
         and not d.abi_inputs and not d.returned and not d.copies.launches,'Wrong alternate-slot ownership')
    if not held:
        if d.is_reader:need(len(fences)==2 and all(d.symbols['rxr_singleton']<=pc<d.body_end for pc in fences),'Wrong C fence sites')
        else:need(fences==[0x84054000,0x8405400c],'Selected publication island not exercised')
    return dict(mode=mode,rc=rc,events=events,fences=fences,owner_reads=polls,busy_updates=retries,
                cursor=r.rd(u,r.DATA+0x46e4,2),stimulus=actions,slot=bytes(u.mem_read(SLOT,16)).hex())


def run():
    with TemporaryDirectory(dir='/dev/shm') as td:imgs,proof=published(Path(td))
    need(proof==get(HERE/'READER_PAIR.json'),'Unexpected pair')
    rows=[]
    for mode in ('available','delayed','held'):
        trials=[trial(i,mode) for i in imgs]
        clean=lambda t:{k:v for k,v in t.items() if k!='fences'}
        need(clean(trials[0])==clean(trials[1])==clean(trials[2]),'Alternate route differs across firmware images')
        rows.append(dict(**clean(trials[0]),fence_pcs=[t['fences'] for t in trials]))
    return dict(pair=sha(HERE/'READER_PAIR.json'),trials=rows,physical=False,irq=False)


if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--write',action='store_true');args=a.parse_args()
    res=run();raw=json.dumps(res,sort_keys=True,indent=2)+'\n';p=HERE/'TYPE4.json'
    if args.write:p.write_text(raw)
    else:need(p.read_bytes()==raw.encode(),'Type-4 order replay differs')
    print('Matched retired type-4 payload/owner and both fences, including held and delayed controls')
