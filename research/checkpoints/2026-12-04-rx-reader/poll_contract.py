"""Execute the poller's real linked call and its return branch, stopping before either selected gate."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE

from reader_build import HERE,SITE,ENTRY,get,published,sha,need,digest
from reader_guest import Reader,r


CALL=0x8400cd8e;RETURN=0x8400cd92;OUTER=0x8400cd8a;RETRY=0x8400cd9e


def trial(images,mode):
    d=Reader(*images);d.prepare(511,2,0);u=d.u
    if mode=='phase-miss':r.put(u,d.rxd+4,1)
    elif mode=='zero-count':r.put(u,d.rxd+4,d.gen<<29)
    elif mode=='address-miss':r.put(u,d.adt+7,2,1)
    code=d.code;window=code[CALL-r.CODE:RETRY-r.CODE]
    need(window==bytes.fromhex('eff06fcf65dd93070971fd173ecef5ff'),'Changed selected poller call/backoff')
    need(code[0xcd82:0xcd8a]==bytes.fromhex('1304703e02c80969'),'Changed caller s0/s2 initialization')
    sp=r.TOP+0x4000-0x30;u.mem_write(sp-384,b'\xa5'*512);regs={2:sp,3:d.gp,8:999,9:r.DATA+0x46f0,18:0x2000}
    for i in range(1,32):u.reg_write(r.R[i],regs.get(i,0x51000000+i))
    timers=[];cross=[];exit_gate=[];pending=None
    def step(vm,pc,z,_):
        nonlocal pending
        if pending is not None:
            need(r.rd(vm,sp+0x1c)==pending,'Countdown store not retired');timers.append(pending);pending=None
        if pc in (CALL,SITE,RETURN):cross.append([pc,vm.reg_read(r.R[1]),vm.reg_read(r.R[10])])
        if pc in (OUTER,RETRY):
            exit_gate.append(pc);vm.emu_stop()
    def write(vm,op,a,n,v,_):
        nonlocal pending
        need(vm.reg_read(r.PC)==0x8400cd9a and n==4 and pending is None,'Unexpected caller-frame store')
        pending=v&0xffffffff
    d.phase='indication';d.hart=6
    before=[r.rd(u,r.DATA+x) for x in (0x46ec,0x46f0,0x6104)]
    a=u.hook_add(UC_HOOK_CODE,step);h=u.hook_add(UC_HOOK_MEM_WRITE,write,begin=sp+0x1c,end=sp+0x1f)
    try:u.emu_start(CALL,0,count=80000)
    finally:u.hook_del(a);u.hook_del(h)
    miss=mode=='phase-miss'
    need(pending is None and exit_gate==[RETRY if miss else OUTER] and timers==(list(range(9999,-1,-1)) if miss else [])
         and [(v[0],v[1]) for v in cross[1:]]==[(SITE,RETURN),(RETURN,RETURN)] and cross[-1][2]==int(miss)
         and u.reg_read(r.R[2])==sp and not d.copies.launches and
         before==[r.rd(u,r.DATA+x) for x in (0x46ec,0x46f0,0x6104)]==[0,0,0],
         'Wrong caller return, countdown or gate boundary')
    need(d.abi_inputs==([[7,1800,0,0,1,68,984],[13,1800,0,0,1,74,816]] if mode=='packet' else []),
         'Wrong decoder activity before returning to the poller')
    return dict(mode=mode,return_pc=RETURN,result=cross[-1][2],next_gate=exit_gate[0],countdown_stores=len(timers),
                first=timers[0] if timers else None,last=timers[-1] if timers else None,
                indication_index=r.rd(u,r.IND_IDX),generation=r.rd(u,r.IND_GEN,1),enqueue=d.abi_inputs,
                gate_cells_unchanged=before)


def run():
    with TemporaryDirectory(dir='/dev/shm') as t:images,proof=published(Path(t))
    need(proof==get(HERE/'READER_PAIR.json'),'Changed publication')
    rows=[]
    for mode in ('phase-miss','zero-count','address-miss','packet'):
        out=[trial(v,mode) for v in images];need(out[0]==out[1]==out[2],'Caller boundary differs');rows.append(out[0])
    return dict(pair=sha(HERE/'READER_PAIR.json'),worker_entry=0x8400cd1a,call=CALL,trials=rows,
                start='isolated real callsite with native poller live-ins; stops before either checked gate',
                cold_admission=False,physical=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');a=ap.parse_args()
    out=run();raw=json.dumps(out,indent=2,sort_keys=True)+'\n';p=HERE/'POLL.json'
    if a.write:p.write_text(raw)
    else:need(raw.encode()==p.read_bytes(),'Caller trace differs')
    print('Matched actual caller branch and 10,000-store backoff on all three images')
