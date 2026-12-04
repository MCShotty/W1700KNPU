"""Bind the selected setup transcript to a separate returned RV32 decoder run on modeled radio register addresses."""
import argparse
import json
from pathlib import Path
import sys
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ

from many_fifo import HERE,INGRESS,Many,r
from ingress_inputs import digest,get,need,selected,sha
import capture_owner as c

for role in ('01-live-owner','02-register-binding'):
    sys.path.insert(0,str(HERE/'workers'/role))
import owner_artifacts as owner
import register_binding as regs

LAYOUT=dict(bytes=80,op=[44,4],index=[48,4],value=[52,4],endian='little',
            source='2026-12-04-npu-hw-start/audit_hw.py: <20I words 11..13; full prior selected constructor and wire')


def completion(images,ports,head,n):
    d=Many(*images);d.prepare(head,n,1,ports=ports);u=d.u
    rows=[];pending=[];loads=set(regs.R);stores=set(regs.S)
    def retire(vm,pc,width,_):
        if pending:
            row=pending.pop()
            need(pc!=row[1] and r.rd(vm,row[2],row[3])==row[4],'Store has not retired at next instruction')
            rows.append(row)
    def access(vm,op,a,z,v,_):
        pc=vm.reg_read(r.PC)
        if op==UC_MEM_READ and pc in loads:rows.append(['r',pc,a,z,r.rd(vm,a,z)])
        elif op!=UC_MEM_READ and pc in stores:
            need(not pending,'Overlapping pending stores')
            pending.append(['s',pc,a,z,v&((1<<(z*8))-1)])
    hooks=[u.hook_add(UC_HOOK_CODE,retire),u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,access)]
    d.phase='indication';d.hart=0
    try:rc=d.call(r.PRODUCE)
    finally:
        for hook in hooks:u.hook_del(hook)
    need(not pending and rc==0 and len(d.in_calls)==n and [x[1] for x in d.chip]==list(ports) and
         not d.io and not d.copies.launches and not d.returned,'Wrong decoder/port boundary')
    return dict(entry=r.PRODUCE,rc=rc,returned=True,physical=False,space='bus',events=rows)


def run(run_dir=None):
    ref=owner.Reference.read(c.BASE,c.JOINT/'JOINT.json',c.cohort7.pin)
    result=get(INGRESS/'OWNER.json')
    if run_dir is not None:
        proof=owner.full(run_dir,ref,points=True)
        need(proof['status']=='FULL_RECEIPT' and proof['after_339']==result['after_339'] and
             result['matched_replies']==proof['through'],'Wrong full receipt')
    wire_path=c.BASE/'proof/trial-01/wire.json';wire=wire_path.read_bytes()
    setup=regs.check_setup(wire,result,LAYOUT);s=result['after_339'];ports=(s['indication_ack'],s['indication_regs']+8)
    need(ports==(0x2000a050,0x2000a048),'Wrong selected radio BAR binding')
    images=selected()
    trials=[]
    for head,n in ((37,2),(511,7)):
        cap=completion(images,ports,head,n)
        check=regs.check_completion(cap)
        need(check['observed_ack_pointer']==ports[0] and check['observed_ind_register_base']==ports[1]-8,
             'Native projections did not bind both ports')
        trials.append(dict(head=head,fragments=n,capture=cap,retired=check['retired']))
    return dict(layout=LAYOUT,setup=setup,wire_sha256=digest(wire),owner_sha256=sha(INGRESS/'OWNER.json'),
                code=digest(images[0]),published_data=digest(images[1]),trials=trials,
                epochs='selected common setup; isolated decoder with synthetic indications on measured port addresses',
                physical=False,electrical_irq_observed=False,drain=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--capture',type=Path);ap.add_argument('--write',action='store_true');args=ap.parse_args()
    result=run(args.capture);raw=json.dumps(result,indent=2,sort_keys=True)+'\n';p=HERE/'BINDINGS.json'
    if args.write:p.write_text(raw)
    else:need(p.read_bytes()==raw.encode(),'Register binding replay differs')
    print('Decoded both radio register stores in',len(result['trials']),'returned RV32 calls')
