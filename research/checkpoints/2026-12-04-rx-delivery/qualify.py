"""Offline reproducible RX scheduler, C loader, slow caller, AArch64 radio and package checks."""
import argparse
import gc
import json
import os
from pathlib import Path
import tempfile
import candidate
from candidate import HERE, ROOT, digest, need, sha
import contract
import dispatch
import fit_inputs
import radio
import registers
import slow_rx
import staged_fifo


def pack(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()


def delivery(old,new,linux):
    rows=[];samples={};markers=[]
    for group in (0,1):
        for head in (37,511):
            for sc,kind,fill in [(s,'normal',f) for s in ('normal','early','busy','held') for f in (0,165)]+[('normal','naked',0)]:
                key=[group,head,sc,kind,fill];a=slow_rx.sample(*old,*key);b=slow_rx.sample(*new,*key)
                need(a==b,'Full RV state/slot/page differ: '+str(key))
                r,slot,page=b;copies=r['copy']['copies'];hist=r['history'];held=sc=='held';ret=r['source_id'] is not None
                modes=(['normal','down'] if kind=='normal' else ['naked']) if copies else ['empty']
                traces=[]
                for mode in modes:
                    left=linux.run(group,head,a[1],a[2],mode);right=linux.run(group,head,slot,page,mode)
                    need(left==right,'Host decode differs: '+str(key));traces.append(right)
                ev=hist[-1]['events'] if hist else r['events'];start=ev.index('writer') if 'writer' in ev else len(ev)
                row=dict(case=key,copies=copies,source_returns=int(ret),source_held_after_first=held or not hist[0]['consumed'],
                         source_returns_first=0 if held else int(hist[0]['source_id']==slow_rx.BUF_ID),ordered=ev[start:],
                         producer_writes=[v for _,rw,off,v in r['io'] if rw=='w'],early_blocked=held or r['early'] is not None,
                         status_register_accesses=sum(off in (0x30,0x34,0x38) for _,_,off,_ in r['io']),
                         modes=modes,host=traces,descriptor=r['descriptor'],page=r['page'],full_rv_trace=digest(pack(r)),
                         physical_irq=False,tx_token_returned=False,mac80211_accepted=False)
                contract.check(row);rows.append(row)
                if head==511 and fill==0 and kind=='normal':samples[str(group)+':'+sc]=r
                if sc=='normal' and fill==0 and kind=='normal':
                    alt=slow_rx.sample(*old,*key,marker=1)
                    need(alt==slow_rx.sample(*new,*key,marker=1) and alt[1]==slot and alt[2][:46]==page[:46] and
                         alt[2][46:96]!=page[46:96] and alt[2][96:]==page[96:],'Payload substitution did not isolate posted bytes')
                    good=linux.run(group,head,alt[1],alt[2],'normal',marker=1)
                    cleared=bytes([alt[1][0]&~1])+alt[1][1:]
                    empty=linux.run(group,head,cleared,alt[2],'empty',marker=1)
                    need(empty['events']==['mt76_npu_rx_poll','mt76_npu_io_admit','read-owner','mt76_npu_fill_rx_queue']
                         and good['status']==[1,2412,0,64],'Isolated owner control')
                    markers.append(dict(group=group,head=head,page=good['page'],reference_page=traces[0]['page'],
                                        ethernet=digest(alt[2][32:96]),reference_ethernet=digest(page[32:96]),
                                        owner_visible=good['descriptor'],owner_cleared=empty['descriptor'],control=empty['events'],
                                        frontier=good['frontier']))
                gc.collect()
    counts=contract.matrix(rows)
    # Keep repeated ordered traces once; every row retains its RX inputs, case, and exact trace hash.
    host={}
    for row in rows:
        ids=[]
        for t in row['host']:
            k=digest(pack(t));host[k]=t;ids.append(k)
        row['host']=ids
    return dict(implementations=2,cases=len(rows),linux_runs_per_image=sum(counts.values()),frontiers=counts,rows=rows,
                native=linux.identity,host=host,samples=samples,additional_paired_markers=markers,
                additional_linux_marker_controls=2*len(markers),physical=False,drain=False,device_ready=False)


def export(path,new,proof):
    root=Path('/run/user')/str(os.getuid())
    need(path.is_absolute() and path.parent==root and path.name.startswith('w1700k-rx-ring-') and
         root.resolve()==root and not path.exists() and not path.is_symlink(),'Export requires a fresh private RAM directory')
    import subprocess
    need(subprocess.check_output(['findmnt','-n','-T',root,'-o','FSTYPE'],text=True).strip()=='tmpfs','Not tmpfs')
    path.mkdir(mode=0o700)
    for n,raw in zip(('CODE.bin','DATA.bin'),new,strict=True):
        with (path/n).open('xb') as f:f.write(raw)
        need(sha(path/n)==proof['build'][n[:-4].lower()],'Export digest mismatch')
    with (path/'qualification.json').open('x') as f:
        json.dump(dict(experimental=True,installable_release=False,raw_pair=proof['build'],loader=proof['loader']),f,sort_keys=True,indent=2)
        f.write('\n')


def run(write=False,output=None):
    with tempfile.TemporaryDirectory(dir='/dev/shm') as folder:
        tmp=Path(folder);old,new,built=candidate.build(tmp);ref,prop,loader=candidate.publication(tmp,old,new)
        scheduler=dict(build=built,loader=loader,dispatch=dispatch.run(ref,prop))
        fixtures=radio.Build(tmp);air=delivery(ref,prop,fixtures);regs=registers.audit(old[0],new[0]);fit,space=fit_inputs.verify(tmp)
        parent_reset=candidate.get(candidate.i['PAIR']/'boot/rx-standard/result.json')
        owning=[w['hart'] for w in parent_reset['workers'] if '0x8400e3fc' in w['native_entry_sites_observed']]
        need(owning==[3],'Unbound staging worker hart')
        staged=[]
        for h in (37,511):
            for sc in ('first','retry','exhaust','no-budget','bad-shape','empty','wrong-hart'):
                result=staged_fifo.run(*ref,h,sc);need(result==staged_fifo.run(*prop,h,sc),'Staged FIFO differential mismatch')
                staged.append(result)
        evidence={'SCHEDULER':scheduler,'DELIVERY':air,'REGISTERS':regs,'FIT_INPUTS':fit,
                  'STAGED':dict(cases=staged,owner_hart=owning[0],native_calls=regs['stock_listing_direct_callers'],
                                start=staged_fifo.BLOCK,stop=staged_fifo.LOOP,mode='isolated FIFO iteration',physical_fifo=False)}
        for name,data in evidence.items():
            path=HERE/(name+'.json');raw=json.dumps(data,sort_keys=True,indent=2)+'\n'
            if write:path.write_text(raw)
            else:need(path.read_bytes()==raw.encode(),'Replay mismatch: '+name)
        if output:export(output,new,scheduler)
    return dict(cases=scheduler['dispatch']['cases'],abi=scheduler['dispatch']['extra_distinct_abi_cases'],paired_rv=air['cases'],
                per_image_live_linux=air['frontiers'],loader_cases=len(loader['rows']),space=space,
                proof={n:sha(HERE/(n+'.json')) for n in evidence},export_path=str(output) if output else None)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');ap.add_argument('--export',type=Path)
    args=ap.parse_args();print(json.dumps(run(args.write,args.export),sort_keys=True))
