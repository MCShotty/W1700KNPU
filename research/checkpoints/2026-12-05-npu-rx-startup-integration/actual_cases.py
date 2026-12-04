"""Exercise direct-worker programs on the exact loader publications and their retained predecessor evidence."""
import argparse
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from startup_pair import HERE,W19,COLD,LEAVES,ROOT,CACHE,views,get,sha,digest,need

def role(n):
    q,=(HERE/'workers').glob(n+'-*');sys.path.insert(0,str(q));return q


def rx():
    role('12');import rx_cpu as v
    p=get(HERE/'PAIR.json');m=p['build'];known=views();r=p['loader']['rows']['candidate']
    call,=[z for z in m['calls'] if z['symbol']=='w19_rx_setup_9fc8']
    conf=dict(schema='rx-startup-local/v1',w18_export='w18',startup_view='startup',rx_call_pc=call['jalr'],
              startup=dict(parent_code=m['parent_code'],parent_data=m['parent_data'],code=m['code'],raw_data=m['raw_data'],
                           copied=r['copied'],runtime_data=r['runtime_data'],rx=m['symbols']['w19_rx_setup_9fc8']),include_reset_tapes=False)
    with TemporaryDirectory(dir='/dev/shm') as td:
        h=Path(td)
        for labels,key in [('w18/selected','selected'),('w18/leaves','prior'),('startup','startup')]:
            d=h/labels;d.mkdir(parents=True)
            for field,b in zip(('CODE','DATA'),known[key],strict=True):(d/field).write_bytes(b)
        cfg=h/'config.json';cfg.write_text(json.dumps(conf))
        pair=v.load_pair(cfg,LEAVES);result=v.run_pair(pair,old_code=h/'w18/selected/CODE')
    need(not result['physical'] and not result['release'] and all(x['ordered_effects_match'] and x['exact_synthetic_descriptors_and_guards'] for x in result['cases'].values()),
         'Missing RX branch equivalence')
    return dict(pair=sha(HERE/'PAIR.json'),w19=sha(W19/'RX_SETUP.json'),case_count=len(result['cases']),
                cases={k:dict(archived=len(x['s5_matches'])>0,inputs=x['inputs'],parent=x['replay']['w18'],source=x['replay']['startup'],
                              same_order=x['ordered_effects_match'],guards=x['exact_synthetic_descriptors_and_guards']) for k,x in result['cases'].items()},
                physical=False,release=False,scope='Isolated initialized RX caller with modeled helper replies. Normal cold reset is in BOOT.json.')


def aux():
    role('09');import aux_replay as v
    spec=importlib.util.spec_from_file_location('_prior_w19_qa',W19/'qualify.py');q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q)
    ref=get(W19/'QUALIFIED.json')['11-aux-event-handler']['rv32'];path='/work/workers/11-aux-event-handler/'
    with TemporaryDirectory(dir='/dev/shm') as td:
        tmp=Path(td);flags=['-std=c11','-Wall','-Wextra','-Werror','-I/work','-I'+path]
        q.sandbox(tmp,['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-ffreestanding','-fno-builtin','-fno-stack-protector',
                       '-fno-pic','-msmall-data-limit=0','-mno-relax','-Os',*flags,'-c',path+'routine.c','-o','/out/module.o'])
        obj=(tmp/'module.o').read_bytes();need(digest(obj)==ref,'Not the qualified auxiliary source object')
        linker=ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld';need(linker.is_file(),'Missing trusted ELF linker')
        pairs=views();rows=get(HERE/'PAIR.json')['loader']['rows'];result={}
        for name,refname in [('selected','parent'),('startup','candidate')]:
            res=v.compare(pairs[name][0],obj,worker_pins=[ref],code_pins=[rows[refname]['copied']],linker=linker)
            result[name]={k:res[k] for k in ('code_sha256','linked_elf_sha256','irq_synthesized','external_irq_delivery_tested')}
            result[name]['cases']=[dict(case=x['case'],a0=x['a0'],counters=x['counters'],status_stores=x['status_stores'],
                events=len(x['ordered_events']),event_digest=digest(json.dumps(x['ordered_events'],separators=(',',':')).encode())) for x in res['cases']]
    need(result['selected']['cases']==result['startup']['cases'],'Changed ordinary auxiliary service')
    return dict(pair=sha(HERE/'PAIR.json'),worker_object=ref,results=result,physical=False,hardware_irq=False)


def host():
    role('06');import host_ingress as h
    files=[ROOT/f for f in h.PATHS];out=h.audit(*(get(f) for f in files))
    return dict(files={f.name:sha(f) for f in files},audit=out,
                actual_early_stop=sha(HERE/'STOP_OWNER.json'),hardware=False,
                scope='Host receipt projection; preserve the distinct CPU ownership, pending TX and early STOP execution windows.')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('case',choices=('rx','aux','host'));p.add_argument('--write',action='store_true');a=p.parse_args()
    r={'rx':rx,'aux':aux,'host':host}[a.case]();s=json.dumps(r,sort_keys=True,indent=2)+'\n';dst=HERE/('ACTUAL_'+a.case.upper()+'.json')
    if a.write:dst.write_text(s)
    else:need(dst.read_bytes()==s.encode(),'Different actual cohort result')
    print(a.case,'qualified')
