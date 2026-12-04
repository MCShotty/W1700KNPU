"""Exercise selected production C with two real threads and deterministic kernel-service interleavings."""
from hashlib import sha256
import argparse
import json
from pathlib import Path
import re
import resource
import shutil
import subprocess
import tempfile
import build_core as b

NAMES={'npu.c':('mt76_npu_io_admit','mt76_npu_irq_fault_locked','mt76_npu_tx_kick','mt76_npu_irq_block_locked',
                'mt76_npu_disable_irqs'),'dma.c':('mt76_dma_kick_queue','mt76_dma_tx_queue_skb')}


def body(text,name):
    matches=list(re.finditer(r'^(?:static )?(?:int|void)\s+'+name+r'\([^;{}]*?\)\n\{.*?^\}',text,re.M|re.S))
    b.need(len(matches)==1,'Missing or ambiguous '+name)
    return matches[0][0]


def replace(text,old,new):
    b.need(text.count(old)==1,'Mutation not unique: '+old);return text.replace(old,new)


def run():
    with tempfile.TemporaryDirectory() as t:
        p=Path(t)
        for f in b.SOURCES:shutil.copyfile(b.M/f,p/f)
        for patch in (b.radio.retire.old.PATCH,b.radio.retire.PATCH,b.PATCH):b.apply(patch,p)
        source='\n\n'.join(body((p/f).read_text(),n) for f,names in NAMES.items() for n in names)+'\n'
        expected={1:'admitted-publisher-joined',2:'earlier-doorbell-ordered',3:'uncertain-write-held'}
        mutations=[
          ('no-irq-join','synchronize_irq(state->line[q]);','(void)state->line[q];',1),
          ('no-grace','synchronize_rcu();','(void)0;',1),
          ('unprotected-publisher','rcu_read_lock();\n\tret = __mt76_dma_tx_queue_skb','ret = __mt76_dma_tx_queue_skb',1),
          ('late-kick','if (!state->running || state->closing || state->error)','if (state->closing || state->error)',1),
          ('ignore-write-error','mt76_npu_irq_fault_locked(dev, npu, err);\nunlock:','(void)err;\nunlock:',3),
          ('doorbell-outside-lock','err = regmap_write','spin_unlock_irqrestore(&dev->mmio.irq_lock, flags);\n\t\terr = regmap_write',2)]
        count=0;rejected=[]
        for label,src,case in [('selected',source,0)]+[(n,replace(source,a,z),k) for n,a,z,k in mutations]:
            if label=='unprotected-publisher':
                src=replace(src,'sta);\n\trcu_read_unlock();','sta);')
            (p/'selected.inc').write_text(src)
            subprocess.run(['cc','-std=gnu11','-O2','-Wall','-Wextra','-Werror','-Wno-unused-function','-pthread',
                            '-I'+str(p),b.HERE/'join_model.c','-o',p/'join'],check=True,timeout=60)
            for mode in ([case] if case else [1,2,3]*8):
                def no_core():resource.setrlimit(resource.RLIMIT_CORE,(0,0))
                result=subprocess.run([p/'join',str(mode)],capture_output=True,text=True,timeout=6,preexec_fn=no_core)
                if case:
                    b.need(result.returncode<0 and 'Assertion' in result.stderr,'Mutation did not fail the intended check: '+label)
                    rejected.append(label)
                else:
                    b.need(result.returncode==0 and result.stdout.strip()==expected[mode],'Unexpected interleaving: '+result.stderr)
                    count+=1
    return dict(selected_functions=NAMES,source=sha256(source.encode()).hexdigest(),passed=count,
                outcomes=list(expected.values()),rejected_mutants=rejected,modeled_kernel_services=True,device_drain=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args()
    s=json.dumps(run(),sort_keys=True,indent=2)+'\n'
    if a.write:(b.HERE/'JOINS.json').write_text(s)
    else:print(s,end='')
