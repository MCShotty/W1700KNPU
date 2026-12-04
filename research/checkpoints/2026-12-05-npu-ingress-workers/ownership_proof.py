"""Cross-check the newly measured mailbox loads with independent frame, owner and engine verifiers."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent;NEW=HERE.with_name('2026-12-05-npu-rx-startup-integration')
sys.path.insert(0,str(NEW));import stop_owner as so
from startup_pair import ROOT,sha,get,need
for p in (HERE/'workers/10-mailbox-alias',HERE/'workers/11-engine-ownership',NEW/'workers/05-stop-transaction'):
    sys.path.insert(0,str(p))
import mailbox_alias as alias
import verify_ownership as graph
import stop_event as control


def run():
    source=get(NEW/'STOP_OWNER.json');p=so.owner.BASE/'proof/trial-01/wire.json';wire=p.read_bytes();g=so.COLD/'GATE_OWNER.json'
    s=source['traces']['9'];raw_interval=[*s['packet_words'],*s['other_bus_accesses']]
    cap=dict(source['rows'][8],plan=s['plan'],irq=s['irq'],trace=dict(entries=s['entries'],other_bus_accesses=raw_interval))
    a=alias.verify_selected(wire,cap)
    need(len(s['packet_words'])==44 and not s['other_bus_accesses'] and a['function']==0 and a['packet_bytes']==80 and
         not a['authorizes_reclaim_or_restart'],'Unbound STOP alias')
    rejected=[]
    for tag in ('wrong-physical-base','wrong-destination','unknown-bus-load','missing-retired-register','wrong-flags'):
        changed=deepcopy(cap)
        if tag=='wrong-physical-base':changed['plan']['request_base']+=4
        elif tag=='wrong-destination':next(e for e in changed['trace']['entries'] if e['event']=='npu_control_v2_dispatch_gate')['a3']+=4
        elif tag=='unknown-bus-load':changed['trace']['other_bus_accesses'].append(dict(pc=0x8404098a,address=0x1fb5080c,width=4,op='read'))
        elif tag=='missing-retired-register':changed['irq']['input_reads'].pop()
        else:changed['reply_flags']=1
        try:alias.verify_selected(wire,changed)
        except alias.AliasError:rejected.append(tag)
        else:raise ValueError('Bad measurement accepted: '+tag)
    ctl=control.check_selected(wire,g.read_bytes());gr=graph.verify(graph.load_graph(),graph.read_receipts(ROOT))
    need(not ctl['physical_drain_verified'] and not ctl['reclaim_or_restart_authorized'] and
         not gr['platform_retirement_proven'] and not gr['reclaimable_proven'],'A software observation was upgraded to hardware proof')
    return dict(stop_prefix=sha(NEW/'STOP_OWNER.json'),full_owner=sha(g),mailbox=a,mutations=rejected,
                control_checks=ctl['control_checks'],lineage=ctl['lineage_checks'],coverage=ctl['coverage'],ownership_graph=gr,
                scope='Same-owner mailbox/STOP capture and separately pinned host, PPE and radio observations. No independent engine drain was seen.')


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();r=run();s=json.dumps(r,sort_keys=True,indent=2)+'\n'
    out=HERE/'OWNERS.json'
    if a.write:out.write_text(s)
    else:need(out.read_bytes()==s.encode(),'Different measured ownership projection')
    print('Actual STOP alias, full owner and independent engine attribution checked with five refused mutations')
