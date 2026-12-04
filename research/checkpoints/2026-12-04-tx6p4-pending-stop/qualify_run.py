"""Audit every independent shutdown branch of the reset-born r6 cohort."""
import argparse
import json
from r6_cohort import AREA,HERE,LOCK,PRE,R6,r5
from qualify_current import get,sha,startup,verify_status
from hold_contract import MODES,need,second_status,validate


def run(label):
    result,t,inputs,ref,rows=startup(label,series='r6',lock=LOCK,radio=R6,parent=r5.LOCK,radio_file='radio-hold-b/mt7996e.ko')
    prev=get(PRE/'CURRENT.json');prior=AREA/'current-a/proof/trial-01'
    need(result['wire']==prev['wire'] and result['tail']==prev['tail'] and
         get(t.parent/'selected-cohort.json')['parent']==prev['constructor'],'Wrong cold-start comparison')
    before=get(prior/f"packet-{prev['packet_branch']:02d}/status-wire.json")
    expected=['forced','l1','busy','irq'];modes={};attempts=[];source=inputs/'packet_lane.py';failed=False
    parent=get(t/'refill/status.json')['parent']
    for n,case in enumerate(sorted(t.glob('packet-[0-9][0-9]')),1):
        state=get(case/'status.json');md=get(case/'mode.json');mode=md['mode']
        if failed:
            source=inputs/f'packet-{n:02d}.py';need(get(source.with_suffix('.json'))==sha(source),'Unpinned retry')
        need(n==int(case.name.split('-')[1])==md['attempt'] and expected and expected[0]==mode and
             state['source']==sha(source) and state['parent']==parent and state['parent_unchanged'],'Different COW owner or source')
        failed=state['status']!=0;attempts.append(dict(attempt=n,mode=mode,status=state['status'],source=state['source']))
        if failed:continue
        packet=get(case/'packet.json');stop=get(case/'pending-stop.json');pre=get(case/'status-wire.json');post=get(case/'post-wire.json')
        need(packet==ref['packet'] and stop==ref['stop_pending'] and pre==before and post[:-1]==pre and len(post)==341,
             'Different packet, STOP or message prefix')
        v2=verify_status(rows,pre);need(get(case/'current-status.json')==v2==prev['status'],'Wrong initial STATUS')
        h=get(case/'hold.json');validate(mode,h,packet);modes[mode]=dict(**h,status=second_status(pre[-1],post[-1]))
        expected.pop(0)
    need(not expected and set(modes)==set(MODES),'An independent mode never succeeded')
    return dict(**result,compared_tx6p3=prev['source_lock'],parent_fingerprint=parent,packet=packet,pending_stop=stop,
                first_status=v2,attempts=attempts,modes=modes,physical_tx=False,current_radio_ready=False)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('label');p.add_argument('--write',action='store_true');a=p.parse_args()
    s=json.dumps(run(a.label),sort_keys=True,indent=2)+'\n'
    if a.write:(HERE/'PENDING.json').write_text(s)
    else:print(s,end='')
