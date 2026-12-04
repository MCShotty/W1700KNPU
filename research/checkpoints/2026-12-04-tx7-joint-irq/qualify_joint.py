"""Verify the complete TX7 cold owner and account separately for each passing or failed packet trial."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys
import tempfile

HERE=Path(__file__).resolve().parent;i=runpy.run_path(str(HERE/'inputs.py'));sys.path.insert(0,str(i['R6']))
import r6_cohort as six
from qualify_current import startup,verify_status
from hold_contract import validate,second_status
import bundle_contract
import joint_contract as contract
need,get,sha,ROOT,AREA=i['need'],i['get'],i['sha'],i['ROOT'],i['AREA']


def cohort(base,rows,ident):
    import cohort7
    proof=base/'proof';sel=get(proof/'selected-cohort.json');p=sel['selected_inputs']
    need({k:p[k] for k in ident}==ident and p['raw_reset'] is True and not p['prefix_injected'] and not p['post_load_elf_injected'],
         'Wrong loader-published pair or post-load overlay')
    prev=AREA/'hold-a/proof';old=get(i['R6']/'PENDING.json')
    need(sha(prev/'result.json')==sel['parent']==old['constructor'] and sha(proof/'result.json')==sel['constructor'] and
         len(rows)==339 and rows==get(prev/'trial-01/wire.json') and rows[:301]==get(proof/'wire.json')==get(prev/'wire.json'),
         'Changed native constructor/38 hardware messages')
    # Compare the full constructor; the expected pair/lock changes are explicit.
    cur=get(proof/'result.json');before=get(prev/'result.json');old_lock=before.pop('lock');old_manifest=before.pop('manifest')
    need((cur.pop('lock'),cur.pop('manifest'))==(ident['lock'],ident['pair']) and old_lock==ident['predecessor'] and
         old_manifest==get(i['FW']/'PAIR.json')['parent']!=ident['pair'] and
         len(cur['queues'])==len(before['queues'])==len(sel['returns'])==4,'Unmatched selection')
    for a,b,r in zip(before['queues'],cur['queues'],sel['returns'],strict=True):
        need((a.pop('ret'),b.pop('ret'),a['name'])==(r['parent'],r['current'],r['queue']) and r['parent']==r['current'] and
             r['origin'][0]=='mt7996_dma_rro_init' and r['origin'][2]=='c0003fd6','Unaccounted return address')
    need(cur==before,'Unexpected constructor drift')
    funcs=p['core_functions']
    with tempfile.TemporaryDirectory() as t:
        elfs,svc,_=six.c._dma.make(Path(t),cohort7.modules(True))
        with elfs[0].open('rb') as fd:
            e=six.c.l.ELFFile(fd);sy=e.get_section_by_name('.symtab')
            expected={'mt76_npu_tx_kick','mt76_dma_kick_queue','mt76_npu_disable_irqs','mt76_npu_irq_handler',
                      'mt76_dma_tx_queue_skb','mt76_txq_send_burst','mt76_npu_rx_poll'}
            need(set(funcs)==expected and all(p['mutex_services'][n]==svc[n] for n in ('mutex_lock','mutex_unlock')),'Wrong linked owner')
            for n,v in funcs.items():
                f,=sy.get_symbol_by_name(n);s=e.get_section(f['st_shndx']);off=f['st_value']-s['sh_addr'];body=s.data()[off:off+f['st_size']]
                need(v==dict(entry=f['st_value'],bytes=len(body),sha256=sha256(body).hexdigest()),'Unmatched linked '+n)
    need(p['registrations']==[[70+k,funcs['mt76_npu_irq_handler']['entry'],six.c.MT+13416+(19+k)*128] for k in range(2)],
         'Wrong native IRQ registrations')
    return dict(selected=p,constructor=sel['constructor'],predecessor_constructor=sel['parent'],prefix=sel['wire'],
                prefix_messages=301,setup_messages=38,normalized_fields=['lock','manifest'],equal_queue_returns=4)


def run(label):
    ident=i['identity']();base=AREA/label;prev=get(i['R6']/'PENDING.json')
    result,t,inputs,ref,rows=startup(label,series='r7',lock=ident['lock'],radio=ident['radio'],parent=ident['predecessor'],
        radio_file='radio-hold-b/mt7996e.ko',label_pattern=r'joint7-[a-z]+',expected_selection=ident)
    pins=get(base/'inputs.json');bundle=bundle_contract.verify(pins,ROOT,i['RAW'],i['LOGICAL'],i['PUB'],get(i['FW']/'PAIR.json'))
    need(pins[str(i['CORE'].relative_to(ROOT))]==ident['core'] and pins[str((i['PAIR']/'publication/result.json').relative_to(ROOT))]==ident['loader']
         and result['wire']==prev['wire'] and result['tail']==prev['tail'],'Different loader receipt, core, or RV command tail')
    boot=cohort(base,rows,ident);registrations=boot['selected']['registrations'];smoke=get(HERE/'SMOKE.json')
    need(smoke['core']==ident['core'] and len(smoke['cases'])==2 and not any(v['physical'] or v['full_boot'] for v in smoke['cases']),
         'Changed smoke cohort')
    parent=get(t/'refill/status.json')['parent'];modes=list(contract.MODES);attempts=[];cases={};revision=1;previous_failed=False
    driver=(inputs/'packet_lane.py').read_bytes();template=driver.count(b'REVISION = 1\n');need(template==1,'Wrong trial driver')
    pre_ref=AREA/'hold-a/proof/trial-01';first_ok=next(a['attempt'] for a in prev['attempts'] if not a['status'])
    previous=pre_ref/f'packet-{first_ok:02d}';pre=get(previous/'status-wire.json');post=get(previous/'post-wire.json')
    need(pre[:-1]==rows and post[:-1]==pre,'Changed predecessor transaction boundary')
    for n,case in enumerate(sorted(t.glob('packet-[0-9][0-9]')),1):
        state=get(case/'status.json');mode=get(case/'mode.json');need(bool(modes),'Unexpected additional attempt')
        if previous_failed:revision=n
        source=inputs/('packet_lane.py' if revision==1 else f'packet-{revision:02d}.py')
        need(case.name==f'packet-{n:02d}' and mode==dict(mode=modes[0],attempt=n) and state['parent_unchanged'] and
             state['parent']==parent and state['source']==sha(source) and (revision==1 or get(source.with_suffix('.json'))==sha(source)) and
             source.read_bytes()==driver.replace(b'REVISION = 1\n',f'REVISION = {revision}\n'.encode()),'Unpinned retry or different COW owner')
        frozen=inputs/f'packet-suite-{revision:02d}';files=get(frozen.with_suffix('.json'))
        contract.suite(files,[{k:sha(HERE/k) for k in ('probe.py','irq_window.py','burst.py')}])
        need(all(sha(frozen/k)==v for k,v in files.items()) and
             get(case/'suite.json')==dict(revision=revision,files=files),'Mutable or mismatched probe suite')
        md=modes[0];attempts.append(dict(attempt=n,mode=md,status=state['status'],revision=revision,files=files))
        previous_failed=state['status']!=0
        if previous_failed:continue
        packet=get(case/'packet.json');h=get(case/'hold.json');j=get(case/'joint.json')
        need(packet==ref['packet']==prev['packet'] and get(case/'pending-stop.json')==ref['stop_pending']==prev['pending_stop'] and
             get(case/'status-wire.json')==pre and get(case/'post-wire.json')==post and
             get(case/'current-status.json')==verify_status(rows,pre)==prev['first_status'],'Unmatched packet or status transaction')
        contract.hold_mode(md,h,prev['modes']['forced'],packet,validate);contract.joint(md,j,smoke,registrations)
        if md=='first':
            split=get(case/'burst.json')
            need(all(get(case/('burst-'+k)/'result.json')==split[k] for k in ('active','stopped')),'Uncorrelated split children')
            contract.burst(split,packet,j['joins'])
        cases[md]=dict(hold=h,joint=j,first_status=340,second_status=second_status(pre[-1],post[-1]));modes.pop(0)
    need(not modes and not previous_failed and set(cases)==set(contract.MODES),'Missing successful packet schedule')
    return dict(**result,boot=boot,bundle=bundle,parent_fingerprint=parent,attempts=attempts,modes=cases,
                first_doorbell=split,packet=packet,packet_retired=False,device_irq=False,current_radio_ready=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('label');ap.add_argument('--write',action='store_true');a=ap.parse_args()
    text=json.dumps(run(a.label),sort_keys=True,indent=2)+'\n'
    if a.write:(HERE/'JOINT.json').write_text(text)
    else:print(text,end='')
