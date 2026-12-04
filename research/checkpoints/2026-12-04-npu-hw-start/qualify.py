"""Validate fresh local executions and emit only non-device-specific evidence."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess

from audit_hw import CONSTRUCTOR,NAMES,audit,check

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
AREA=ROOT/'.local/maintenance-disk-20261204/npu-hw-start'
LOCK='644bab4d1a756a99484ce1842a1834a3f3379b8bf78e6814400061e758c3c1ee'
RESULT='eb9b181578dcb91e9bf5f701135079a48fb8876c0985ea1e658708c3015d5437'
JOURNAL='4de3747c2dfafdea6efd095ff27c90e520993f7d5846baf9d1929ee3076aaf63'


def sha(path):return sha256(path.read_bytes()).hexdigest()
def get(path):return json.loads(path.read_bytes())


def child(path):
    s=get(path/'status.json')
    check(s['status']==0 and s['parent_unchanged'],'Incomplete forked probe')


def supervisor(run):
    check(re.fullmatch('[a-z][a-z0-9-]{0,16}',run),'Invalid service label')
    names=('ActiveState','Result','RuntimeMaxUSec','ExecMainCode','ExecMainStatus','MemoryPeak','MemorySwapPeak')
    raw=subprocess.check_output(['systemctl','--user','show','w1700k-tx4-joint-hw-'+run+'.service',
                                 *['--property='+n for n in names]],text=True)
    fields=dict(line.split('=',1) for line in raw.splitlines())
    check(set(fields)==set(names) and fields['ActiveState'] in ('failed','inactive'),'Not a terminal service')
    target=AREA/run/'supervisor.json';summary=json.dumps(fields,sort_keys=True)+'\n'
    if target.exists():check(target.read_text()==summary,'Terminal service evidence changed')
    else:
        with target.open('x') as fd:fd.write(summary)


def qualify(run,number):
    base=AREA/run
    check(base.resolve().parent==AREA and 1<=number<=12,'Invalid local proof')
    p=base/'proof';t=p/f'trial-{number:02d}';sub=base/'trials'/f'{number:02d}'
    manifest=get(base/'inputs.json');prev=AREA.parent/'rro-constructor/full-d/inputs'
    for pin in set(manifest.values()):
        src=base/'inputs'/pin
        check(len(pin)==64 and sha(src if src.is_file() else prev/pin)==pin,'Changed frozen run inputs')
    frozen=get(sub.with_suffix('.json'))
    for name,pin in {**frozen,**get(sub/'profile.json')['extra']}.items():check(sha(sub/name)==pin,'Changed trial inputs')
    check(manifest.get('firmware/source-lock.json')==LOCK and get(p/'result.json')['lock']==LOCK and
          sha(p/'wire.json')==CONSTRUCTOR and sha(p/'result.json')==RESULT,
          'Changed build or constructor')
    live=get(p/'live.json')
    check(live['journal']==JOURNAL and live['copy_on_write'] and live['single_thread'],'Wrong live fork parent')
    exact=AREA/'start-a/proof/trial-03';child(exact)
    phy=get(exact/'phy-entry.json')
    check(phy['owned'] and not phy['tx_queue'] and phy['no_radio_reply'],'Original PHY owner did not stop before EEPROM')
    q=get(t/'queues.json');tx0,tx1=q['tx0'],q['tx1']
    check(q['queues']==21 and q['pages']==2698 and q['band2_aliases_tx1'] and q['wire']==301 and
          [v['rc'] for v in q['calls']]==[0,0] and tx0['q']!=tx1['q'] and
          [(v['n'],v['stride'],v['bar'],v['rc']) for v in (tx0,tx1)]==
          [(1024,208,0xd8450,0),(512,208,0xd4420,0)],'Wrong retained TX owners')
    rows=get(t/'wire.json');wire=audit(rows,False)
    for ref,n in [('start-a/proof/trial-04',307),('start-b/proof/trial-01',332)]:
        old=get(AREA/ref/'wire.json');check(len(old)==n and rows[:n]==old,'Prior native prefix differs')
    scopes=get(t/'callback-scopes.json')
    check(len(scopes)==wire['messages'] and all(x['callback_entries']==[x['entry']] and
          x['gates']==[0x84100004] for x in scopes),'Missing registered callback')
    samples={16:9,21:65545,26:8213,18:9,23:131081,28:8213}
    for v in (x for x in scopes if x['command'][1]==21):
        count=samples[v['command'][0]]
        check(sorted((r[0],r[2]) for r in v['csr'] if r[1]==0)==
              [(a,count) for a in (0x1fc08030,0x1fc08034,0x1fc48030,0x1fc48034)],'Wrong TX buffer register sampling')
    counters=get(t/'txdone-progress.json')
    check(counters and all(x['owner'][:4] in ([0x31445443,1,0,1],[0x31445443,1,0,0]) for x in counters)
          and all(0<=x['owner'][6]<=x['owner'][5]<=x['owner'][4]<=25606 and
                  0<=x['owner'][9]<=x['owner'][8]<=x['owner'][7]<=512 for x in counters)
          and all(a['owner'][6]<=b['owner'][6] for a,b in zip(counters,counters[1:])),'TXDONE owner progression failed')
    build=get(sub/'layout.json')
    check(build['original_sections']==5 and build['original_relocations']==263 and
          build['object_sha256']==sha(sub/'radio.o')=='27c59a7956aeb2665e27ed93948a46c64f7acb2c35f41cd60e4cc038156364a9','Changed radio queue build')
    rebuild={n:sha(AREA/'build'/n) for n in ('radio.o','layout.json','packet.o','packet.elf','kernel.elf','packet-layout.json')}
    check(all(sha(AREA/'build-check'/n)==pin for n,pin in rebuild.items()),'Independent fixture build differs')
    ret=dict(source_lock=LOCK,run=run,trial=number,manifest=sha(base/'inputs.json'),trial_inputs=frozen,
             trial_extra=get(sub/'profile.json')['extra'],selected_radio=build['selected'],radio_queue_object=build['object_sha256'],
             original_phy_stops_before_eeprom=True,band2_uses_tx1=True,queues=21,coherent_pages=2698,
             tx_rings=[{k:v[k] for k in ('name','n','stride','bar')} for v in (tx0,tx1)],
             constructor=dict(wire=CONSTRUCTOR,result=RESULT,journal=JOURNAL,fork_fingerprint=live['fingerprint'][0],
                              shared_publication_effects=get(p/'result.json')['effects']),
             hardware_wire=wire,wire_sha256=sha(t/'wire.json'),native_scope_count=len(scopes),
             txdone_last=counters[-1]['owner'],rebuild=rebuild,native_hardware_return=None,refill=None,packet=None,
             physical=False,drain=False,full_fit=False,current_radio_ready=False,original_pci_unadvanced=True)
    if (p/'platform-capture.json').is_file():
        cap=get(p/'platform-capture.json')
        check(cap==dict(bytes=2320,flags=3264,field=1296,managed=True,partial_platform_probe=True,before_pci=True,
                        initial_bytes_sha256=sha256(b'\xa5'*2320).hexdigest()),'Different managed capture')
        ret['provider_probe_input']=cap
        from platform_probe import verify
        ret['provider_probe_controls']=verify()
        stopped=AREA/'start-c/proof/trial-03'
        older=get(stopped/'wire.json')
        check(len(older)==334 and rows[:334]==older and get(stopped/'stopped.json')['host']=='airoha_npu_wlan_cold_command+0x288',
              'Managed allocation changed already witnessed commands')
        ret['unprovisioned_owner']=dict(wire=334,wire_sha256=sha(stopped/'wire.json'),host='airoha_npu_wlan_cold_command+0x288')
    if wire['total']>=333:
        check(counters[-1]['owner']==[0x31445443,1,0,0,25606,25606,25606,512,512,512,1,8192],
              'TXDONE replied without complete selected ID bookkeeping')
    credits=[v for x in scopes if x.get('pci') for v in x['pci']['stores']]
    expected=[(wire['bar']+r+8,v) for r,v in zip((0xd4580,0xd8560,0xd45a0,0xd45b0,0xd45c0,0xa040,0xd4590),
                                                   (1535,1023,255,511,1023,1535,511))]
    n=7 if wire['total']>=337 else max(0,wire['total']-334)
    check([(a,v) for a,v,_ in credits]==expected[:n],'Missing programmed credit stores')
    ret['native_endpoint_credits']=credits
    if not wire['complete']:
        pending=get(t/'pending.json')
        check(pending['serial'] in (wire['total'],wire['total']+1),'Last attempted and last completed transaction disagree')
        ret['last_attempt']=dict(serial=pending['serial'],command=pending['cmd'],reply_in_wire=pending['serial']==wire['total'])
        if (t/'stopped.json').is_file():
            stopped=get(t/'stopped.json')
            check(stopped['stage']=='hardware' and stopped['wire']==wire['total'],'Wrong recorded hardware boundary')
            ret['stop_location']={k:stopped[k] for k in ('host','caller','firmware_pc')}
        if not (t/'status.json').exists() and (base/'supervisor.json').is_file():
            fields=get(base/'supervisor.json')
            limit='1h' if (base/'budget.json').is_file() else '25min'
            check(fields['Result']=='timeout' and fields['RuntimeMaxUSec']==limit and fields['ExecMainStatus']=='15'
                  and fields['MemorySwapPeak']=='0' and pending['serial']==wire['total']+1,'Unexpected terminal boundary')
            ret['service_stop']=fields
    if (t/'hardware.json').is_file():
        h=get(t/'hardware.json');ret['native_hardware_return']=h['rc']
        if h['rc']==0:
            audit(rows,True)
            check(h['claimed']==h['prepared']==h['running']==1 and h['requested']==3 and h['blocked']==h['provider_error']==0 and
                  h['token_start']==8192 and h['irqs']==[70,71] and h['radio_commands']==0 and h['journal']==JOURNAL,
                  'Wrong programmed host owner')
            buses=wire['descriptor_bases']
            check([v[1] for v in h['regs']]==[buses[n] for n in NAMES],'Wrong WFDMA descriptor writes')
            hand=get(t/'handoff.json');maps=hand['bases']
            check(hand['parked']==[1]*8 and not any(hand['drain']) and
                  all(maps[n]['radio_readback']==maps[n]['native_bus']==buses[n]!=maps[n]['retained_host_dma'] for n in NAMES),
                  'Wrong programmed ring or hardware drain')
            ret['irqs']=h['irqs'];ret['bases']=maps
    rx=t/'refill' if (t/'refill').is_dir() else t
    if (rx/'rro-frontier.json').is_file():
        child(rx);d=get(rx/'rro-frontier.json');f=d['first']
        check(f['name']=='rro0' and f['q']==8 and f['first_page_not_delivered'] and f['pool_owned'] and
              f['radio_desc']==wire['descriptor_bases']['rro0']!=f['linux_dma'] and not d['radio_commands'] and not d['physical'],
              'Unexpected first RX ownership boundary')
        ret['refill']={k:f[k] for k in ('name','q','requested','linux_dma','radio_desc','indices','queued','first_page_not_delivered')}
    packets=sorted(t.glob('packet-*/packet.json'))+([t/'packet.json'] if (t/'packet.json').is_file() else [])
    for path in packets:
        # A later subprobe can fail after a packet witness was written. Only
        # a successful, parent-isolated child is eligible for qualification.
        status=path.parent/'status.json'
        if not status.is_file() or get(status)['status']!=0:continue
        child(path.parent);d=get(path)
        check(d['bytes']==96 and d['token']==8192 and d['linux_token_count']==d['producer']==1 and
              d['tree_nodes']>0 and d['consumer']==d['physical_drains']==d['radio_commands']==0 and not d['completed'] and
              not d['txfree'] and not d['physical_tx'] and d['coordinator_still_parked'],'Unqualified packet handoff')
        ret['packet']=d
    return ret


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('run');ap.add_argument('number',type=int);ap.add_argument('--write',action='store_true')
    ap.add_argument('--capture-supervisor',action='store_true')
    args=ap.parse_args()
    if args.capture_supervisor:supervisor(args.run)
    result=json.dumps(qualify(args.run,args.number),sort_keys=True,indent=2)+'\n'
    if args.write:(HERE/'EVIDENCE.json').write_text(result)
    else:print(result,end='')
