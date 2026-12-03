"""Independently read back the selected binary, frozen scripts, per-hart status and real Linux outcomes."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
S=ROOT/'.local/npu-build-scratch/native-c2'
PAIR=S/'dec03-tx3-return-a/rv32-final-b/logical/checked-pair'
LOCK='b29287ee0a47d1eda74f60d920bf223fdc90768e3194945db0b327b1ae581c8b'
MANIFEST='19e703446b8abeca69ec2b270b0f9965802dccf738498544d09e38c1ecee9d04'
BASE_ELF='e1803e859c0975076aca6a790b013dae0c6ed9a7ff959aa14c408a262bb890ac'
STAGES=('private','host','running','inflight')
CODE=0x84000000


def need(test,msg):
    if not test:raise ValueError(msg)


def sha(data):return hashlib.sha256(data).hexdigest()


def binary(code,manifest):
    elf=PAIR/'components/base-rv.elf';need(sha(elf.read_bytes())==BASE_ELF,'Wrong barrier ELF')
    names={m[2]:int(m[1],16) for m in re.finditer(r'^([0-9a-f]+) [Tt] (\S+)$',
           subprocess.check_output(['riscv64-linux-gnu-nm','-n',elf],text=True),re.M)}
    out={}
    for name in ('gate_core2_startup','gate_core3_outer','gate_core4_outer'):
        hook,=[r for r in manifest['hooks'] if r['symbol']==name]
        addr=hook['site'];start=names[name];end=min(v for v in names.values() if v>start)
        inst=int.from_bytes(code[addr-CODE:addr-CODE+4],'little')
        delta=(inst>>31<<20)|((inst>>12&255)<<12)|((inst>>20&1)<<11)|((inst>>21&1023)<<1)
        need(inst&0xfff==0x6f and addr+delta-(1<<21 if delta&(1<<20) else 0)==start==hook['target'],'Incorrect actual gate jump')
        asm=subprocess.check_output(['riscv64-linux-gnu-objdump','-d','--start-address='+hex(start),
                                     '--stop-address='+hex(end),elf],text=True)
        rows=re.findall(r'^\s*([0-9a-f]+):\s+([0-9a-f]{4,8})\s+(.+)$',asm,re.M)
        body=b''.join(bytes.fromhex(word)[::-1] for _,word,_ in rows)
        need(body==code[start-CODE:end-CODE] and len(body)==end-start,'ELF gate bytes differ from selected CODE')
        need('csrrci\tt0,mstatus,8' in asm and '<npu_barrier_poll>' in asm and '<npu_barrier_refreshed>' in asm and
             'csrw\tmstatus,t0' in asm,'Missing interrupt-masked gate operations')
        if name=='gate_core2_startup':need(asm.count('lw\tt0,12(t0)')==2,'Wrong fast-ring refresh')
        out[name]=dict(site=hex(addr),target=hex(start),bytes=len(body),raw_sha256=sha(body))
    return out


def verify_case(stage,row):
    need(row['stage']==stage and row['host_token']==8194 and row['length']==4096 and row['dma_address'] and
         row['physical_dma_retirement'] is False,'Different TX owner or hardware claim')
    linux=row['linux'];fw=row['firmware'];ev=linux['events']
    packet=struct.pack('<6I',6<<27|4<<16|24,5<<16,1<<31,1<<30,8191|8194<<15,3|24575<<15)
    need(linux['posted_pages']==511 and fw['firmware_ids_returned']==[8191,3],'Wrong ring or token partition')
    held=stage in ('host','private')
    if stage!='running':
        s=fw if held else fw['inflight_stop']
        lag=4 if stage=='private' else 3
        need(s['epoch']==2 and s['lagging_hart']==lag and s['partial_status']==[255^(1<<lag),0,0,1,1] and
             s['parked_status']==[255,0,0,1,1] and s['tested_epoch_drain_reports']==0 and
             s['physical_dma_retirement'] is False and s['parked_polls_per_worker']==3,
             'Worker acknowledged early or stale drain credited')
        pending=[1,5,24] if stage=='private' else [0,0,0]
        digest=s['retained_sha256']
        need(s['pending']==pending and digest['pending']==sha(struct.pack('<3I',*pending)) and
             digest['source_packet']==digest['source_bus']==sha(packet) and
             digest['host_page']==digest['host_bus']==sha(b'\xa5'*28),'Incorrect retained packet or backing')
        if stage!='private':need(digest['private_record']==sha(struct.pack('<IHHHBB',5,0,24,24,3,0)),'Wrong retained FIFO owner')
        if held:need(not s['changed_by_finishing_owner'],'Stalled owner changed')
    if held:
        need(linux['reset_errno']==-95 and linux['tx_mapping_still_owned'] and linux['held_across_watchdog'] and
             linux['unmapped_length']==linux['replenished_pages']==0 and len(ev)==1 and ev[0]['work']==0 and
             not ev[0]['lookup_ids'] and not ev[0]['rx_acks'] and ev[0]['dma_unmaps']==0 and
             linux['irq_calls']==[[q,op] for q in (0,1) for op in ('mask','read','ack')] and
             s['capacity_available_while_closed'] and s['fixture_offset']!=0,'Incorrect Linux retention')
    else:
        need(linux['unmapped_length']==4096 and linux['tx_status_reports']==fw['packet_returns']==1 and fw['bytes']==24 and
             fw['payload_sha256']==sha(packet) and fw['host_ids_forwarded']==[8194,24575] and
             ev[0]['lookup_ids']==[8191,8194,3,24575] and ev[0]['rx_acks']==[0] and ev[0]['dma_unmaps']==ev[0]['work']==1,
             'Completion did not return the original mapping once')
        if stage=='inflight':
            waits=linux['blocked_polls']
            need(len(ev)==linux['rx_event_skbs']==linux['replenished_pages']==1 and linux['rx_sync']==[fw['host_dma']] and
                 [w['stage'] for w in waits]==['dma-before-stop','dma-stopped'] and all(
                 w['token_still_owned'] and w['work']==0 and sha(bytes.fromhex(w['observed_descriptor']))==digest['host_descriptor']
                 and sha(bytes.fromhex(w['observed_page']))==digest['host_page'] for w in waits) and
                 s['first_poll_done']==0 and s['completed_copies']==[s['transfer']] and
                 s['transfer'][1:]==[fw['host_dma'],24] and s['resumed_identical_context'] and
                 s['owner_semaphore'] is None and set(s['changed_by_finishing_owner'])==
                 {'host_bus','host_cursor','host_descriptor','host_page','pool_count','private_consumer','private_record'},
                 'Incomplete mid-copy handoff')
        else:
            need(len(ev)==2 and ev[1]['dma_unmaps']==1 and ev[1]['lookup_ids']==[8194] and
                 fw['host_retry_polls']==fw['private_retry_polls']==3,'Unqualified running control')
    result=dict(host_token=row['host_token'],dma_address=row['dma_address'],payload_length=row['length'],
                dma_unmapped_length=linux['unmapped_length'],rx_polls=[w['work'] for w in ev],
                linux_waits=[w['stage'] for w in linux['blocked_polls']],reset_errno=linux.get('reset_errno'))
    if stage!='running':
        result.update(partial_status=s['partial_status'],parked_status=s['parked_status'],pending=s['pending'],
                      new_drain_reports=0,packet_sha256=digest['source_packet'],fixture_offset=s['fixture_offset'])
    if stage=='inflight':
        result.update(suspended_pc=s['suspended_pc'],instruction=s['instruction'],transfer=s['transfer'],
                      owner_semaphore=s['owner_semaphore'],changed_by_finishing_owner=s['changed_by_finishing_owner'])
    return result


def controls(observed):
    tests=(
      ('premature-hart3-park','inflight',('firmware','inflight_stop','partial_status',0),255),
      ('park-counted-as-drain','host',('firmware','parked_status',2),31),
      ('lost-private-packet','private',('firmware','pending',1),9),
      ('changed-packet-alias','private',('firmware','retained_sha256','source_bus'),'0'*64),
      ('unmap-without-notification','host',('linux','unmapped_length'),4096),
      ('different-live-descriptor','inflight',('linux','blocked_polls',1,'observed_descriptor'),'01'+'00'*23),
      ('wrong-page-dma-sync','inflight',('linux','rx_sync',0),0),
      ('owner-changed-unrelated-ring','inflight',('firmware','inflight_stop','changed_by_finishing_owner',0),'replacement'),
      ('double-unmap','running',('linux','events',1,'dma_unmaps'),2),
    )
    rejected={}
    for name,case,path,value in tests:
        row=deepcopy(observed[case]);at=row
        for k in path[:-1]:at=at[k]
        need(at[path[-1]]!=value,'Control did not change evidence');at[path[-1]]=value
        try:verify_case(case,row)
        except ValueError as exc:rejected[name]=str(exc)
        else:raise ValueError('Unqualified transcript accepted: '+name)
    return rejected


def run(path):
    from run import FILES
    work=path.resolve(strict=True);need(work.parent==S/'dec03-tx4-stop-ownership','Unrecognized result root')
    proof=work/'proof';need({f.name for f in proof.iterdir()}=={n+'.json' for n in (*STAGES,'boot')},'Incomplete actual run')
    pins=json.loads((work/'sources.json').read_bytes())
    need(set(pins)=={str(f.relative_to(ROOT)) for f in FILES} and all(
         sha(f.read_bytes())==sha((work/'inputs'/f.name).read_bytes())==pins[str(f.relative_to(ROOT))] for f in FILES),
         'Trial and canonical sources differ')
    source=ROOT/'firmware/source-lock.json'
    need(sha(source.read_bytes())==LOCK and sha((PAIR/'manifest.json').read_bytes())==MANIFEST,'Wrong source lock or pair')
    selection=json.loads(source.read_bytes())['checked_npu_pair']
    code=(PAIR/'CODE.bin').read_bytes();need(sha(code)==selection['code'] and sha((PAIR/'DATA.bin').read_bytes())==selection['data'],'Wrong raw pair')
    gates=binary(code,json.loads((PAIR/'manifest.json').read_bytes()))
    b=json.loads((proof/'boot.json').read_bytes());bar=b['compiled_driver_layouts']
    need(b['bootstrap_steps']==6 and b['initial_parked']==list(range(1,8)) and b['initial_refresh']==[1]*8 and
         b['empty_epoch_reports']==list(range(5)) and b['initial_bind'][5:7]==[1,1] and
         b['initial_bind'][9:16]==[0,39,255,255,31,1,1] and b['warm_queue_publication_modeled'] and
         b['fast_register_reads']==[[0x200d442c,33],[0x200d445c,11]] and
         [r['calls'] for r in bar]==[[[0,19,0x200d4420],[2,19,0x200d4450+h],[0,33,8192]] for h in (0,0x4000)],
         'Wrong boot, binding or queue publication')
    radio=json.loads((ROOT/'research/checkpoints/2026-12-03-npu-txdone-return/TX4.json').read_bytes())['return_matrix']['radio']
    native=S/'dec03-e5a5-tx3-audit/radio/mt76'
    need(all(sha((native/n).read_bytes())==pin for n,pin in radio.items()),'Unbound Linux modules')
    cases={};observed={}
    for stage in STAGES:
        row=json.loads((proof/(stage+'.json')).read_bytes())
        need(row['radio']==radio,'Mixed Linux firmware callers');cases[stage]=verify_case(stage,row);observed[stage]=row
    r=cases['inflight'];idx=int(r['suspended_pc'],16)-CODE
    need(code[idx:idx+4].hex()==r['instruction'],'Stopped instruction not in selected firmware')
    return dict(source_lock=LOCK,manifest=MANIFEST,firmware=selection,radio=radio,base_elf=BASE_ELF,gates=gates,
                dispatcher_sources=pins,run_receipts={f.name:sha(f.read_bytes()) for f in sorted(proof.iterdir())},
                bootstrap=b,cases=cases,rejected_transcript_controls=controls(observed),
                v2_stop=True,rro_close_tested=False,world_modules=False,hardware=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('run',type=Path)
    print(json.dumps(run(cli.parse_args().run),indent=2))
