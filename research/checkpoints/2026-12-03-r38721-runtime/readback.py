"""Reconstruct each observed RV32 RPC and complete modeled pool from the selected compiled C trace."""
import argparse
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from caller import AREA, BOARD, HOST, LOCK, PAIR_PIN, PUBLISHED, SAFE, cap, digest, known, need, predecessor_inputs, publication
import verify_full as verifier

CALLER='7cc708652bfdc3d4a2f103c910aa27718b6eeb9cd46b8a8c8c4790acf981cef6'
VERIFIER='e33d3d88b4af3f7e24a7309ec689c9f58482cc28501a03b8aec4ca97bbcfd281'


def one(folder,profile,phase,rec,geom,raw,terminal):
    op=cap.old.m;wire=next(cap.old.frames(raw))[3];plan=wire[32:248]
    need(rec['plan_sha256']==cap.old.m.digest(plan) and terminal['profile']==profile and terminal['plan_sha256']==rec['plan_sha256'] and
         terminal['harts_parked']==8 and terminal['strict_denials']==[3,3,3] and terminal['early_version']==0x457 and
         terminal['boot_wall_us']==10000000 and terminal['raw_reset'] is True and terminal['synthetic_postload_plan_writes'] is False and
         terminal['physical_dma'] is False and terminal['model_dtb_sha256']==BOARD and terminal['hardware'] is False,
         'Unbound board state or boot')
    row=terminal['result'];full=phase=='activation';stop=rec['terminal_sequence'] if full else rec['first_publish_sequence']+1
    check,mem,_,last,arg=verifier.activation(folder,plan,raw,geom,stop,full)
    if not full:
        need(last==op.ENROLL and check['enrolled_at_first']==(3 if profile==0 else 1) and
             check['mapped_at_end']==check['enrolled_at_first']+1 and check['terminal_sequence']==stop,'Wrong interleaving')
        check['checks'][str(stop)]=verifier.pool_digest(mem);check['phase']=phase
    need(verifier.equal(check,row) and check['transcript_sha256']==digest(folder/'caller-rpc.jsonl'),'RPC transcript or pool evidence differs')
    return dict(profile=profile,rpcs=sum(check['operations'].values()),whole_pool_checks=len(check['checks']),terminal_sequence=stop,
                enrolled_at_first=check['enrolled_at_first'],full_initialization=full,transcript_sha256=check['transcript_sha256'],
                rolling_sha256=check['rolling_sha256'])


def check(name,pin):
    need(SAFE.fullmatch(name),'Invalid run');publication()
    parent=AREA/'current-callers-a';caller=json.loads(known(parent/'result.json',CALLER).read_bytes())
    known(Path(verifier.__file__).resolve(),VERIFIER)
    out=AREA/name;record=json.loads(known(out/'result.json',pin).read_bytes())
    need(record['source_lock_sha256']==LOCK and record['pair_sha256']==PAIR_PIN and record['caller_sha256']==CALLER and
         record['publication_sha256']==PUBLISHED and record['raw_firmware_executed'] is True and record['full_reset_matrix'] is False
         and record['hardware'] is False and record['phase'] in ('first-next','activation') and
         [r['profile'] for r in record['profiles']]==[0,1,2],'Not a terminal three-profile cohort')
    rows=[]
    for p,actual in enumerate(record['profiles']):
        rec=caller['profiles'][p];_,geom,_=predecessor_inputs(p);folder=out/f'profile-{p}'
        raw=known(parent/f'caller-{p}.bin',rec['trace_sha256']).read_bytes()
        terminal=json.loads(known(folder/'result.json',actual['result_sha256']).read_bytes())
        need(terminal['trace_sha256']==rec['trace_sha256'] and terminal['source_lock_sha256']==LOCK and
             terminal['publication_sha256']==PUBLISHED and terminal['caller_sha256']==CALLER and terminal['profile']==p,
             'Mismatched profile input')
        rows.append(one(folder,p,record['phase'],rec,geom,raw,terminal))
        if p==0:
            with TemporaryDirectory(dir=AREA) as t:
                temp=Path(t);lines=(folder/'caller-rpc.jsonl').read_bytes().splitlines(keepends=True)
                case=json.loads(lines[0]);case['reply_sha256']='0'*64;lines[0]=(json.dumps(case)+'\n').encode()
                (temp/'caller-rpc.jsonl').write_bytes(b''.join(lines))
                try:one(temp,p,record['phase'],rec,geom,raw,terminal)
                except ValueError as exc:need('RPC differs from current C oracle' in str(exc),'Wrong negative control')
                else:raise ValueError('Wrong first reply was accepted')
    return dict(source_lock_sha256=LOCK,publication_sha256=PUBLISHED,caller_sha256=CALLER,raw_run_sha256=pin,
                independent_verifier_sha256=VERIFIER,phase=record['phase'],profiles=rows,
                rpcs=sum(x['rpcs'] for x in rows),whole_pool_checks=sum(x['whole_pool_checks'] for x in rows),
                wrong_reply_rejected=True,boot_budget_us=10000000,raw_guest_reran_during_readback=False,
                full_reset_matrix=False,world_modules_bound=False,physical_dma_retirement=False,hardware=False)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('name');a.add_argument('pin')
    args=a.parse_args();print(json.dumps(check(args.name,args.pin),indent=2))
