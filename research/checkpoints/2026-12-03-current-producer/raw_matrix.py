"""Read three terminal receipts in the frozen producer checkout; prefixes may never qualify a matrix."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
START='61fd32eb663590b7cc846e44335d77369aac3e7634b1486ad79bce46fc8ecbcc'
VERIFIER='e33d3d88b4af3f7e24a7309ec689c9f58482cc28501a03b8aec4ca97bbcfd281'
LOCK='82d3f92908d43e7b50340d561bcb89c359950e3ac0c7e35d3ff9574f6d42ef35'
REFERENCE='1454f8c14d130cea99b9ebaa3fdd38353a0aa0cad2d13702c629d0d5d8116476'
PRODUCER='9e0eb8d7e7c3d8aac2de7f164ac7e9498a45770a6dbd7104916566578cd36dce'


def need(ok,msg):
    if not ok:raise ValueError(msg)


def pinned(f,expected):
    need(isinstance(expected,str) and re.fullmatch('[0-9a-f]{64}',expected) and f.resolve(strict=True)==f and f.is_file(),
         'Invalid input pin or file')
    b=f.read_bytes();need(hashlib.sha256(b).hexdigest()==expected,'Pinned input differs: '+f.name)
    return b


def cohort():
    host=Path(subprocess.check_output(['git','-C',ROOT,'rev-parse','--path-format=absolute','--git-common-dir'],text=True).strip()).parent
    prior=host/'research/checkpoints/2026-12-02-upstream-band-bypass'
    scratch=host/'.local/npu-build-scratch/native-c2'
    pinned(host/'firmware/source-lock.json',LOCK)
    start=json.loads(pinned(prior/'RAW-START.json',START))
    ref=json.loads(pinned(scratch/'ff3d-host-tail-a/reference.json',REFERENCE))
    need(start['producer_sha256']==PRODUCER and start['source_lock_sha256']==ref['source_lock_sha256']==LOCK and
         not ref['raw_firmware_executed'] and [r['profile'] for r in ref['profiles']]==[0,1,2] and
         [r['required_total'] for r in ref['profiles']]==[6421,6421,6419],'Wrong host reference or producer')
    pinned(prior/'verify_full.py',VERIFIER)
    return host,prior,scratch,start,ref


def terminal(pins,*,single=None):
    host,prior,scratch,start,ref=cohort()
    profiles=list(range(3)) if single is None else [single]
    need(len(pins)==len(profiles) and len(set(pins))==len(pins),'Missing or duplicate terminal pin')
    local=[]
    for i,pin in zip(profiles,pins,strict=True):
        row=start['profiles'][i];folder=scratch/row['run']
        need(row['profile']==i and (folder/'result.json').is_file() and not (folder/'failure.json').exists(),
             'No successful terminal profile: '+row['run'])
        raw=json.loads(pinned(folder/'result.json',pin));inp=json.loads(pinned(folder/'inputs.json',row['input_sha256']))
        need(raw['profile']==i and inp['producer_sha256']==raw['producer_sha256']==PRODUCER and
             inp['source_lock_sha256']==raw['source_lock_sha256']==LOCK and raw['reference_sha256']==REFERENCE,'Wrong terminal cohort')
        local.append((i,pin,row))
    env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',PYTHONPATH=os.pathsep.join(str(host/p) for p in
             ('tools','tests/npu','tests','.local/npu-reset/python-lib')))
    rows=[]
    for i,pin,launch in local:
        result=subprocess.check_output(['/usr/bin/python3','-B',prior/'verify_full.py','--run',launch['run'],
                  '--inputs-pin',launch['input_sha256'],'--marker','result.json','--pin',pin],cwd=host,env=env,timeout=1200)
        checked=json.loads(result)
        row_check(checked,i,pin,launch['input_sha256'],ref['profiles'][i])
        rows.append(checked)
    if single is not None:return rows[0]
    return aggregate(rows,start,ref)


def row_check(row,i,pin,inp,target):
    need(all(isinstance(v,str) and re.fullmatch('[0-9a-f]{64}',v) for v in (pin,inp)) and
         type(row['profile']) is int and row['profile']==target['profile']==i and
         row['marker']=='result.json' and row['marker_sha256']==pin and row['input_sha256']==inp and
         row['verified_rpcs']==target['required_total'] and row['sequence']==target['terminal_sequence'] and
         type(row['complete_pool_comparisons']) is int and row['complete_pool_comparisons']==38 and
         row['complete_positive_profile'] is True and row['independent_reconstruction'] is True and
         row['firmware_reexecuted_by_verifier'] is False and row['hardware'] is False,'Incomplete or mismatched terminal readback')


def aggregate(rows,start,ref):
    need(start['source_lock_sha256']==ref['source_lock_sha256']==LOCK and start['producer_sha256']==PRODUCER and
         ref['raw_firmware_executed'] is False and len(rows)==3 and len({r['marker_sha256'] for r in rows})==3 and
         len({r['input_sha256'] for r in rows})==3,
         'Three different profiles are required')
    for i,row in enumerate(rows):
        row_check(row,i,row['marker_sha256'],start['profiles'][i]['input_sha256'],ref['profiles'][i])
    total=sum(row['verified_rpcs'] for row in rows)
    need(total==ref['positive_total']==19261,'Incomplete producer-bound workload')
    return dict(format='w1700k-independent-raw-positive-matrix-v1',source_lock_sha256=LOCK,producer_sha256=PRODUCER,
                reference_sha256=REFERENCE,verifier_sha256=VERIFIER,profiles=rows,positive_rpcs=total,
                modeled_mcu_completions=3*2050,complete_positive_matrix=True,physical_retirement=False,
                hardware=False,qualifies_newer_lock=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('pins',nargs='+')
    cli.add_argument('--profile',type=int,choices=(0,1,2),help='Verify one result without producing a matrix certificate')
    args=cli.parse_args();print(json.dumps(terminal(args.pins,single=args.profile),indent=2))
