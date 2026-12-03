"""One-shot build dependency: wait for the admitted tx1 PID, then dispatch tx3 on verified parent success only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import time

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
HOST=Path('/home/captain/W1700KNPU')
SCRATCH=HOST/'.local/npu-build-scratch/native-c2'
AREA=SCRATCH/'dec03-e5a5-tx3-audit'
OLD=SCRATCH/'dec03-e5a5-tx1-audit/world-b/dispatch'
PARENT='w1700k-tx1-world-b.service'
INV='2d8377a9cb5142898400d2c72d284cdf'
LAUNCH='2160f09010e5c0207f6f7811245ff70fb80c124a63771614e57aae73e5ee565f'
LOCK='0bc1bb2f7b2e4914fe4ce8a01b2f66f92272a6640272872e32b4e2f3c0b79f8e'
READY='577d94a7ccda29d2365eba4a87f0176794f3be223b39ca64ac99b78b5bf541fc'
CHILD='w1700k-tx3-world-a.service'


def need(ok,msg):
    if not ok: raise ValueError(msg)


def pin(path):
    need(path.resolve(strict=True)==path and path.is_file(),'Unexpected authority path')
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def out(*args):
    return subprocess.check_output(args,text=True).strip()


def state(unit):
    return dict(s.split('=',1) for s in out('systemctl','--user','show',unit,'-p','ActiveState','-p','MainPID',
                                            '-p','InvocationID','-p','ControlGroup').splitlines())


def clean():
    need(ROOT==SCRATCH/'dec03-e5a5-tx3' and pin(ROOT/'firmware/source-lock.json')==LOCK and
         pin(AREA/'world-ready.json')==READY and pin(OLD/'launch.json')==LAUNCH and
         not out('git','--no-optional-locks','-C',ROOT,'status','--porcelain') and
         not (AREA/'world-a').exists() and state(CHILD)['ActiveState'] in ('inactive','failed'),
         'Changed source, missing receipts, or competing child')
    return out('git','-C',ROOT,'rev-parse','HEAD')


def launch_command():
    return ['systemd-run','--user','--wait','--quiet','--service-type=exec','--unit='+CHILD,
            '-p','Nice=19','-p','UMask=0022','-p','MemoryMax=1536M','-p','MemorySwapMax=0',
            '-p','CPUQuota=100%','-p','RuntimeMaxSec=132000','-p','StandardOutput=journal','-p','StandardError=journal',
            '--setenv=WSL_DISTRO_NAME','--setenv=WSL_INTEROP','--setenv=PYTHONPATH','--setenv=PATH',
            '/usr/bin/taskset','-c','0','/usr/bin/python3','-B',str(HERE/'dispatch.py'),'--world','--attempt','a']


def wait_parent(snapshot):
    need(snapshot['ActiveState']=='active' and snapshot['InvocationID']==INV and
         Path(snapshot['ControlGroup']).name==PARENT,'Not the admitted live predecessor')
    fd=os.pidfd_open(int(snapshot['MainPID']))
    try:
        need(state(PARENT)==snapshot,'Predecessor changed during PID binding')
        return fd
    except BaseException:
        os.close(fd); raise


def run(probe):
    head=clean(); parent=state(PARENT); fd=wait_parent(parent)
    try:
        poll=select.poll();poll.register(fd,select.POLLIN)
        need(not poll.poll(0),'Predecessor exited before queue admission')
        if probe:
            print('Bound live parent PID without launching another compiler'); return
        group=Path('/proc/self/cgroup').read_text().strip().split('::',1)[1]
        cg=Path('/sys/fs/cgroup')/Path(group).relative_to('/')
        need(cg.name=='w1700k-tx3-after-parent.service' and (cg/'memory.max').read_text().strip()==str(32<<20)
             and (cg/'memory.swap.max').read_text().strip()=='0','Wrong dependency resource limits')
        queue=AREA/'after-parent-a';queue.mkdir(mode=0o700)
        def record(name,doc):
            with (queue/name).open('x') as f: print(json.dumps(doc,indent=2),file=f)
        record('waiting.json',dict(frozen_head=head,child=CHILD,child_lock=LOCK,child_started=False,
               queue_invocation=os.environ['INVOCATION_ID'],parent=PARENT,parent_pid=int(parent['MainPID']),
               parent_invocation=INV,parent_launch=LAUNCH,pidfd=True))
        print('Waiting on the verified parent; no child compiler started',flush=True)
        try:
            # pidfd is tied to this process even if Linux later reuses its PID.
            while not poll.poll(3600000): pass
            for _ in range(60):
                s=state(PARENT)
                if s['ActiveState'] in ('inactive','failed'):break
                need(s['InvocationID'] in ('',INV),'Refusing to follow a replacement parent')
                time.sleep(1)
            need(s['ActiveState'] in ('inactive','failed') and clean()==head,'Parent not terminal or child changed')
            final=OLD/'world.json'
            need(final.is_file() and not (OLD/'failure.json').exists(),'No successful parent FIT receipt; child held')
            seal=json.loads(final.read_bytes())
            need(seal['launch']==LAUNCH and seal['lock']==json.loads((OLD/'launch.json').read_bytes())['lock']
                 and seal['fit']['revision']=='r38721-merged-e5a5b349ed-tx1' and seal['hardware'] is False,
                 'Unrelated parent terminal result')
            record('parent-done.json',dict(parent_receipt=pin(final),child=CHILD))
            subprocess.run(launch_command(),check=True,stdin=subprocess.DEVNULL)
            child=json.loads((AREA/'world-a/dispatch/world.json').read_bytes())
            need(child['lock']==LOCK and len(child['world_radio_replay']['checks'])==8,'No verified child FIT/radio receipt')
            record('terminal.json',dict(child_receipt=pin(AREA/'world-a/dispatch/world.json'),hardware=False))
        except BaseException as exc:
            record('failure.json',dict(error=str(exc),hardware=False));raise
    finally:os.close(fd)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    mode=cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--probe',action='store_true')
    mode.add_argument('--queue',action='store_true')
    args=cli.parse_args();run(args.probe)
