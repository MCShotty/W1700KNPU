"""Eight-hart reset from the two-source candidate's real Linux loader publication."""
import argparse
import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from ingress_inputs import HERE,ROOT,PRE,parent,get,sha,need,digest
import pair
import boot_candidate as prior

def inner():
    cg=Path('/sys/fs/cgroup')/Path('/proc/self/cgroup').read_text().strip().split('::',1)[1].lstrip('/')
    need(os.statvfs('/').f_flag&os.ST_RDONLY and (cg/'memory.swap.max').read_text().strip()=='0' and
         int((cg/'memory.max').read_text())<=384<<20,'Use read-only no-swap service')
    with tempfile.TemporaryDirectory(dir='/tmp') as td:
        groups,proof=pair.published(Path(td))
    code,data=groups[2];image=parent.image;peer=prior.raw.composition;manifest=get(parent.i['RAW']/'manifest.json')
    def physical(rel):
        path=parent.i['RAW']/(ROOT/rel).relative_to(parent.i['LOGICAL'])
        need(path.resolve(strict=True).is_relative_to(parent.i['RAW']),'Unbound observer symbol file');return path
    files={k:physical(p) for k,p in manifest['symbol_files'].items()}
    need(all(sha(p)==manifest['components'][k]['sha256'] for k,p in files.items()) and
         all(sha(physical(p))==v for p,v in manifest['host_inputs'].items()),'Observer/code source mismatch')
    paths=[physical(p) for p in manifest['host_files']]+[files['base']]
    parts={k:p for k,p in files.items() if k not in {*prior.WIRE,'cold-pages','rx-stats','cold-packets'}}
    plan,identity=data[0x6300:0x6330],data[0x63a0:0x63a8]
    request=int.from_bytes(plan[40:44],'little');need(request!=peer.native.REQUEST and any(identity),'Not real publication')
    h=prior.ProviderRequest(paths,parts,request=request)
    h.install(files['cold-pages']);h.install_rx(files['rx-stats']);h.install_packet(files['cold-packets'])
    for k,n in prior.WIRE.items():(prior.raw.tx_wire if k=='cold-tx' else importlib.import_module(n)).install(h,files[k])
    h.cpu.mem_write(image.CODE,b'\xcc'*image.CODE_LIMIT);h.cpu.mem_write(image.SRAM,b'\xcc'*0x8000)
    h.cpu.mem_write(image.CODE,code);h.cpu.mem_write(image.SRAM,data);h.cpu.ctl_remove_cache(image.CODE,image.CODE+image.CODE_LIMIT)
    need(bytes(h.cpu.mem_read(image.CODE,image.CODE_LIMIT))==code+b'\xcc'*(image.CODE_LIMIT-len(code)) and
         bytes(h.cpu.mem_read(image.SRAM,0x8000))==data+b'\xcc'*(0x8000-len(data)),'Post-load memory not exact')
    gates=image.symbols(files['cold-rings']);h.raw_cold_ring_gate=gates['w1700k_cold_ring_gate'],gates['w1700k_cold_ring_irq_window']
    h.check_hooks();h.hart=0;h.cpu.context_restore(h.fresh)
    need(h.reset()==0x8400420a and bytes(h.cpu.mem_read(prior.BOOT+32,48))==plan and
         bytes(h.cpu.mem_read(peer.boot.SESSION,8))==identity,'Real loader state not adopted')
    v=h.message([0x30,10,0]);need(v['flags']==7 and v['words'][2]==0x457 and
                              not h.get32(peer.boot.SESSION+8) and not h.get32(peer.boot.SESSION+12),'Invalid early version')
    denied=h.message([0x30,10,0],address=peer.native.REQUEST);host=peer.control.Host(paths)
    need(peer.control.exchange(host,h)[0]==peer.control.ACCEPTED,'Session discovery failed')
    need(h.message([0x30,10,0])['words'][2]==0x457,'Lost version')
    setup=peer.boot.setup(h,run_clear=True);peer.control.advance(host,h);h.finish_coordinator()
    workers=[h.worker(k) for k in range(1,8)];h.on_core0()
    need(peer.control.exchange(host,h)[0]==peer.control.ACCEPTED,'Parked query failed')
    parked=[h.get32(prior.STATE+20+4*k) for k in range(8)]
    strict=[h.message(f) for f in ([0x10,1,1536],[0x12,1,1024],[0x1a,1,512])]
    actual=dict(workers=workers,setup=setup,parked=parked,fixture_denial=denied,strict_denials=strict,version_before_discover=v)
    ref=parent.i['PAIR']/'boot/rx-standard/result.json';stock=get(ref)
    need(all(actual[k]==stock[k] for k in actual) and parked==[1]*8 and not h.get32(prior.ADM+4),'Reset diverged')
    for addr,size,hash in ((parent.ENTRY,308,parent.BODY),(pair.ENTRY,358,pair.BODY)):
        need(digest(bytes(h.cpu.mem_read(addr,size)))==hash,'Source implementation overwritten at reset')
    for site,target in ((parent.SITE,parent.ENTRY),(pair.SITE,pair.ENTRY)):
        need(bytes(h.cpu.mem_read(site,4))==image.jal(site,target),'Hook lost')
    h.check_hooks()
    return dict(code=digest(code),data_raw=proof['build']['data'],data_published=digest(data),parent_receipt=sha(ref),
                events=actual,compared=digest(json.dumps(actual,sort_keys=True,separators=(',',':')).encode()),
                pre_load_symbol_observers_only=True,post_load_elf=False,forced_ready=False,admission=0,physical=False)


def run():
    paths=':'.join(str(ROOT/p) for p in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    cmd=['systemd-run','--user','--wait','--pipe','--collect','-p','Nice=19','-p','CPUQuota=100%','-p','MemoryMax=384M',
         '-p','MemorySwapMax=0','-p','RuntimeMaxSec=1050','--working-directory='+str(ROOT),
         'taskset','-c','3','bwrap','--unshare-user','--unshare-pid','--unshare-net','--unshare-uts','--unshare-ipc',
         '--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc','--size',str(112<<20),'--tmpfs','/tmp',
         '--chdir',ROOT,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/usr/local/bin:/usr/bin:/bin','PYTHONPATH='+paths,
         'NPU_EMULATION_TIMEOUT_US=120000000','/usr/bin/python3','-B',Path(__file__).resolve(),'--inner']
    r=subprocess.run(cmd,text=True,capture_output=True,timeout=1070)
    need(r.returncode==0,'Candidate reset failed: '+r.stderr[-5000:])
    rows=[json.loads(s[7:]) for s in r.stdout.splitlines() if s.startswith('RESULT ')]
    need(len(rows)==1,'No unique candidate reset');return rows[0]


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--inner',action='store_true');ap.add_argument('--write',action='store_true');a=ap.parse_args()
    if a.inner:print('RESULT '+json.dumps(inner(),sort_keys=True))
    else:
        data=run();s=json.dumps(data,indent=2,sort_keys=True)+'\n';p=HERE/'BOOT.json'
        if a.write:p.write_text(s)
        else:need(p.read_bytes()==s.encode(),'Reset changed')
        print(json.dumps(dict(code=data['code'],parked=data['events']['parked'],admission=data['admission'],physical=False)))
