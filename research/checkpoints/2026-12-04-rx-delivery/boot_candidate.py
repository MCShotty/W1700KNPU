"""Cold-start the checked C-loader candidate outputs; use parent ELFs only for native observer layout."""
from hashlib import sha256
import argparse
import importlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import candidate as cand
from candidate import HERE, ROOT, get, i, need, sha
import test_npu_raw_pair as raw
from test_provider_plan_native import ProviderRequest
from test_bootstrap_native import BOOT, PLAN, ADM
from emulation_layout import STATE

WIRE={'cold-tx':'tx_wire_native','cold-descriptor':'descriptor_wire_native','cold-tx-buffer':'tx_buffer_wire_native',
      'cold-rx-event':'rx_event_wire_native','cold-txdone':'txdone_wire_native','cold-rx-pcie':'rx_pcie_wire_native',
      'cold-pcie-tail':'pcie_tail_wire_native','cold-inode':'inode_wire_native'}


def inner():
    cg=Path('/sys/fs/cgroup')/Path('/proc/self/cgroup').read_text().strip().split('::',1)[1].lstrip('/')
    need(os.statvfs('/').f_flag&os.ST_RDONLY and (cg/'memory.swap.max').read_text().strip()=='0' and
         int((cg/'memory.max').read_text())<=384<<20,'Use the bounded read-only launcher')
    with tempfile.TemporaryDirectory(dir='/tmp') as t:
        tmp=Path(t);parent,new,meta=cand.build(tmp);_,published,loader=cand.publication(tmp,parent,new)
    code,data=published;image=cand.image;peer=raw.composition;manifest=get(i['RAW']/'manifest.json')
    plan=data[0x6300:0x6330];identity=data[0x63a0:0x63a8];request,size=struct.unpack('<II',plan[40:48])
    need(cand.digest(code)==meta['code'] and cand.digest(data)==loader['rows']['candidate']['runtime_data'] and
         size==256 and any(identity) and request!=peer.native.REQUEST and data[0x6380:0x6394]==bytes(20),
         'Wrong actually published pair or loader plan')
    def physical(rel):
        p=i['RAW']/(ROOT/rel).relative_to(i['LOGICAL'])
        need(p.resolve(strict=True).is_relative_to(i['RAW']),'Unbound symbol or host helper');return p
    files={k:physical(path) for k,path in manifest['symbol_files'].items()}
    need(all(sha(p)==manifest['components'][k]['sha256'] for k,p in files.items()) and
         all(sha(physical(p))==v for p,v in manifest['host_inputs'].items()),'Wrong selected helper or ELF')
    paths=[physical(p) for p in manifest['host_files']]+[files['base']]
    parts={k:p for k,p in files.items() if k not in {*WIRE,'cold-pages','rx-stats','cold-packets'}}
    h=ProviderRequest(paths,parts,request=request)
    h.install(files['cold-pages']);h.install_rx(files['rx-stats']);h.install_packet(files['cold-packets'])
    for k,n in WIRE.items():
        mod=raw.tx_wire if k=='cold-tx' else importlib.import_module(n)
        mod.install(h,files[k])
    # Discard observer construction memory before the first reset. No ELF installation, plan, identity,
    # session, or IRQ fixture writes to CODE/DATA take place after the two loader copies.
    h.cpu.mem_write(image.CODE,b'\xcc'*image.CODE_LIMIT);h.cpu.mem_write(image.SRAM,b'\xcc'*0x8000)
    h.cpu.mem_write(image.CODE,code);h.cpu.mem_write(image.SRAM,data)
    h.cpu.ctl_remove_cache(image.CODE,image.CODE+image.CODE_LIMIT)
    need(bytes(h.cpu.mem_read(image.CODE,image.CODE_LIMIT))==code+b'\xcc'*(image.CODE_LIMIT-len(code)) and
         bytes(h.cpu.mem_read(image.SRAM,0x8000))==data+b'\xcc'*(0x8000-len(data)),'Extra memory at entry')
    gates=image.symbols(files['cold-rings']);h.raw_cold_ring_gate=(gates['w1700k_cold_ring_gate'],gates['w1700k_cold_ring_irq_window'])
    h.check_hooks();h.hart=0;h.cpu.context_restore(h.fresh)
    need(h.reset()==0x8400420a and bytes(h.cpu.mem_read(BOOT+32,48))==plan and bytes(h.cpu.mem_read(PLAN,48))==plan and
         bytes(h.cpu.mem_read(peer.boot.SESSION,8))==identity,'Coordinator did not adopt real loader plan/identity')
    v=h.message([0x30,10,0])
    need(v['flags']==7 and v['words'][2]==0x457 and not h.get32(peer.boot.SESSION+8) and
         not h.get32(peer.boot.SESSION+12),'Invalid pre-discovery version or session')
    denied=h.message([0x30,10,0],address=peer.native.REQUEST)
    host=peer.control.Host(paths);need(peer.control.exchange(host,h)[0]==peer.control.ACCEPTED,'Discovery failed')
    need(h.message([0x30,10,0])['words'][2]==0x457,'Lost version after session admission')
    setup=peer.boot.setup(h,run_clear=True);peer.control.advance(host,h);h.finish_coordinator()
    workers=[h.worker(hart) for hart in range(1,8)];h.on_core0()
    need(peer.control.exchange(host,h)[0]==peer.control.ACCEPTED,'Worker query failed')
    parked=[h.get32(STATE+20+4*hart) for hart in range(8)]
    strict=[h.message(frame) for frame in ([0x10,1,1536],[0x12,1,1024],[0x1a,1,512])]
    observed=dict(parked=parked,workers=workers,fixture_denial=denied,strict_denials=strict,setup=setup,version_before_discover=v)
    baseline=i['PAIR']/'boot/rx-standard/result.json';parent_boot=get(baseline)
    need(all(parent_boot[k]==v for k,v in observed.items()) and parked==[1]*8 and h.get32(ADM+4)==0 and
         cand.digest(bytes(h.cpu.mem_read(cand.ENTRY,308)))==cand.BODY and
         bytes(h.cpu.mem_read(cand.SITE,4))==bytes.fromhex(meta['hook']),'Candidate boot diverged or was overwritten')
    h.check_hooks()
    return dict(parent_reset_receipt=sha(baseline),code=meta['code'],raw_data=meta['data'],published_data=cand.digest(data),
                source_lock_for_parent_only=meta['parent']['lock'],experimental=True,synthetic_plan_or_identity=False,
                post_load_elf_injection=False,parked=parked,strict_denials=len(strict),pre_discovery_version=v['words'][2],
                setup_exchanges=len(setup),workers=workers,compared_fields={k:sha256(json.dumps(v,sort_keys=True,
                separators=(',',':')).encode()).hexdigest() for k,v in observed.items()},admission=0,physical=False)


def run():
    paths=':'.join(str(ROOT/x) for x in ('tools','tests','tests/npu','.local/npu-reset/python-lib'))
    command=['systemd-run','--user','--wait','--pipe','--collect','-p','Nice=19','-p','CPUQuota=100%',
             '-p','MemoryMax=384M','-p','MemorySwapMax=0','-p','RuntimeMaxSec=1050','--working-directory='+str(ROOT),
             'taskset','-c','1','bwrap','--unshare-user','--unshare-ipc','--unshare-pid','--unshare-net','--unshare-uts',
             '--die-with-parent','--ro-bind','/','/','--dev','/dev','--proc','/proc',
             '--size',str(112<<20),'--tmpfs','/tmp','--chdir',ROOT,'/usr/bin/env','-i','HOME=/tmp','LC_ALL=C',
             'PATH=/usr/local/bin:/usr/bin:/bin','PYTHONPATH='+paths,'NPU_EMULATION_TIMEOUT_US=120000000',
             '/usr/bin/python3','-B',Path(__file__).resolve(),'--inner']
    # The journal belongs to systemd. Only parse the one explicit JSON result from the guest.
    res=subprocess.run(command,text=True,stdout=subprocess.PIPE,check=True,timeout=1075)
    rows=[json.loads(v[7:]) for v in res.stdout.splitlines() if v.startswith('RESULT ')]
    need(len(rows)==1,'Missing unique candidate reset receipt');return rows[0]


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--inner',action='store_true');ap.add_argument('--write',action='store_true')
    args=ap.parse_args()
    if args.inner:print('RESULT '+json.dumps(inner(),sort_keys=True))
    else:
        result=run();out=HERE/'BOOT.json';raw_json=json.dumps(result,sort_keys=True,indent=2)+'\n'
        if args.write:out.write_text(raw_json)
        else:need(out.read_bytes()==raw_json.encode(),'Reset receipt mismatch')
        print(json.dumps({k:result[k] for k in ('code','parked','setup_exchanges','strict_denials','experimental')}))
