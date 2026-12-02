"""Drive r38721's actual published RV32 firmware from its own captured MT7996 initializer under emulation."""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
from types import SimpleNamespace

from caller import AREA, BOARD, HISTORY, HOST, KDIR, LOCK, MANIFEST, MT, PAIR, PAIR_PIN, PUBLISHED, SAFE, SRC, cap
from caller import digest, known, need, predecessor_inputs, publication, room, save
from publication import BWRAP, PARENT, PUBLIC
import caller_peer
import published_boot_state as rt

CALLER='7cc708652bfdc3d4a2f103c910aa27718b6eeb9cd46b8a8c8c4790acf981cef6'
OBSERVER='7abec7123c3f7172335fcbf60e9163e4d9b3f3b51975de9a8eff8773b708fe33'
m=rt.matrix
RAW=rt.RAW


def boot(p):
    pub,ld=publication();parent=AREA/'current-callers-a'
    caller=json.loads(known(parent/'result.json',CALLER).read_bytes());rec=caller['profiles'][p]
    need(caller['source_lock_sha256']==LOCK and caller['publication_sha256']==PUBLISHED and caller['pair_sha256']==PAIR_PIN
         and rec['profile']==p and caller['source']=={n:digest(MT/n) for n in cap.FILES},'Caller does not match selected publication/source')
    trace=known(parent/f'caller-{p}.bin',rec['trace_sha256']);need(trace.stat().st_size==rec['trace_bytes']<=cap.old.LIMIT,'Wrong trace size')
    raw=trace.read_bytes();first=next(cap.old.frames(raw));need(first[1]==m.OPEN,'First caller operation is not OPEN')
    expected=first[3][32:248];seed,prior,_=predecessor_inputs(p);ext=prior['rro_enrollment']['extents'];start=prior['rro_open']['sequence']-1
    need(rec['plan_sha256']==m.digest(expected) and all(rec[k]==v for k,v in cap.old.check(raw,expected,ext,start).items()),'Wrong frame sequence')
    dtb=known(parent/'board.dtb',BOARD);dt=rt.verify_dtb(dtb);need(dt['dtb_sha256']==BOARD,'Wrong board')
    code,data=[known(pub/n,ld['publication_output'][n]).read_bytes() for n in ('CODE-copied.bin','DATA-published.bin')]
    published=struct.unpack_from('<12I',data,0x6300)
    provider=KDIR/'drivers/net/ethernet/airoha/airoha_npu.c'
    fn=rt.function(provider.read_text(),'airoha_npu_wlan_alloc_tx_buffers_session')
    sizes,=re.findall(r'static const u32 expected\[\]\s*=\s*\{([^}]+)\};',fn)
    rx=(KDIR/'drivers/net/ethernet/airoha/w1700k/cold-rx-event.h').read_text()
    def value(n):
        result,=re.findall(r'^#define NPU_COLD_RX_EVENT_'+n+r'\s+([0-9]+)u$',rx,re.M)
        return int(result)
    spans=rt.layout(dt['pool_window'],dt['pool_size'],dt['pool_alignment'],dt['fixed_npu_regions'],published,
                    [int(v.strip(),0) for v in sizes.split(',')],value('COUNT')*value('STRIDE'))
    need(list(published)==seed['published_plan'] and spans==prior['modeled_allocations'] and
         not rt.placement_conflicts(published[10],dt['pool_size'],rt.fixed_reservations(dtb)),'Current model violates actual board bounds')
    manifest=json.loads(known(PAIR/'manifest.json',MANIFEST).read_bytes())
    for n,v in (manifest['inputs']|manifest['host_inputs']).items():known(HOST/n,v)
    build=known(cap.old.BASE/'sync-9fdf-effect-observer-a/build.json',OBSERVER);meta=json.loads(build.read_bytes())
    for n,v in (meta['inputs']|meta['headers']).items():known(HOST/n,v)
    observer=rt.native_cold_observer.load_reviewed(build);factory=rt.native_cold_observer.make_pair_type(m.Pair,observer)
    h,paths,symbols,_=RAW.load(PAIR,factory=factory,published=(code,data));port=rt.Mailbox(h,spans)
    h.configure_observers(symbols,manifest,code,port.request_alias);h.bss_zero()
    need(not any(lo<=m.DMA<=hi for lo,hi,_ in h.cpu.mem_regions()),'Legacy DMA mapping present before reset')
    h.hart=0;h.cpu.context_restore(h.fresh)
    need(h.reset()==0x8400420a and bytes(h.cpu.mem_read(m.BOOT+32,48))==data[0x6300:0x6330],'Raw reset did not adopt real provider DATA')
    session=RAW.composition.boot.SESSION;before=bytes(h.cpu.mem_read(session,20))
    early=port.message([0x30,10,0]);stale=port.message([0x30,10,0],address=RAW.composition.native.REQUEST)
    need(early['flags']==7 and early['words'][2]==0x457 and bytes(h.cpu.mem_read(session,20))==before and
         stale['flags']==3 and not stale['reads'] and not stale['callbacks'],'Wrong pre-discovery mailbox/version behavior')
    host=RAW.composition.control.Host(paths)
    need(RAW.composition.control.exchange(host,port)[0]==RAW.composition.control.ACCEPTED,'DISCOVER failed')
    version=port.message([0x30,10,0]);need(version['flags']==7 and version['words'][2]==early['words'][2],'Version changed')
    setup=RAW.composition.boot.setup(port,run_clear=True);RAW.composition.control.advance(host,port);h.finish_coordinator()
    workers=[h.worker(i) for i in range(1,8)];h.on_core0()
    need(RAW.composition.control.exchange(host,port)[0]==RAW.composition.control.ACCEPTED and host.state[0]==RAW.composition.control.PARKED and
         host.state[10]==255 and [h.get32(m.STATE+20+4*i) for i in range(8)]==[1]*8,'Not all harts parked')
    denied=[port.message(msg)['flags'] for msg in ([0x10,1,1536],[0x12,1,1024],[0x1a,1,512])]
    need(denied==[3]*3,'Strict admission changed')
    commands=[(0x1f,0x100,0x20000000),(0x1f,0x101,0x100000)]+[(0x1f,0x102+i,r['dma']) for i,r in enumerate(spans[:8])]+[
        (0x1f,0x110,spans[8]['dma'])]+[(0x1f,0x10a+i,r['dma']) for i,r in enumerate(spans[9:])]
    for cmd in commands:rt.cold_client_native.exchange(host,port,cmd)
    h.check_hooks()
    need(bytes(h.cpu.mem_read(m.BOOT+32,48))==data[0x6300:0x6330] and port.accesses['read'] and port.accesses['write'],'Publication or mailbox changed')
    server=m.words(bytes(h.cpu.mem_read(session,20)))
    plan=m.packed([0x11223344,0xdeadbeef,0x55667788,0x9abcdef0,*server[:4],1,p]+
                  [v for i in (*range(8),*range(9,15),8) for v in (spans[i]['dma'],spans[i]['bytes'])]+list(published)+[0x20000000,0x100000])
    need(plan==expected and m.next_sequence(h)==first[0],'Guest and actual caller disagree at OPEN')
    h.install_block_hook()
    proof=dict(source_lock_sha256=LOCK,pair_sha256=PAIR_PIN,publication_sha256=PUBLISHED,caller_sha256=CALLER,
               observer_sha256=OBSERVER,profile=p,harts_parked=1+len(workers),bootstrap_steps=len(setup),cold_frames=len(commands),
               early_version=early['words'][2],strict_denials=denied,plan_sha256=m.digest(plan),trace_sha256=rec['trace_sha256'],
               model_dtb_sha256=BOARD,pool_bytes=dt['pool_size'],raw_reset=True,synthetic_postload_plan_writes=False,
               boot_wall_us=10000000,physical_dma=False,hardware=False)
    return SimpleNamespace(h=h,port=port,spans=spans,plan=plan,dt=dt,proof=proof,
               broker=RAW.image.symbols(symbols['rro-wire'])['npu_emulation_rro_session_state']),raw,prior


def inside(name,p,phase,identity):
    out=AREA/name;info=out.stat()
    need(identity==f'{info.st_dev}:{info.st_ino}' and bool(os.statvfs('/').f_flag&os.ST_RDONLY) and
         os.environ.get('NPU_EMULATION_TIMEOUT_US')=='10000000','Not an isolated audited guest run')
    dest=out/f'profile-{p}';dest.mkdir();state,trace,geom=boot(p)
    binary,_=m.build_oracle(dest);classic=m.Oracle(binary,state.plan,dest);okay=False
    try:
        seq=geom['rro_open']['sequence'];w,j=classic.request(m.OPEN,seq);f=next(cap.old.frames(trace))
        need(w==f[3] and j==f[4],'Independent C oracle rejected captured OPEN');okay=True
    finally:classic.close(okay)
    result=caller_peer.drive(state,dest,trace,geom['rro_enrollment']['extents'],classic.layout,phase)
    save(dest/'result.json',dict(**state.proof,result=result))


def run(name,profiles,phase,wait):
    budget=room(wait);out=AREA/name;out.mkdir(mode=0o700);save(out/'admission.json',budget);stat=out.stat()
    pair=AREA/'current-pair-a';buf=pair/'logical'
    box=[known(HOST/'.local/npu-bwrap-xino-20261021/bin/bwrap',BWRAP),'--unshare-all','--die-with-parent','--ro-bind','/','/',
         '--tmpfs','/tmp','--proc','/proc','--dev','/dev','--ro-bind',buf,PARENT,'--ro-bind',pair/'originals',PARENT/PUBLIC,'--bind',out,out]
    for n in ('tools','firmware','tests'):box+=['--ro-bind',SRC/n,HOST/n]
    env=dict(PATH='/usr/local/bin:/usr/bin:/bin',HOME='/tmp',LC_ALL='C',PYTHONDONTWRITEBYTECODE='1',NPU_EMULATION_TIMEOUT_US='10000000',
             PYTHONPATH=os.pathsep.join(str(HOST/x) for x in ('tools','tests','tests/npu','.local/npu-reset/python-lib')))
    rows=[]
    for p in profiles:
        with (out/f'profile-{p}.log').open('xb') as log:
            rc=subprocess.run(box+['--chdir',HOST,'/usr/bin/python3','-B',Path(__file__).resolve(),name,'--profile',str(p),'--phase',phase,
                                   '--inside',f'{stat.st_dev}:{stat.st_ino}'],env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=3600)
        need(rc.returncode==0,'Raw profile did not finish: '+str(p))
        path=out/f'profile-{p}/result.json';r=json.loads(path.read_bytes())
        need(r['profile']==p and r['source_lock_sha256']==LOCK and r['harts_parked']==8 and r['result']['phase']==phase and
             r['result']['raw_firmware_executed'] and not r['result']['physical_dma_retirement'] and
             digest(out/f'profile-{p}/caller-rpc.jsonl')==r['result']['transcript_sha256'],'Profile transcript incomplete')
        rows.append(dict(profile=p,result_sha256=digest(path),operations=r['result']['operations'],terminal_sequence=r['result']['terminal_sequence'],
                         complete_pool_checks=r['result']['checks'],rolling_sha256=r['result']['rolling_sha256']))
    save(out/'result.json',dict(source_lock_sha256=LOCK,pair_sha256=PAIR_PIN,caller_sha256=CALLER,publication_sha256=PUBLISHED,
         phase=phase,profiles=rows,raw_firmware_executed=True,full_reset_matrix=False,world_modules_bound=False,hardware=False))
    print('Real published guests:',digest(out/'result.json'),flush=True)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('name');a.add_argument('--profile',choices=(0,1,2),type=int)
    a.add_argument('--phase',choices=('first-next','activation'),default='first-next');a.add_argument('--wait-admission',type=int,default=0)
    a.add_argument('--inside');args=a.parse_args()
    need(SAFE.fullmatch(args.name) and 0<=args.wait_admission<=900,'Invalid run')
    if args.inside:inside(args.name,args.profile,args.phase,args.inside)
    else:run(args.name,range(3) if args.profile is None else [args.profile],args.phase,args.wait_admission)
