"""Boot the raw checked pair from this carrier's actual provider publication."""
import argparse
import os
import re
import struct
from types import SimpleNamespace

import capture_caller as cap
import link_radio as link
import caller_peer
import published_boot_state as runtime
from link_radio import digest, get, path_under, read_pinned, require, save

m = runtime.matrix
RAW = runtime.RAW
CALLER = '93f50a679bcb278b21578b271d55d1eeec544ccff80cd07cdc98d590cf65c6ec'
OBSERVER = '7abec7123c3f7172335fcbf60e9163e4d9b3f3b51975de9a8eff8773b708fe33'
NATIVE = '5a74d263eb96642288116c1579a6ac5cd11aaedf9d12338953621d6d5a02a237'


def cohort(profile):
    require(profile in (0,1,2),'Unknown RRO profile')
    e,lockpin,_,_,_,pubdir,_ = cap.inputs()
    d=get(link.link.SCRATCH,'ff3d-compiled-caller-a')
    doc,_=read_pinned(d/'caller.json',CALLER)
    rec=doc['profiles'][profile]
    require(doc['source_lock_sha256']==lockpin and doc['publication_sha256']==cap.PUBLISHED and
            doc['board_dtb_sha256']==e['board_dtb']['sha256'] and rec['profile']==profile,'Wrong current caller')
    f=path_under(d,f'caller-{profile}.bin')
    require(f.stat().st_size==rec['trace_bytes']<=cap.old.LIMIT and digest(f)==rec['trace_sha256'],'Caller changed')
    raw=f.read_bytes()
    first=next(cap.old.frames(raw))
    require(first[1]==m.OPEN,'First step is not OPEN')
    plan=first[3][32:248]
    require(m.digest(plan)==rec['plan_sha256'],'Wrong captured plan')
    early,_=read_pinned(cap.old.HERE/'SYNCED-START.json',cap.old.START_PIN)
    row=early['enrollment'][profile]
    prior,_=read_pinned(cap.old.BASE/f'synced-9fdf-enroll-{profile}-a/result.json',row['result_sha256'])
    require(prior['source_lock_sha256']==cap.PARENT and prior['profile']==profile,'Wrong historical layout expectation')
    ext=prior['rro_enrollment']['extents'];start=prior['rro_open']['sequence']-1
    require(all(rec[k]==v for k,v in cap.old.check(raw,plan,ext,start).items()),'Current caller frame mismatch')
    return e,lockpin,pubdir,rec,raw,plan,prior


def boot(profile):
    require(os.environ.get('NPU_EMULATION_TIMEOUT_US')=='10000000','Use original boot wall budget')
    e,lockpin,pubdir,rec,raw,expected,prior=cohort(profile)
    s=get(link.link.SCRATCH,link.STAGE)
    model=path_under(s,'board-symbols.dtb')
    dt=runtime.verify_dtb(model);require(dt['dtb_sha256']==e['board_dtb']['sha256'],'Wrong board model')
    root=get(s,'native/linux-airoha_an7581/linux-6.18.64')
    code,data=[path_under(pubdir/'nominal',n).read_bytes() for n in ('CODE-copied.bin','DATA-published.bin')]
    published=struct.unpack_from('<12I',data,0x6300)
    require(any(data[0x63a0:0x63a8]),'Empty provider identity')
    provider=path_under(root,'drivers/net/ethernet/airoha/airoha_npu.c')
    fn=runtime.function(provider.read_text(),'airoha_npu_wlan_alloc_tx_buffers_session')
    sizes,=re.findall(r'static const u32 expected\[\]\s*=\s*\{([^}]+)\};',fn)
    tx=[int(n.strip(),0) for n in sizes.split(',')]
    rx=path_under(root,'drivers/net/ethernet/airoha/w1700k/cold-rx-event.h').read_text()
    def constant(n):
        value,=re.findall(r'^#define NPU_COLD_RX_EVENT_'+n+r'\s+([0-9]+)u$',rx,re.M)
        return int(value)
    spans=runtime.layout(dt['pool_window'],dt['pool_size'],dt['pool_alignment'],dt['fixed_npu_regions'],published,
                         tx,constant('COUNT')*constant('STRIDE'))
    fixed=runtime.fixed_reservations(model)
    require(not runtime.placement_conflicts(published[10],dt['pool_size'],fixed) and
            spans==prior['modeled_allocations'],'Current placements conflict or differ from expected layout')
    native,_=read_pinned(link.HERE/'NATIVE-INPUTS.json',NATIVE)
    pair=get(link.link.SCRATCH,'openwrt-upgrade-20261202/checked-pair')
    manifest,_=read_pinned(pair/'manifest.json',native['checked_firmware']['manifest_sha256'])
    for n,sha in (manifest['inputs']|manifest['host_inputs']).items():
        require(digest(path_under(link.ROOT,n))==sha,'Pair input drift: '+n)
    ad=path_under(cap.old.BASE,'sync-9fdf-effect-observer-a/build.json')
    a,_=read_pinned(ad,OBSERVER)
    require(all(digest(path_under(link.ROOT,n))==v for n,v in (a['inputs']|a['headers']).items()),'Observer input drift')
    observer=runtime.native_cold_observer.load_reviewed(ad)
    factory=runtime.native_cold_observer.make_pair_type(m.Pair,observer)
    h,paths,symbols,_=RAW.load(pair,factory=factory,published=(code,data))
    port=runtime.Mailbox(h,spans)
    h.configure_observers(symbols,manifest,code,port.request_alias);h.bss_zero()
    require(not any(lo<=m.DMA<=hi for lo,hi,_ in h.cpu.mem_regions()),'Legacy backing was already mapped')
    h.hart=0;h.cpu.context_restore(h.fresh)
    require(h.reset()==0x8400420a and bytes(h.cpu.mem_read(m.BOOT+32,48))==data[0x6300:0x6330],
            'Guest failed to adopt the published plan')
    session=RAW.composition.boot.SESSION
    before=bytes(h.cpu.mem_read(session,20))
    early=port.message([0x30,10,0])
    require(early['flags']==7 and early['words'][2]==0x457 and bytes(h.cpu.mem_read(session,20))==before,
            'Early Linux version query changed the cold session')
    stale=port.message([0x30,10,0],address=RAW.composition.native.REQUEST)
    require(stale['flags']==3 and not stale['reads'] and not stale['callbacks'],'Stale mailbox accepted')
    host=RAW.composition.control.Host(paths)
    require(RAW.composition.control.exchange(host,port)[0]==RAW.composition.control.ACCEPTED,'DISCOVER failed')
    version=port.message([0x30,10,0])
    require(version['flags']==7 and version['words'][2]==early['words'][2],'Version changed after DISCOVER')
    setup=RAW.composition.boot.setup(port,run_clear=True);RAW.composition.control.advance(host,port)
    h.finish_coordinator()
    workers=[h.worker(i) for i in range(1,8)]
    h.on_core0()
    require(RAW.composition.control.exchange(host,port)[0]==RAW.composition.control.ACCEPTED and
            host.state[0]==RAW.composition.control.PARKED and host.state[10]==255 and
            [h.get32(m.STATE+20+4*i) for i in range(8)]==[1]*8,'Guest did not park all harts')
    denied=[port.message(msg)['flags'] for msg in ([0x10,1,1536],[0x12,1,1024],[0x1a,1,512])]
    require(denied==[3]*3,'Unexpected strict admission')
    commands=[(0x1f,0x100,0x20000000),(0x1f,0x101,0x100000)]+[
        (0x1f,0x102+i,ext['dma']) for i,ext in enumerate(spans[:8])]+[(0x1f,0x110,spans[8]['dma'])]+[
        (0x1f,0x10a+i,ext['dma']) for i,ext in enumerate(spans[9:])]
    for cmd in commands:runtime.cold_client_native.exchange(host,port,cmd)
    h.check_hooks()
    require(bytes(h.cpu.mem_read(m.BOOT+32,48))==data[0x6300:0x6330] and port.accesses['read'] and port.accesses['write'],
            'Mailbox or published plan lost')
    server=m.words(bytes(h.cpu.mem_read(session,20)))
    identity=[0x11223344,0xdeadbeef,0x55667788,0x9abcdef0,*server[:4],1,profile]
    plan=m.packed(identity+[v for i in (*range(8),*range(9,15),8) for v in (spans[i]['dma'],spans[i]['bytes'])]+
                  list(published)+[0x20000000,0x100000])
    require(plan==expected and m.next_sequence(h)==rec['terminal_sequence']-rec['frames']+1,
            'Actual guest state does not match captured caller OPEN')
    h.install_block_hook()
    proof=dict(source_lock_sha256=lockpin,caller_receipt_sha256=CALLER,caller=rec['trace_sha256'],profile=profile,
               publication_sha256=cap.PUBLISHED,code_sha256=m.digest(code),published_data_sha256=m.digest(data),
               provider_sha256=digest(provider),manifest_sha256=digest(pair/'manifest.json'),board_dtb_sha256=dt['dtb_sha256'],
               adapter_sha256=OBSERVER,harts_parked=1+len(workers),bootstrap_steps=len(setup),cold_frames=commands,
               modeled_allocations=spans,modeled_pool_base=published[10],pool_bytes=dt['pool_size'],published_plan=list(published),
               early_version=early['words'][2],early_session_unchanged=True,stale_mailbox_refused=True,strict_denials=denied,
               raw_reset=True,synthetic_postload_plan_writes=False,original_boot_wall_us=10000000,hardware=False)
    return SimpleNamespace(h=h,port=port,spans=spans,plan=plan,dt=dt,proof=proof,
                           broker=RAW.image.symbols(symbols['rro-wire'])['npu_emulation_rro_session_state']),raw,prior


def execute(profile, phase, name):
    out=link.link.output_name(link.link.SCRATCH,name);out.mkdir()
    try:
        state,raw,prior=boot(profile)
        result=None
        if phase!='boot':
            binary,_=m.build_oracle(out);classic=m.Oracle(binary,state.plan,out)
            okay=False
            try:
                seq=prior['rro_open']['sequence']
                w,j=classic.request(m.OPEN,seq)
                frame=next(cap.old.frames(raw))
                require(w==frame[3] and j==frame[4],'Independent C OPEN differs')
                okay=True
            finally:classic.close(okay)
            result=caller_peer.drive(state,out,raw,prior['rro_enrollment']['extents'],classic.layout,phase)
        save(out/'result.json',dict(**state.proof,phase=phase,result=result,helper_sha256=digest(link.HERE/'published_runtime.py')))
        print('Verified guest',profile,phase,digest(out/'result.json'),flush=True)
    except Exception as err:
        save(out/'failure.json',dict(profile=profile,phase=phase,error=repr(err),passed=False))
        raise


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile',required=True,type=int,choices=range(3))
    parser.add_argument('--phase',required=True,choices=('boot','first-next','activation'))
    parser.add_argument('--name',required=True)
    a=parser.parse_args();execute(a.profile,a.phase,a.name)
