"""Fork the same empty, bound guest before generating each independent normal TX notification."""
import argparse
import gc
import json
import os
from pathlib import Path
import sys
import traceback
import struct

import lifecycle as l
import check
import host
import linux_return as linux
import peer
import return_peer as rx

KBUILD=l.S/'current-2cca-kernel-c/kbuild'
RADIO=l.S/'dec03-e5a5-tx3-audit/radio/mt76'
KRESULT='c68f9d9e2c24382b64eecb768131de10d8d2c5e6b25c0c4203c8dd0a8bbfd0ef'


def tx_registers(imgs):
    """Execute the selected MT7996 command-19 and command-33 argument construction."""
    from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM
    from wire import put
    radio=imgs[1];start,size=radio.partition_symbols['__mt7996_npu_hw_init']
    def find(*words):
        data=struct.pack('<'+'I'*len(words),*words)
        pcs=[pc for pc in range(start,start+size-len(data)+1,4)
             if radio.code[pc-radio.base:pc-radio.base+len(data)]==data]
        l.require(len(pcs)==1,'Ambiguous ARM64 queue construction')
        return pcs[0]
    pre=find(0x1105431a,0xd63f00c0)
    entry=find(0xb96be2c1,0x11048300,0x52886013,0x528a6018)
    arm=linux.A;rows=[]
    for hif in (0,0x4000):
        u=Uc(UC_ARCH_ARM64,UC_MODE_ARM);radio.install(u)
        for base,n in ((host.DEV,0x10000),(linux.PROVIDER,4096),(host.STACK,0x4000)):
            u.mem_map(base,n,linux.RW)
        u.mem_map(host.CLEAN,4096,linux.RX_PERM);put(u,linux.PROVIDER+696,host.CLEAN,8)
        u.reg_write(linux.SP,host.STACK+0x3000)
        for k,v in ((21,linux.PROVIDER),(22,host.DEV+0x4000),(24,0x20000000),(25,hif)):u.reg_write(arm[k],v)
        u.emu_start(pre,pre+4,count=1)
        calls=[]
        for core,api,value in ((0,19,0x200d4420),(2,19,0x200d4450+hif),(0,33,8192)):
            u.emu_start(entry if not calls else u.reg_read(arm[30]),host.CLEAN,count=70)
            args=[u.reg_read(r) for r in arm[:6]]
            l.require(u.reg_read(linux.PC)==host.CLEAN and args[:3]==[linux.PROVIDER,core,api] and
                      args[4:]==[4,0xcc0] and l.rd(u,args[3])==value,'Unexpected MT7996 queue command')
            calls.append([core,api,l.rd(u,args[3])]);u.reg_write(arm[0],0)
        rows.append(dict(hif_offset=hif,bar_base=0x20000000,bar_bytes=0x100000,calls=calls))
    return rows


def drivers():
    pkg=json.loads(l.checked(l.RET/'TX4.json','8e916ea9350f082723440e73cc4a34aebf21980483cf5db29d471db6f5fa8b86'))
    radio=json.loads(l.checked(RADIO.parents[1]/'radio-result.json',check.TX3))['products']
    l.checked(KBUILD.parent/'kernel-result.json',KRESULT)
    imgs=host.modules(RADIO,radio,extra_core=(linux.POLL,linux.FILL,linux.FINISH_POLL,'mt76_rx_complete',linux.MASK),
                      extra_radio=(linux.RX,linux.WORK,linux.RESET))
    geometry=linux.partition(imgs,linux.raw_ops(RADIO/'mt7996/mt7996e.ko'))
    kernel=linux.Kernel(KBUILD)
    l.require(geometry==pkg['return_matrix']['geometry'] and kernel.linked==pkg['return_matrix']['kernel_linked_functions'],
              'Changed linked Linux caller or IDR')
    return imgs,geometry,kernel,radio,tx_registers(imgs)


class JoinedReturn(rx.ReturnPeer):
    def __init__(self,h,pins,manifest):
        super().__init__(l.PAIR,pins=pins,manifest_pin=manifest,retry=True)
        self.guest=h
        self.joint_rows=[]

    def receive(self,tokens,*,mode,**kwargs):
        first=not self.joint_rows
        if first:
            stage=self.guest.stop_stage
            if stage in ('private','host'):
                l.require(mode=='stay-busy','Expected a Linux retention case')
                mode='both-busy' if stage=='private' else 'stay-busy'
            elif stage=='inflight':l.require(mode=='ready','Expected one already-issued DMA')
            else:l.require(mode=='both-busy','Expected positive running capacity control')
        # Only the later duplicate in the positive control uses the existing isolated peer.
        result,row=super().receive(tokens,mode=mode,joint=self.guest if first else None,**kwargs)
        self.joint_rows.append(row)
        return result,row


def traffic(h,stage,drv):
    imgs,geometry,kernel,radio,_=drv
    lock=json.loads(l.checked(l.ROOT/'firmware/source-lock.json',l.LOCK))
    code,data=(lock['checked_npu_pair'][k] for k in ('code','data'))
    manifest=json.loads(l.checked(l.RET/'RESET.json',l.RESET))['selected_manifest']
    h.stop_stage=stage
    fw=JoinedReturn(h,(code,data),manifest)
    outgoing=peer.Peer(l.PAIR,pins=(code,data),manifest_pin=manifest)
    retained=stage in ('private','host')
    machine=linux.ReturnPath(kernel,geometry,fw,busy=stage!='inflight',stop_at_reset=retained,observe_copy=stage=='inflight')
    _,row=host.enqueue(imgs,npu=True,group=1,length=4096,mac=False,coherent=False,token=8194,
                       fixed=True,dma_addr=host.BUFFER,mapping_owner=True,complete=outgoing.run,return_path=machine)
    result=row['returned'];w=fw.joint_rows[0]
    if retained:
        l.require(result['reset_errno']==-95 and result['tx_mapping_still_owned'] and result['held_across_watchdog'] and
                  result['unmapped_length']==0 and result['blocked_polls'][0]['token_still_owned'] and
                  w['stage']==stage and w['pending'][0]==int(stage=='private') and w['parked_status']==[255,0,0,1,1],
                  'Missing Linux or firmware owner on closure')
    else:
        l.require(result['unmapped_length']==4096 and result['tx_status_reports']==1 and w['packet_returns']==1
                  and w['host_ids_forwarded']==[8194,24575],'Same warm guest failed a real completion without STOP')
        if stage=='inflight':
            r=w['inflight_stop']
            l.require(r['parked_status']==[255,0,0,1,1] and r['partial_status']==[247,0,0,1,1] and
                      r['completed_copies']==[tuple(r['transfer'])] and result['rx_event_skbs']==1 and
                      [wait['stage'] for wait in result['blocked_polls']]==['dma-before-stop','dma-stopped'],
                      'Incorrect completion order across STOP')
    return dict(stage=stage,host_token=row['token'],dma_address=row['dma_addr'],length=row['length'],
                radio=radio,firmware=w,linux=result,model_hardware=True,physical_dma_retirement=False)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('output',type=Path)
    p.add_argument('stages',nargs='+',choices=('private','host','running','inflight'))
    a=p.parse_args();out=a.output.resolve(strict=True)
    l.require(out.is_relative_to(l.S/'dec03-tx4-stop-ownership') and len(set(a.stages))==len(a.stages) and
              not any((out/(s+'.json')).exists() for s in a.stages),'Expected a fresh output')
    drv=drivers()
    print('Checked kernel, mt76 and IDR',flush=True)
    h,host_client,boot=l.initial(drv[-1][0])
    boot['compiled_driver_layouts']=drv[-1]
    print('Authenticated running epoch',boot['request_base'],flush=True)
    gc.collect()
    l.require(len(list(Path('/proc/self/task').iterdir()))==1,'Guest not at a single-thread fork boundary')
    ok=True
    for stage in a.stages:
        sys.stdout.flush();sys.stderr.flush()
        pid=os.fork()
        if pid==0:
            try:
                r=traffic(h,stage,drv)
                with (out/(stage+'.json')).open('x') as f:json.dump(r,f,indent=2);f.write('\n')
                print('Passed',stage,flush=True)
            except Exception:
                traceback.print_exc();sys.stderr.flush();os._exit(1)
            os._exit(0)
        _,status=os.waitpid(pid,0);ok=ok and os.waitstatus_to_exitcode(status)==0
        l.require(l.words(h.cpu,l.STATE,5)==[1,1,1,1,0] and h.get32(rx.PENDING)==0 and host_client.state[0]==l.C.BOUND,
                  'Child state contaminated the parent')
    l.require(ok,'Some joint scenarios failed; see the per-case exception')
    with (out/'boot.json').open('x') as f:json.dump(boot,f,indent=2);f.write('\n')


if __name__=='__main__':main()
