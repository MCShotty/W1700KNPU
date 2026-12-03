"""Qualify the selected normal W1700K TXFREE ABI without touching the board or a compiler."""
import argparse
import gc
import hashlib
import json
from pathlib import Path
import sys

import linux_return as linux
import host
import peer
from return_peer import HARDWARE_COUNT, ReturnPeer
from wire import CODE, DATA, R, RX, RW, STOP, CHECKED, checked, put, rd, require
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
from unicorn import riscv_const as rv

ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
LOCK='0bc1bb2f7b2e4914fe4ce8a01b2f66f92272a6640272872e32b4e2f3c0b79f8e'
TX3='6103636e2731f5efccfc66a2d361369a63911fd839f9f4a8b0a99b427e1c5f3f'
COLD='eb49c921eb8330dc723563c1539a38bec353cb22996327b0f87e5d2be2fcb5ef'


def original_partition(pair,originals,geometry,manifest_pin):
    manifest=json.loads(checked(pair/'manifest.json',manifest_pin))
    code,data=[checked(originals/('en7581_MT7996_npu_'+name+'.bin'),manifest['original'][key+'_sha256'])
               for name,key in [('rv32','code'),('data','data')]]
    row,=[r for r in manifest['hooks'] if r['site']==CODE+0xdfd0]
    require(row['symbol']=='npu_emulation_tx_token' and row['before']==code[0xdfd0:0xdfd4].hex(),
            'Current firmware does not wrap the original token store')
    u=Uc(UC_ARCH_RISCV,UC_MODE_RISCV32)
    for addr,n,perm in [(CODE,(len(code)+4095)&~4095,RX),(DATA,0x10000,RW),(STOP,4096,RX),(0x45000000,4096,RW)]:
        u.mem_map(addr,n,perm)
    u.mem_write(CODE,code);u.mem_write(DATA,data);u.emu_start(CODE+0x18,CODE+0x20,count=2)
    addr=u.reg_read(R[3])-2024;value=geometry['command'][-1]['value']
    before=rd(u,addr);writes=[]
    def logger(vm,pc,size,unused):vm.reg_write(rv.UC_RISCV_REG_PC,vm.reg_read(R[1]))
    def store(vm,kind,target,width,v,unused):writes.append([vm.reg_read(rv.UC_RISCV_REG_PC),target,width,v])
    u.hook_add(UC_HOOK_CODE,logger,begin=CODE+0x48f4,end=CODE+0x48f4)
    u.hook_add(UC_HOOK_MEM_WRITE,store,begin=DATA,end=DATA+0xffff)
    for r,v in ((R[2],0x45000f00),(R[1],STOP),(R[10],value)):u.reg_write(r,v)
    u.emu_start(CODE+0xdfb0,STOP,count=1000)
    require(u.reg_read(rv.UC_RISCV_REG_PC)==STOP and writes==[[row['site'],DATA+0xbc0,4,HARDWARE_COUNT]]
            and rd(u,addr)==value and before==28672,'Original RV32 partition setter')
    prior=ROOT/'research/checkpoints/2026-10-10-npu-cold-tx/raw.json'
    old=json.loads(checked(prior,COLD));command=old['authenticated_cold_prefix'][-1]
    require(old['passed'] and command['request'][11:14]==[16,33,value] and command['output']==value
            and command['reply']['flags']==7,'Historical cold receipt does not establish the partition')
    return dict(original_preimage=before,original_writer=writes[0],current_checked_hook=row['symbol'],
                historical_authenticated_command_sha256=COLD,current_cold_boot_executed=False)


def verify(pair,kbuild,radio,project=ROOT,*,lock_pin=LOCK,firmware=CHECKED,manifest_pin=peer.MANIFEST,
           retry=False,originals=None):
    require(__debug__,'Native kernel readback requires assertions enabled')
    lock=project/'firmware/source-lock.json'
    checked(lock,lock_pin)
    product=json.loads(checked(radio.parents[1]/'radio-result.json',TX3))
    require(product['lock']==LOCK,'Wrong tx3 radio receipt')
    require(hashlib.sha256((kbuild.parent/'kernel-result.json').read_bytes()).hexdigest()==
            'c68f9d9e2c24382b64eecb768131de10d8d2c5e6b25c0c4203c8dd0a8bbfd0ef','Wrong Linux build')
    return driver_cases(pair,kbuild,radio,pins=product['products'],lock_pin=lock_pin,firmware=firmware,
                        manifest_pin=manifest_pin,retry=retry,originals=originals)


def driver_cases(pair,kbuild,radio,*,pins,lock_pin,firmware,manifest_pin,retry,originals):
    """Run the same guest matrix after the caller binds these modules to their producer."""
    require(__debug__,'Native kernel readback requires assertions enabled')
    out=peer.Peer(pair,pins=firmware,manifest_pin=manifest_pin)
    incoming=ReturnPeer(pair,pins=firmware,manifest_pin=manifest_pin,retry=retry)
    images=host.modules(radio,pins,extra_core=(linux.POLL,linux.FILL,linux.FINISH_POLL,'mt76_rx_complete',linux.MASK),
                        extra_radio=(linux.RX,linux.WORK,linux.RESET))
    geometry=linux.partition(images,linux.raw_ops(radio/'mt7996/mt7996e.ko'))
    orig=original_partition(pair,originals or pair.parents[1]/'originals',geometry,manifest_pin)
    kernel=linux.Kernel(kbuild)
    rows=[]
    for group,length,coherent,token,pressure,reset in (
            (0,33,True,8192,False,False),(1,1500,True,8193,True,False),
            (0,4095,False,8192,False,False),(1,4096,False,8194,True,False),
            (0,6143,True,8193,False,False),(1,8191,False,8192,True,False),
            (0,1500,True,8192,True,True)):
        machine=linux.ReturnPath(kernel,geometry,incoming,busy=pressure,stop_at_reset=reset)
        addr=0xffffffff-length+1 if length==8191 else host.BUFFER
        _,row=host.enqueue(images,npu=True,group=group,length=length,mac=length==33,coherent=coherent,token=token,
                           fixed=True,dma_addr=addr,mapping_owner=True,complete=out.run,return_path=machine)
        rows.append(row);gc.collect()
    idle={mode:incoming.receive([8192],mode=mode)[1] for mode in ('empty','no-replacement')}
    # Confirm upper host ID and the boundary on either side in an actual checked mixed notification.
    _,edge=incoming.receive([0,8191,8192,24575])
    require(edge['firmware_ids_returned']==[0,8191] and edge['host_ids_forwarded']==[8192,24575],'Boundary classification')
    return dict(source_lock=lock_pin,radio=pins,kernel_objects={n:p.sha256 for n,p in kernel.parts.items()},
                kernel_linked_functions=kernel.linked,geometry=geometry,original=orig,firmware_idle=idle,edge=edge,
                rows=rows,checked_firmware=manifest_pin,physical_dma_retirement=False,hardware=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for name in ('pair','kbuild','radio','output'):cli.add_argument(name,type=Path)
    cli.add_argument('--project',type=Path,default=ROOT,help='Project checkout owning the tx3 source lock')
    a=cli.parse_args();result=verify(a.pair.resolve(),a.kbuild.resolve(),a.radio.resolve(),a.project.resolve())
    with a.output.open('x') as f:json.dump(result,f,sort_keys=True,indent=2);f.write('\n')
    print('Verified',len(result['rows']),'linked TX/return cases and',len(result['kernel_linked_functions']),'Linux functions.')
