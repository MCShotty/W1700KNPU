"""Execute the selected provider's INODE selector routing, without a radio or any firmware reply."""
from hashlib import sha256
import json
from pathlib import Path
from elftools.elf.elffile import ELFFile
import unicorn as uc
from unicorn import arm64_const as arm

ROOT=Path(__file__).resolve().parents[3]
KO=ROOT/'.local/npu-build-scratch/native-c2/dec03-tx4-rro-close/kbuild-a/corrected/airoha_npu.ko'
PIN='b25e74a7abd43348317c1356d74d49fc26919f8a718bbec226470bfc6da20e29'


def verify():
    if sha256(KO.read_bytes()).hexdigest()!=PIN:raise ValueError('Wrong provider object')
    with KO.open('rb') as fd:
        e=ELFFile(fd);t=e.get_section_by_name('.text');raw=t.data();sy=e.get_section_by_name('.symtab')
        names=('airoha_npu_wlan_msg_send_session','airoha_npu_wlan_cold_command','airoha_npu_wlan_msg_send')
        targets=[0x100000+sy.get_symbol_by_name(n)[0]['st_value'] for n in names]
    data=0x200000;end=0x2f0000;stack=data+0x8000;entry,cold,legacy=targets;out=[]
    for checked,selector in ((1,4),(1,2),(1,7),(0,4)):
        u=uc.Uc(uc.UC_ARCH_ARM64,uc.UC_MODE_ARM);u.mem_map(0x100000,(len(raw)+4095)&~4095,5)
        u.mem_write(0x100000,raw);u.mem_map(data,0x10000,3);u.mem_map(end,4096,5)
        u.mem_write(data+1242,bytes([checked]));u.reg_write(arm.UC_ARM64_REG_SP,stack);u.reg_write(arm.UC_ARM64_REG_LR,end)
        for i,v in enumerate((data,selector,24,data+2048,4,3264)):u.reg_write(getattr(arm,'UC_ARM64_REG_X'+str(i)),v)
        for pc in (cold,legacy):u.hook_add(uc.UC_HOOK_CODE,lambda vm,*_:vm.emu_stop(),begin=pc,end=pc)
        u.emu_start(entry,end,count=300,timeout=1000000);pc=u.reg_read(arm.UC_ARM64_REG_PC)
        if checked and selector==4:
            if pc!=end or u.reg_read(arm.UC_ARM64_REG_X0)&0xffffffff!=0xffffffea or u.reg_read(arm.UC_ARM64_REG_SP)!=stack:
                raise ValueError('Checked SET4 did not return EINVAL before a transfer')
            out.append(dict(checked=True,selector=selector,route='returns-before-transport',rc=-22))
        else:
            want=cold if checked else legacy
            if pc!=want or u.reg_read(arm.UC_ARM64_REG_X1)!=(0x10|selector if checked else selector):
                raise ValueError('Incorrect checked/legacy route')
            out.append(dict(checked=bool(checked),selector=selector,route='cold' if checked else 'legacy',rc=None))
    return dict(provider=PIN,cases=out,transport_executed=False,physical=False)


if __name__=='__main__':print(json.dumps(verify(),sort_keys=True))
