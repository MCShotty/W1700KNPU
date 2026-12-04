"""Resolve the retail copy-controller resource and check the stock CPU driver's actual use of it."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import arm64_const as arm
from test_firmware_gdma import Kernel, KERNEL_SHA

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
IMAGE=ROOT/'.local/legacy-firmware/WXK001-05.00.30.82.bin'
IMAGE_PIN='33b3f9238ba18c2b7f49a1f174692357e078afa57f96b0c09abf63b3ed052051'
SQ=3565872
API={'SET_GDMA_CONFIG','SET_GDMA_CT0','CLEAR_GDMA_DONE','WAIT_GDMA_DONE','GET_GDMA_SA','GET_GDMA_CT0',
     'GET_GDMA_DA','GET_GDMA_CT1','IS_GDMA_DONE','get_gdma_data','set_gdma_data','set_GDMA_enable_bit',
     'get_gdma_dev','get_gdma_base'}


def need(ok,why):
    if not ok:raise ValueError(why)


def fdt(blob,at):
    magic,size=struct.unpack_from('>II',blob,at)
    need(magic==0xd00dfeed and 40<=size<=len(blob)-at,'Wrong device-tree boundary')
    return blob[at:at+size]


def prop(path,node,name,kind='s'):
    return subprocess.check_output(['fdtget','-t',kind,path,node,name],text=True,timeout=10).strip()


def stock(tmp):
    raw=IMAGE.read_bytes();need(sha256(raw).hexdigest()==IMAGE_PIN and raw[SQ:SQ+4]==b'hsqs','Wrong retail upgrade')
    fit=tmp/'configuration.itb';dtb=tmp/'board.dtb'
    fit.write_bytes(fdt(raw,8448));tree=fdt(raw,8700);dtb.write_bytes(tree)
    cfg=prop(fit,'/configurations','default');name=prop(fit,'/configurations/'+cfg,'fdt')
    cells=prop(fit,'/images/'+name,'data','bx').split()
    need(bytes(int(v,16) for v in cells)==tree,'Board is not the default FIT configuration')
    node='/gdma@1fb30000';reg=[int(x,16) for x in prop(dtb,node,'reg','x').split()]
    compat=prop(dtb,node,'compatible')
    need(compat=='econet,ecnt-gdma' and reg==[0,0x1fb30000,0,0x2b0] and
         [prop(dtb,'/',s,'u') for s in ('#address-cells','#size-cells')]==['2','2'],'Different CPU copy window')
    return dict(upgrade=IMAGE_PIN,fit=cfg,dtb_image=name,dtb=sha256(tree).hexdigest(),compatible=compat,
                node=node,physical=reg[1],bytes=reg[3])


def consumers(tmp):
    folder='lib/modules/5.4.55'
    base=['unsquashfs','-processors','1','-mem','16M','-o',str(SQ)]
    paths=subprocess.check_output([*base,'-l',IMAGE,folder],text=True,timeout=30).splitlines()
    names={p.removeprefix('squashfs-root/') for p in paths if p.endswith('.ko')}
    need(len(names)==134 and all(re.fullmatch(r'lib/modules/5\.4\.55/[\w.-]+\.ko',v) for v in names),'Changed module inventory')
    dst=tmp/'modules'
    subprocess.run([*base,'-no-xattrs','-no-progress','-d',dst,IMAGE,folder],stdout=subprocess.DEVNULL,check=True,timeout=90)
    need({f.relative_to(dst).as_posix() for f in dst.rglob('*.ko')}==names,'Incomplete extracted module set')
    digest=sha256();imports=[];symbols=0
    for name in sorted(names):
        f=dst/name;binary=f.read_bytes();digest.update(name.encode()+b'\0'+sha256(binary).digest())
        with f.open('rb') as fp:
            e=ELFFile(fp);tab=e.get_section_by_name('.symtab')
            need(e['e_machine']=='EM_AARCH64' and e['e_type']=='ET_REL' and tab is not None,'Not a stock kernel module')
            for sym in tab.iter_symbols():
                if sym['st_shndx']=='SHN_UNDEF' and sym.name:
                    symbols+=1
                    if sym.name in API:imports.append([f.name,sym.name])
    return dict(module_count=len(names),identity=digest.hexdigest(),undefined_entries=symbols,
                names_checked=sorted(API),matched_undefined=imports)


def cpu_case(resource,mode):
    k=Kernel();u=k.cpu;slot=0x10c6c138;dev=0x20100000;res=dev+0x400;priv=dev+0x600;va=0x22500000
    u.mem_map(dev,4096,3);u.mem_map(va,4096,3)
    q=lambda p:struct.unpack('<Q',u.mem_read(p,8))[0]
    def put(p,v):u.mem_write(p,struct.pack('<Q',v&((1<<64)-1)))
    put(slot,0);put(dev+0x278,0 if mode=='null-node' else dev+0x800)
    put(res,resource['physical']);put(res+8,resource['physical']+resource['bytes']-1)
    service={0x1044b110:'alloc',0x10448880:'resource',0x103b0280:'map',0x1044446c:'diagnostic'}
    calls=[];events=[]
    for page in sorted({p&~4095 for p in service}):u.mem_map(page,4096,5)
    def external(vm,pc,width,user):
        args=[vm.reg_read(r) for r in (arm.UC_ARM64_REG_X0,arm.UC_ARM64_REG_X1,arm.UC_ARM64_REG_X2)]
        n=service[pc];calls.append(n)
        if n=='alloc':
            need(args==[dev+16,16,0xdc0],'Unexpected allocation');out=0 if mode=='alloc-fail' else priv
        elif n=='resource':
            need(args==[dev,0x200,0] and q(slot)==priv,'Wrong resource request');out=res
        elif n=='map':
            need(args[:2]==[dev+16,res] and (q(res),q(res+8))==(0x1fb30000,0x1fb302af),'Wrong mapping');out=-16 if mode=='map-fail' else va
        else:
            need(n=='diagnostic' and mode=='null-node' and args[0]==dev+16,'Unexpected message');out=0
        vm.reg_write(arm.UC_ARM64_REG_X0,out&((1<<64)-1));vm.reg_write(arm.UC_ARM64_REG_PC,vm.reg_read(arm.UC_ARM64_REG_X30))
    for pc in service:u.hook_add(UC_HOOK_CODE,external,begin=pc,end=pc)
    u.hook_add(UC_HOOK_MEM_WRITE,lambda vm,op,a,n,v,x:events.append(('w',a-va,n,v)),begin=va,end=va+4095)
    u.hook_add(UC_HOOK_MEM_READ,lambda vm,op,a,n,v,x:events.append(('r',a-va,n,None)),begin=va,end=va+4095)
    rc=k.call(0xcc060,dev)&0xffffffff;rc=rc if rc<1<<31 else rc-(1<<32)
    need(rc=={'normal':0,'null-node':-22,'alloc-fail':-12,'map-fail':-16}[mode] and not events,'Wrong native probe result')
    samples=[]
    if not rc:
        need(q(slot)==q(dev+0x88)==priv and q(priv)==dev+16 and q(priv+8)==va,'Wrong real mapping publication')
        for channel in (0,1,3,7):
            k.call(0xcbfc4,channel,0x82001000,0x82002000,0x4c0023,0)
            expected=[('w',channel*16+x,4,v) for x,v in ((0,0x82001000),(4,0x82002000),(12,0),(8,0x4c0023))]
            need(events==expected,'Config did not use mapped physical extent')
            events.clear();k.call(0xcc120,channel,returns=False)
            n=len(events);need(n>50 and set(events)=={('r',channel*16+8,4,None)},'WAIT returned or used DONE')
            u.mem_write(va+16*channel+8,struct.pack('<I',0x4c0021));events.clear();k.call(0xcc120,channel)
            need(events==[('r',channel*16+8,4,None)],'WAIT missed idle transition')
            samples.append(dict(channel=channel,physical_control=resource['physical']+channel*16+8,
                                busy_reads=n,idle_reads=len(events)));events.clear()
    return dict(case=mode,rc=rc,services=calls,channels=samples)


def run():
    with tempfile.TemporaryDirectory() as t:
        tmp=Path(t);board=stock(tmp);mods=consumers(tmp)
    cases=[cpu_case(board,v) for v in ('normal','null-node','alloc-fail','map-fail')]
    return dict(stock_board=board,stock_kernel=KERNEL_SHA,modules=mods,probe=cases,
                register_completion_modeled=True,board_contact=False,all_writers_excluded=False,drain_recorded=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    s=json.dumps(run(),sort_keys=True,indent=2)+'\n'
    if args.write:(HERE/'COPY.json').write_text(s)
    else:print(s,end='')
