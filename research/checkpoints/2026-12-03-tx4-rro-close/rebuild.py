"""Rebuild only the retained Airoha provider, with the original Kbuild flags and read-only inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[3]
S = ROOT/'.local/npu-build-scratch/native-c2'
V = S/'dec03-e5a5-audit'
OBJ = V/'current-driver-compile-a/obj'
KERNEL = V/'board-native/linux-airoha_an7581/linux-6.18.64'
PREVIOUS = S/'current-2cca-kernel-c/kbuild'
REL = Path('drivers/net/ethernet/airoha')
SRC = REL/'airoha_npu.c'
D = REL/'w1700k'
BASE = '44a71bbe0bbcc6cd5fbb2c412ef746f53a5475a95b8ab789060045ec425b6f66'
ORIG = '0b935a423e0166b04747da8e3baea477647ac6cf23ae548bd20a7bce3d37e680'
PATCH = ROOT/'firmware/overlay/openwrt/target/linux/airoha/patches-6.18/9999-w1700k-zz-rro-close-ack.patch'


def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def need(ok,msg):
    if not ok:raise ValueError(msg)
def cmd(path):return shlex.split(path.read_text().splitlines()[0].split(' := ',1)[1])
def output(args,dest):
    args=list(args);i=args.index('-o');args[i+1]=str(dest)
    return args


def run(out):
    out=out.resolve()
    need(out.parent==S/'dec03-tx4-rro-close' and not out.exists(),'Expected fresh C-backed output')
    need(subprocess.check_output(['findmnt','-n','-o','UUID','-T',out.parent],text=True).strip()==
         'b0b1bc48-d684-4090-a8cf-1ecb2939c36d','Wrong scratch filesystem')
    need(min(shutil.disk_usage('/mnt/c').free,shutil.disk_usage(out.parent).free)>17<<30 and
         shutil.disk_usage('/mnt/d').free>12<<30,'Insufficient headroom for a bounded object build')
    need(sha(KERNEL/SRC)==BASE and sha(PREVIOUS/REL/'airoha_npu.ko')==ORIG,'Baseline input drift')
    out.mkdir(mode=0o700)
    src=out/'src';dest=src/SRC;dest.parent.mkdir(parents=True);shutil.copyfile(KERNEL/SRC,dest)
    patch=['patch','-p1','--batch','--forward','--fuzz=0','--no-backup-if-mismatch','-i',str(PATCH)]
    for extra in (['--dry-run'],[]):subprocess.run(patch+extra,cwd=src,check=True)
    mem=(OBJ/REL/'airoha_npu.mod').read_text().splitlines()
    need(len(mem)==9 and mem[0]==str(D/'provider-main.o'),'Provider Kbuild composition changed')
    cc=cmd(OBJ/D/'.provider-main.o.cmd');ld=cmd(OBJ/REL/'.airoha_npu.o.cmd')
    mod=cmd(PREVIOUS/REL/'.airoha_npu.ko.cmd')
    need(cc[-1]==str(KERNEL/D/'provider-main.c') and ld[-1]=='@'+str(REL/'airoha_npu.mod')
         and mod[-3:]==[str(REL/'airoha_npu.o'),str(REL/'airoha_npu.mod.o'),'.module-common.o'],'Kbuild recipe changed')
    results={}
    def runro(args,cwd,overlay=()):
        subprocess.run(['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--dev','/dev',
                        '--proc','/proc','--tmpfs','/tmp','--bind',out,out,*overlay,'--chdir',cwd,'--',*args],
                       check=True,timeout=180)
    for kind in ('original','corrected'):
        lane=out/kind;lane.mkdir()
        main=lane/'provider-main.o';obj=lane/'airoha_npu.o';ko=lane/'airoha_npu.ko'
        args=output(cc,main)
        deps=[i for i,s in enumerate(args) if s.startswith('-Wp,-MMD,')]
        need(len(deps)==1,'Unrecognized dependency file')
        args[deps[0]]='-Wp,-MMD,'+str(lane/'provider.d')
        runro(args,OBJ,['--ro-bind',dest,KERNEL/SRC] if kind=='corrected' else [])
        runro(output(ld[:-1],obj)+[main,*[OBJ/s for s in mem[1:]]],OBJ)
        runro(output(mod[:-3],ko)+[obj,*mod[-2:]],PREVIOUS)
        stripped=lane/'normalized.ko'
        subprocess.run(['aarch64-linux-gnu-objcopy','--strip-debug','--remove-section=.note.gnu.build-id',ko,stripped],check=True)
        results[kind]=dict(source_sha256=sha(dest) if kind=='corrected' else BASE,main_sha256=sha(main),
                           composite_sha256=sha(obj),ko_sha256=sha(ko),normalized_sha256=sha(stripped))
    ref=out/'predecessor-normalized.ko'
    subprocess.run(['aarch64-linux-gnu-objcopy','--strip-debug','--remove-section=.note.gnu.build-id',
                    PREVIOUS/REL/'airoha_npu.ko',ref],check=True)
    need(results['original']['normalized_sha256']==sha(ref)!=results['corrected']['normalized_sha256'],
         'Original rebuild did not match reference or fix changed no executable content')
    record=dict(reference_ko_sha256=ORIG,patch_sha256=sha(PATCH),kernel_config_sha256=sha(OBJ/'.config'),
                other_members={Path(n).name:sha(OBJ/n) for n in mem[1:]},builds=results,
                isolated_module_relink=True,full_kernel_build=False,world=False,hardware=False)
    (out/'result.json').write_text(json.dumps(record,indent=2)+'\n')
    return record


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('new_output',type=Path)
    print(json.dumps(run(p.parse_args().new_output),indent=2))
