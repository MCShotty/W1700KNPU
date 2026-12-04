"""Compile worker C in hosted and freestanding RV32 modes and exercise all twelve submissions without network or credentials."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
C_ROLES={1,2,3,6,7,8,11}


def sandbox(tmp,cmd,env=()):
    ro=('/usr','/bin','/lib','/lib64','/etc/ld.so.cache','/etc/alternatives')
    args=['bwrap','--unshare-all','--die-with-parent','--new-session','--proc','/proc','--dev','/dev','--tmpfs','/tmp',
          *[v for k in ro for v in ('--ro-bind',k,k)],'--ro-bind',ROOT/'research/checkpoints',ROOT/'research/checkpoints',
          '--ro-bind',ROOT/'firmware/npu/cold-prefix/prefix.c',ROOT/'firmware/npu/cold-prefix/prefix.c',
          '--ro-bind',ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin','/linker',
          '--ro-bind',HERE,'/work','--bind',tmp,'/out','--chdir','/work','/usr/bin/env','-i','PATH=/usr/bin:/bin',
          'HOME=/tmp','LC_ALL=C',*env,*cmd]
    p=subprocess.run(args,text=True,capture_output=True,timeout=100)
    if p.returncode:raise ValueError(p.stdout[-1600:]+p.stderr[-1800:])
    return p.stdout+p.stderr


def qualify(selected=None):
    result={};errors={}
    for d in sorted((HERE/'workers').iterdir()):
        i=int(d.name[:2])
        if selected and i not in selected:continue
        guest='/work/workers/'+d.name+'/'
        try:
            with TemporaryDirectory(dir='/dev/shm') as t:
                temp=Path(t)
                if i in C_ROLES:
                    common=['-std=c11','-Wall','-Wextra','-Werror','-I/work','-I'+guest]
                    sandbox(temp,['cc',*common,'-DW19_HOSTED','-O2',guest+'routine.c',guest+'test.c','-o','/out/check'])
                    sandbox(temp,['/out/check'])
                    sandbox(temp,['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-ffreestanding','-fno-builtin',
                                  '-fno-stack-protector','-fno-pic','-msmall-data-limit=0','-mno-relax','-Os',*common,
                                  '-c',guest+'routine.c','-o','/out/module.o'])
                    obj=temp/'module.o'
                    with obj.open('rb') as f:
                        e=ELFFile(f)
                        if (e.elfclass,e.little_endian,e['e_machine'],e['e_type'])!=(32,True,'EM_RISCV','ET_REL'):raise ValueError('Not a real RV32 object')
                        functions={s.name:s['st_size'] for s in e.get_section_by_name('.symtab').iter_symbols()
                                   if s['st_info']['type']=='STT_FUNC' and s['st_shndx']!='SHN_UNDEF' and s['st_size']}
                    if not functions:raise ValueError('No compiled routine')
                    z=dict(hosted_test=True,rv32=sha256(obj.read_bytes()).hexdigest(),functions=functions)
                else:
                    stdout=sandbox(temp,['python3','-B','-m','unittest','discover','-s',guest,'-p','test*.py'],
                                   ('PYTHONPATH='+guest, 'W1700K_REPO='+str(ROOT),'W19_REPO_ROOT='+str(ROOT)))
                    m=re.search(r'^Ran (\d+) tests? in ',stdout,re.M)
                    if not m or int(m[1])==0:raise ValueError('No passing Python test cases')
                    z=dict(unittest_cases=int(m[1]),skips=int(s[1]) if (s:=re.search(r'skipped=(\d+)',stdout)) else 0)
                result[d.name]=z;print(d.name,z,flush=True)
        except (OSError,ValueError,subprocess.SubprocessError) as e:
            errors[d.name]=str(e);print('FAILED',d.name,e,flush=True)
    if errors:raise ValueError('Failed roles: '+', '.join(errors))
    if not selected and len(result)!=12:raise ValueError('Missing work product')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--only',type=int,nargs='+');p.add_argument('--write',action='store_true');a=p.parse_args()
    r=qualify(a.only)
    if not a.only:
        dst=HERE/'QUALIFIED.json';s=json.dumps(r,sort_keys=True,indent=2)+'\n'
        if a.write:dst.write_text(s)
        elif dst.read_bytes()!=s.encode():raise ValueError('Different worker qualification')
