"""Retain exact direct-API provenance, compile freestanding code and execute isolated worker regressions."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
OTHER=HERE.with_name('2026-12-05-npu-ingress-workers')
W19=HERE.with_name('2026-12-05-npu-startup-workers')
sys.path.insert(0,str(HERE.with_name('2026-12-04-npu-cold-admission')))
import collect
def need(x,why):
    if not x:raise ValueError(why)


def box(where,role,out,cmd,env=(),timeout=140):
    libs=('/usr','/bin','/lib','/lib64','/etc/ld.so.cache','/etc/alternatives')
    binds=[('research/checkpoints',str(ROOT/'research/checkpoints')),('tests/npu',str(ROOT/'tests/npu')),
           ('firmware/npu',str(ROOT/'firmware/npu')),('firmware/overlay/openwrt/package/kernel/mt76/patches',str(ROOT/'firmware/overlay/openwrt/package/kernel/mt76/patches')),
           ('firmware/source-lock.json',str(ROOT/'firmware/source-lock.json')),('.local/npu-reset/python-lib','/pylib'),
           ('.local/npu-barrier/lld/usr/lib/llvm-21/bin','/linker')]
    extra=[];env=list(env)
    if where==OTHER and role.name=='02-caller-identity':
        from startup_pair import CACHE
        from artifact_audit import OUT
        for path,dest in [(CACHE/'prior/CODE','/views/prior'),(OUT/'draft.code','/views/draft'),(OUT/'draft.elf','/views/draft.elf')]:
            extra.extend(('--ro-bind',path,dest))
        env.extend(('AUDIT_SELECTED_CODE=/views/prior','AUDIT_DRAFT_CODE=/views/draft','AUDIT_DRAFT_ELF=/views/draft.elf','AUDIT_LD_PATH=/linker/ld.lld'))
    if where==OTHER and role.name=='09-rro-ingress-loop':
        from startup_pair import CACHE,cold
        extra.extend(('--ro-bind',CACHE/'selected/CODE','/views/tx7','--ro-bind',cold.parent.cold.ORIG/'en7581_MT7996_npu_rv32.bin','/views/retail'))
        env.extend(('RRO_ORIGINAL_CODE=/views/retail','RRO_SELECTED_CODE=/views/tx7'))
    args=['bwrap','--unshare-all','--die-with-parent','--new-session','--proc','/proc','--dev','/dev','--tmpfs','/tmp',
          *[x for k in libs for x in ('--ro-bind',k,k)],*[x for k,v in binds for x in ('--ro-bind',ROOT/k,v)],
          '--ro-bind',where,'/work','--ro-bind',role,'/role','--ro-bind',W19,'/shared',*extra,'--bind',out,'/out','--chdir',ROOT,
          '/usr/bin/env','-i','HOME=/tmp','LC_ALL=C','PATH=/linker:/usr/bin:/bin','PYTHONPATH=/role:/pylib',
          'CROSS_COMPILE=riscv64-linux-gnu-','W19_REPO_ROOT='+str(ROOT),'W1700K_REPO='+str(ROOT),'W1700K_PROJECT_ROOT='+str(ROOT),*env,*cmd]
    p=subprocess.run(args,text=True,capture_output=True,timeout=timeout)
    if p.returncode:raise ValueError((p.stdout+p.stderr)[-3500:])
    return p.stdout+p.stderr


def checks(where,only):
    results={};fail={}
    for role in sorted((where/'workers').iterdir()):
        i=int(role.name[:2])
        if only and i not in only:continue
        try:
            with TemporaryDirectory(dir='/dev/shm') as td:
                td=Path(td);record={}
                cc=list(role.glob('*.c'))
                ctests=[p for p in cc if p.stem.startswith('test')]
                if ctests:
                    need(len(ctests)==1,'Ambiguous C test mains')
                    flags=['-std=c11','-Wall','-Wextra','-Werror','-I/role','-I/shared']
                    src=['/role/'+p.name for p in sorted(cc) if p not in ctests]
                    box(where,role,td,['cc','-O2','-DW19_HOSTED',*flags,*src,'/role/'+ctests[0].name,'-o','/out/test'])
                    box(where,role,td,['/out/test'])
                    syms={}
                    for name in [s for s in src if not s.endswith('_fixture.c')]:
                        box(where,role,td,['clang','--target=riscv32','-march=rv32imac','-mabi=ilp32','-Os','-ffreestanding',
                            '-fno-stack-protector','-fno-builtin','-mno-relax','-msmall-data-limit=0',*flags,'-c',name,'-o','/out/unit.o'])
                        with (td/'unit.o').open('rb') as f:
                            e=ELFFile(f);need(e.elfclass==32 and e.little_endian and e['e_machine']=='EM_RISCV','not an RV32 object')
                            fs={sym.name:sym['st_size'] for sym in e.get_section_by_name('.symtab').iter_symbols()
                                if sym['st_info']['type']=='STT_FUNC' and sym['st_size']}
                        syms[name.split('/')[-1]]=dict(functions=fs,object_sha256=sha256((td/'unit.o').read_bytes()).hexdigest())
                    record.update(hosted=True,rv32=syms)
                if list(role.glob('test*.py')):
                    log=box(where,role,td,['python3','-B','-m','unittest','discover','-s','/role','-p','test*.py'])
                    n=re.search(r'^Ran (\d+) tests? in ',log,re.M);skip=re.search(r'skipped=(\d+)',log)
                    need(n and int(n[1]),'No Python cases');record.update(tests=int(n[1]),skipped=int(skip[1]) if skip else 0)
                need(record,'No applicable regression in '+role.name);results[role.name]=record;print(role.name,record,flush=True)
        except (ValueError,OSError,subprocess.SubprocessError) as err:
            fail[role.name]=str(err);print('FAILED',role.name,err,flush=True)
    if fail:raise ValueError('Failed roles: '+', '.join(fail))
    if not only:need(len(results)==12,'Incomplete batch')
    return results


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('cohort',choices=('integration','ingress'));p.add_argument('action',choices=('collect','qa'))
    p.add_argument('waves',nargs='*',type=Path);p.add_argument('--only',type=int,nargs='+');p.add_argument('--partial',action='store_true')
    p.add_argument('--write',action='store_true');a=p.parse_args();where=HERE if a.cohort=='integration' else OTHER
    if a.action=='collect':
        need(a.waves,'Missing wave receipts')
        with patch.object(collect,'HERE',where):r=collect.collect(a.waves,not a.partial)
        if not a.partial:(where/'WORKERS.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
        print(len(r['workers']),'submitted roles;',r['confirmed_responses'],'confirmed direct API responses')
    else:
        r=checks(where,a.only)
        if not a.only:
            s=json.dumps(r,sort_keys=True,indent=2)+'\n';path=where/'QUALIFIED.json'
            if a.write:path.write_text(s)
            else:need(path.read_bytes()==s.encode(),'Regression counts differ')
