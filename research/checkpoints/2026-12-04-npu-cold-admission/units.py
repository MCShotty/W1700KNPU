"""Run worker regressions read-only, with network and user credentials absent."""
import argparse
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
from cold_build import ROOT,HERE,FW,parent,build,get,need,sha


def run(only=None):
    result={};errors=[]
    with TemporaryDirectory(dir='/dev/shm') as td:
        home=Path(td);exports=home/'exports';exports.mkdir()
        if only is None or 12 in only:
            dst=home/'build';dst.mkdir();_,pr,ch,m=build(dst)
            need(m==get(HERE/'COLD_PAIR.json')['build'],'Worker data fixture differs')
            for name,pair in [('primary',pr),('cold',ch)]:
                p=exports/name;p.mkdir()
                for k,b in zip(('CODE.bin','DATA.bin'),pair,strict=True):(p/k).write_bytes(b)
            (exports/'cold.elf').write_bytes((dst/'cold.elf').read_bytes())
            (exports/'manifest.json').write_bytes((parent.i['RAW']/'manifest.json').read_bytes())
        for role in sorted((HERE/'workers').iterdir()):
            i=int(role.name[:2])
            if only and i not in only:continue
            ro=[Path(k) for k in ('/usr','/bin','/lib','/lib64','/etc/ld.so.cache','/etc/alternatives')]
            ro.extend(ROOT/k for k in ('research/checkpoints','firmware/npu','tools','tests','.local/npu-reset/python-lib'))
            env=[]
            if i==8:
                from capture_gate import owner
                wire=owner.BASE/'proof/trial-01/wire.json'
                need(sha(wire)==get(HERE/'WIRE.json')['wire_sha256'],'Wrong worker transcript')
                ro.append(wire);env.extend(('WIRE339_TRANSCRIPT='+str(wire),'WIRE339_TRANSCRIPT_SHA256='+sha(wire)))
            if i==7:
                from radio_start import owner,v
                mods={p.name:{'path':str(p),'sha256':pin} for p,pin,*_ in owner.cohort7.modules(True) if p.name in v.R7_MODULES}
                need({n:r['sha256'] for n,r in mods.items()}==v.R7_MODULES,'Wrong worker radio modules')
                (exports/'radio.json').write_text(json.dumps(mods));env.append('RADIO_START_MODULE_MAP=/views/radio.json')
                ro.extend(Path(z['path']) for z in mods.values())
                ro.extend((ROOT/v.SQUASH,ROOT/v.ZSTD,ROOT/'.build/openwrt/dl'/(v.ARCHIVE+'.tar.zst')))
                ro.extend(ROOT/v.SELECTED/n for n in v.SOURCE_FILES)
                ro.extend(ROOT/v.SELECTED/'firmware/mt7996'/n for n in v.FILES)
            paths=[role,HERE,ROOT/'tools',ROOT/'tests',ROOT/'tests/npu',ROOT/'.local/npu-reset/python-lib']
            tmp=home/role.name;tmp.mkdir()
            base=['bwrap','--unshare-all','--die-with-parent','--new-session','--proc','/proc','--dev','/dev','--tmpfs','/dev/shm',
                  *[v for p in ro for v in ('--ro-bind',p,p)],'--ro-bind',exports,'/views','--bind',tmp,'/tmp','--chdir',ROOT,
                  '/usr/bin/env','-i','HOME=/tmp','PATH=/usr/bin:/bin','LC_ALL=C','IRQ_RECEIPTS_ROOT='+str(ROOT),
                  'PYTHONPATH='+':'.join(map(str,paths)),*env]
            if i in (1,10):
                cmds=[['cc','-std=c11','-O2','-Wall','-Wextra','-Werror','-DW17_HOSTED','-I',FW,
                        FW/'prefix.c',role/'test_prefix.c','-o','/tmp/check'],['/tmp/check']]
            elif i==12:
                cmds=[['python3','-B',role/'test_verify_cold_delta.py','--local','--primary','/views/primary',
                       '--candidate','/views/cold','--cold-elf','/views/cold.elf','--selected-manifest','/views/manifest.json',
                       '--selected-manifest-sha256',sha(exports/'manifest.json'),'--elf-sha256',m['elf']]]
            else:cmds=[['python3','-B','-m','unittest','discover','-s',role,'-p','test*.py']]
            log='';passed=True
            for command in cmds:
                r=subprocess.run([*base,*command],capture_output=True,text=True,timeout=180)
                log+=r.stdout+r.stderr
                if r.returncode:
                    print(role.name,log[-4800:],flush=True);passed=False;errors.append(role.name);break
            if passed:
                num=re.search(r'^Ran (\d+) tests? in',log,re.M);skip=re.search(r'\(skipped=(\d+)\)',log)
                need(num is not None or i in (1,10),'Worker had no tests: '+role.name)
                result[role.name]=dict(passed=True,unittest_cases=int(num[1]) if num else None,skipped=int(skip[1]) if skip else 0)
                print(role.name,result[role.name],flush=True)
    if errors:raise ValueError('Failed: '+','.join(errors))
    return result


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--only',nargs='+',type=int);ap.add_argument('--write',action='store_true');a=ap.parse_args()
    report=run(a.only)
    if not a.only:
        s=json.dumps(report,sort_keys=True,indent=2)+'\n';p=HERE/'UNITS.json'
        if a.write:p.write_text(s)
        else:need(p.read_bytes()==s.encode(),'Different worker regression counts')
