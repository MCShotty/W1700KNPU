"""Bind the current config, package ABI, UAPI and wireless tests without promoting a predecessor kernel."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from qualify import HERE, ROOT, need, sha
sys.path.insert(0,str(ROOT/'tools'))
from npu_world_stream_host import inventory

LOCK='e4e47ec3301d06d1d557f33e3ad24ab255dc419daef8cb5620a6e35eb2c1b800'


def check(area,previous_abi):
    ref=HERE.parent/'2026-12-03-upstream-mdio/EVIDENCE.json'
    need(sha(ref.read_bytes())=='8fbdf6901b5dee2c97acab2edaae5d1ee521775e69f844d15966d273fb12fb7e' and
         sha(previous_abi.read_bytes())=='07c3c0ec7dac842d57ddb0ea369038edee3243335f5fe1d9c6de2341c04d5d3c' and
         sha((ROOT/'firmware/source-lock.json').read_bytes())==LOCK,'Incorrect source/ABI cohort')
    old=json.loads(previous_abi.read_bytes());before=json.loads(ref.read_bytes())['prepared_native']
    w=area/'e5a5-package-abi-a';meta=w/'kernel-meta';cfg=(meta/'.config.set').read_bytes()
    enabled=sorted(line for line in cfg.splitlines() if re.search(b'=[ym]',line))
    need(enabled,'No enabled kernel config symbols')
    # MD5 is OpenWrt's package ABI representation. SHA-256 authenticates the evidence files.
    abi=hashlib.md5(b'\n'.join(enabled)+b'\n').hexdigest();uapi=inventory(meta/'user_headers/include')
    seed=sha((meta/'.config.old').read_bytes());resolved=sha((w/'config-obj/.config').read_bytes())
    need(abi==(meta/'.vermagic').read_text().strip()==old['abi'] and cfg==(meta/'.config').read_bytes() and
         sha(cfg)==old['config_sha256'] and seed==old['seed_sha256']==before['config_seed_sha256'] and
         resolved==before['kernel_config_sha256'] and uapi==old['user_headers'],'Different seed, kernel config, ABI or UAPI')
    mfile=area/'mlo.json';m=json.loads(mfile.read_bytes());bf=area/'bypass.json';b=json.loads(bf.read_bytes())
    build=ROOT/json.loads((ROOT/'firmware/source-lock.json').read_bytes())['build_directory']
    need(m['source_lock_sha256']==LOCK and m['source_lock_matches'] is True and m['source_lock_required'] is True and
         m['source_sha256']==sha((build/m['source_path']).read_bytes()) and m['passed']==len(m['cases'])==32 and
         m['harness_sha256']==sha((ROOT/'tests/wifi/test_mld_transaction.py').read_bytes()) and
         all(c['passed'] is True for c in m['cases']) and m['assertions']==sum(c['checks'] for c in m['cases'])==1195 and
         len(m['killed_mutants'])==7,'Wrong MLO test cohort')
    mt=area/'mt76-native-c/linux-airoha_an7581/mt76-2026.10.28~0936617d'
    replay=subprocess.check_output(['/usr/bin/python3','-B',HERE.parent/'2026-12-02-upstream-band-bypass/verify_bypass.py',mt],timeout=120)
    need(b==json.loads(replay),'Forwarding results did not reproduce on the freshly prepared driver')
    parts=b['matrices'];counts=sum(x['topology']+x['forward']+x['invalid'] for x in parts)
    need({(x['netfilter'],x['wed']) for x in parts}=={(0,0),(0,1),(1,0),(1,1)} and counts==560 and len(b['rejected'])==4 and
         b['hardware'] is False and b['kernel_services_modeled'] is True,'Incomplete forwarding matrix')
    need(re.search(r'^Ran 294 tests in [\d.]+s\s+OK$',(area/'host-tests.log').read_text().strip(),re.M),'Missing host suite pass')
    return dict(source_lock_sha256=LOCK,config_seed_sha256=seed,resolved_kernel_config_sha256=resolved,package_config_sha256=sha(cfg),
                package_kernel_abi=abi,uapi=uapi,host_tests=294,
                mlo=dict(receipt_sha256=sha(mfile.read_bytes()),source_sha256=m['source_sha256'],passed=m['passed'],checks=m['assertions'],
                         rejected_mutants=sorted(m['killed_mutants'])),
                forwarding=dict(receipt_sha256=sha(bf.read_bytes()),source_sha256=b['source_sha256'],cases=counts,matrices=parts,
                                rejected_mutants=b['rejected']),built_current_kernel=False,hardware=False,world=False)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('area',type=Path);cli.add_argument('previous_abi',type=Path)
    a=cli.parse_args();print(json.dumps(check(a.area,a.previous_abi),indent=2))
