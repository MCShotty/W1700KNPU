"""Link the rebased radio to a verified predecessor kernel with identical build inputs."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / '2026-12-02-current-module-link'))
import build_radio as radio
from refresh_inputs import ROOT, digest, inventory, link, path_under, read_pinned, replay, require, save, storage, wifi
from kernel_build import capture

AUDIT = '8e2c86c494012922a3e72ecf25668b0b0fca1bf4518d6b29c29c5629065189dc'
INPUT = '228168b7758f0cb3183626cb5bb5a7e9165d60b9b528d784d9839e0d3d6d07a4'
RECOVERY = 'f714d4364132ced3de4df391e3383d5e3b5594928bd3cb2b0960761949a1b5d4'
KERNEL = 'synced-9fdf-kernel-b'
STAGE = 'rebase-ff3d-20261202'


def get(base, name):
    return path_under(base, name, directory=True)


def equivalent_kernel(changes):
    require(len(changes) == 2 and all(re.fullmatch(r'\.prepared_[0-9a-f]{32}', k) for k in changes),
            'Kernel change outside a preparation stamp')
    removed = [a for a,b in changes.values() if a is not None and b is None]
    added = [b for a,b in changes.values() if a is None and b is not None]
    require(len(removed) == len(added) == 1 and removed == added and removed[0]['kind'] == 'file' and
            removed[0]['sha256'] == 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            'Kernel changes are not an empty preparation stamp rename')


def source():
    e, _ = read_pinned(HERE/'EVIDENCE.json', AUDIT)
    hashes = e['source']['hashes']
    lock, _ = read_pinned(ROOT/'firmware/source-lock.json', hashes['firmware/source-lock.json'])
    build = get(ROOT, lock['build_directory'])
    for base, commit in [(build, lock['openwrt']['base']),
                         *((build/'feeds'/n, v['commit']) for n, v in lock['feeds'].items())]:
        require(subprocess.check_output(['git','-C',base,'rev-parse','HEAD'], text=True).strip() == commit,
                'Wrong prepared Git revision: ' + str(base))
    require(digest(build/'.config') == digest(ROOT/'firmware/build.config') == hashes['firmware/build.config'],
            'Incorrect OpenWrt config')
    for label, checkout in (('openwrt',build),('luci',build/'feeds/luci')):
        for row in lock[label]['changed_files']:
            p = path_under(checkout,row['path'])
            require(digest(p) == row['sha256'] and p.stat().st_mode & 0o777 == int(row['mode'],8),
                    'Export drift: ' + row['path'])
    s = get(link.SCRATCH, STAGE)
    delta, _ = read_pinned(s/'source-scope.json', e['source_comparison_sha256'])
    old = get(link.SCRATCH,KERNEL)
    ki, _ = read_pinned(old/'inputs.json', INPUT)
    require(ki['config_sha256'] == digest(s/'kernel-config/.config') == e['kernel_config'] and
            ki['config_seed_sha256'] == digest(s/'config-seed') == e['seed'], 'Kernel config or seed drift')
    base = Path('linux-airoha_an7581')
    trees = {k:get(s,p) for k,p in {'kernel':Path('native')/base/'linux-6.18.64',
             'backports':Path('native')/base/'mac80211-regular/backports-7.2',
             'mt76':Path('native-c')/base/'mt76-2026.10.28~0936617d'}.items()}
    for k,p in trees.items():
        d = delta[k]
        require(ki['source_trees'][k] == e['source_trees'][k]['before'] == d['before'] and
                inventory(p) == e['source_trees'][k]['after'] == d['after'], 'Source inventory drift: '+k)
    # The only difference allowed in the kernel is a rename of an empty Make stamp.
    equivalent_kernel(delta['kernel']['changes'])
    return e, lock, build, ki, trees


def proof(kernel_pin,work):
    e,lock,build,ki,trees=source()
    obj, prior, parent_lock=wifi.parent(KERNEL,kernel_pin,INPUT,e['source']['parent'])
    require(prior==ki and parent_lock['kernel']==lock['kernel'] and prior.get('clean_output') is True,
            'Mismatched historical kernel')
    kr,_=read_pinned(obj.parent/'kernel-result.json',kernel_pin)
    require(kr['recovery_sha256']==RECOVERY, 'Wrong recovery')
    recovery=get(link.SCRATCH,kr['recovery_name'])
    rec,_=read_pinned(recovery/'recovery.json',RECOVERY)
    require(rec['kernel_inputs_sha256']==INPUT and digest(recovery/'seed-files.json')==rec['seed_roster_sha256']
            and digest(recovery/'interrupted-kbuild.jsonl')==rec['interrupted']['sha256'], 'Wrong recovery cache')
    require(inventory(Path(ki['paths']['kernel']))==ki['source_trees']['kernel'], 'Historical kernel source changed')
    tc=get(ROOT,ki['paths']['toolchain'])
    require(inventory(tc)==ki['source_trees']['toolchain'], 'Cross-toolchain changed')
    cmd=radio.commands(build,obj,tc,work)
    record=dict(source_lock_sha256=e['source']['hashes']['firmware/source-lock.json'],audit_sha256=AUDIT,
                kernel_source_lock_sha256=ki['source_lock_sha256'],kernel_receipt_sha256=kernel_pin,
                kernel_inputs_sha256=INPUT,kernel_recovery_sha256=RECOVERY,kernel_inputs_equivalent_except_empty_stamp=True,
                config_sha256=e['kernel_config'],source_records={k:v['after'] for k,v in e['source_trees'].items()},
                kernel_build_inputs=wifi.abi_inputs(obj,ki),host_parser=wifi.parser_inputs(tc),
                recipes=radio.package_inputs(build,lock,{'source_export':e['verified_exports']}),
                scripts=radio.tools_used()|{'link_radio.py':digest(Path(__file__))},commands=cmd)
    return record,obj,trees,tc,lock['kernel']


def run(args):
    with ExitStack() as held:
        replay.acquire_writers(held)
        replay.scratch_mount()
        budget=link.admission(link.SCRATCH)
        require(storage.observe(ROOT)['host']['free_bytes']>=(12<<30)+(64<<20),'Insufficient D: reserve')
        run=get(link.SCRATCH,args.name) if args.verify else link.output_name(link.SCRATCH,args.name)
        work=run/'work'
        record,obj,trees,tc,release=proof(args.kernel_receipt,work)
        if args.verify:
            result,_=read_pinned(run/'wireless-result.json',args.verify)
            original,_=read_pinned(run/'wireless-inputs.json',result['wireless_inputs_sha256'])
            require(original['proof']==record,'Wireless build inputs changed')
            for k in ('mt76','backports'):
                require(digest(run/(k+'-inputs.jsonl'))==record['source_records'][k]['sha256'], 'Source table drift')
            require(result['raw']==radio.products(obj,work,release) and result['source_lock_sha256']==record['source_lock_sha256']
                    and result['world'] is False and result['hardware'] is False,'Radio readback mismatch')
            print('Verified roots and module closure:',len(result['raw']['linked']),len(result['raw']['dependency_closure']['modules']))
            return
        run.mkdir()
        save(run/'admission.json',budget)
        for n in ('stage','symvers'): (work/n).mkdir(parents=True)
        for k in ('mt76','backports'):
            shutil.copytree(trees[k],work/k,symlinks=True)
            require(capture(work/k,run/(k+'-inputs.jsonl'))==record['source_records'][k] and
                    not next((work/k).rglob('*.ko'),None) and not (work/k/'Module.symvers').exists(),'Dirty wireless input')
        save(run/'wireless-inputs.json',dict(proof=record,invocation=os.environ.get('INVOCATION_ID')))
        pin=digest(run/'wireless-inputs.json')
        env=dict(PATH=f'{tc}/bin:{tc.parent}/host/bin:/usr/local/bin:/usr/bin:/bin',HOME='/tmp',LC_ALL='C',
                 STAGING_DIR=str(work/'stage'))
        box=[str(ROOT/link.BWRAP),'--unshare-all','--die-with-parent','--ro-bind','/','/','--bind',str(work),str(work),
             '--tmpfs','/tmp','--proc','/proc','--dev','/dev']
        for pkg,cmd in zip(('mac80211','mt76'),record['commands'],strict=True):
            with (run/(pkg+'.log')).open('xb') as log:
                subprocess.run(box+cmd,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,
                               check=True,timeout=3600)
            if pkg=='mac80211': shutil.copyfile(path_under(work,'backports/Module.symvers'),work/'symvers/mac80211.symvers')
        products=radio.products(obj,work,release)
        require(proof(args.kernel_receipt,work)[0]==record and digest(run/'wireless-inputs.json')==pin,'Build inputs changed')
        save(run/'wireless-result.json',dict(wireless_inputs_sha256=pin,source_lock_sha256=record['source_lock_sha256'],
                                             raw=products,world=False,hardware=False))
        print('Current radio receipt:',digest(run/'wireless-result.json'),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel-receipt',required=True)
    p.add_argument('--name',required=True)
    p.add_argument('--verify')
    run(p.parse_args())
