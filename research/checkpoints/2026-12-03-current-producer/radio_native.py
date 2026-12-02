"""Bind native mac80211/mt76 builds to a terminal current-lock Kbuild; preflight is source-only."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import kernel_native as kernel
import producer_env as p

sys.path.insert(0,str(p.HERE.parent/'2026-12-03-upstream-mdio'))
import verify_sync
sys.path.insert(0,str(p.HOST/'research/checkpoints/2026-12-02-current-module-link'))
import build_radio as radio


def recipes():
    lock,build,_,cfg,trees,expected=p.sources()
    audit,_=p.read_pinned(p.AUDIT,p.AUDIT_PIN)
    patch=p.path_under(p.ROOT,'firmware/patches/openwrt.patch')
    export=audit['source']['exports']['openwrt']
    p.require(p.digest(patch)==export['patch_sha256'],'Wrong cumulative source patch')
    tree=verify_sync.tree(build,lock['openwrt']['base'],patch.read_bytes())
    p.require(tree==export['trees'][1],'Recreated Git object differs from source comparison')
    pkg=radio.package_inputs(build,lock,{'source_export':[dict(component='openwrt',tracked_patched_tree=tree)]})
    helpers=radio.tools_used()
    p.require(all(p.digest(p.path_under(p.ROOT,n))==pin for n,pin in helpers.items()),'Different recipe helpers in worktrees')
    captures={name:p.inventory(trees[name]) for name in ('backports','mt76')}
    p.require(all(captures[k]==expected[k] for k in captures),'Radio source differs from native preparation')
    proof=dict(source_lock_sha256=p.LOCK_PIN,source_audit_sha256=p.AUDIT_PIN,board_config_sha256=p.digest(build/'.config'),
               kernel_config_sha256=p.digest(cfg),recipes=pkg,prepared=captures,parser_tools=p.wifi.parser_inputs(trees['toolchain']),
               recipe_helpers=helpers,radio_script_sha256=p.digest(Path(__file__)),tree_helper_sha256=p.digest(Path(verify_sync.__file__)),
               package_lock_helper_sha256=p.digest(p.HERE/'hostapd_support.py'))
    return proof,lock,build,trees


def bind(args,work):
    saved=p.directory(p.SCRATCH,args.kernel)
    p.require((saved/'kernel-result.json').is_file(),'Kernel has no terminal receipt; radio has not been admitted')
    terminal=kernel.verify(saved,args.kernel_input,args.kernel_result)
    inputs,_=p.read_pinned(saved/'inputs.json',args.kernel_input)
    source,lock,build,trees=recipes()
    obj=p.directory(saved,'kbuild')
    p.require(terminal['source_rechecked'] is True and terminal['source_lock_sha256']==p.LOCK_PIN and
              (obj/'source').resolve(strict=True)==trees['kernel'],'Kernel source or result differs')
    commands=radio.commands(build,obj,trees['toolchain'],work)
    support_names=set(inputs['support'])|{n for n in source['recipe_helpers'] if n.endswith('.py')}
    proof=dict(**source,kernel_run=args.kernel,kernel_inputs_sha256=args.kernel_input,kernel_result_sha256=args.kernel_result,
               kernel_outputs=terminal['outputs'],kbuild_abi=p.wifi.abi_inputs(obj,inputs),commands=commands,
               support=p.support(support_names),sandbox_sha256=p.digest(p.path_under(p.HOST,p.link.BWRAP)))
    return proof,obj,trees,lock['kernel']


def build(args):
    p.require((p.directory(p.SCRATCH,args.kernel)/'kernel-result.json').is_file(),
              'Kernel has no terminal receipt; radio has not been admitted')
    with ExitStack() as held:
        from hostapd_support import small_lock
        p.replay.acquire_writers(held)
        held.enter_context(small_lock(p.directory(p.SCRATCH,'dec03-2cca-audit')))
        budget=p.admission(4<<30)
        run=p.link.output_name(p.SCRATCH,args.name);work=run/'work'
        proof,obj,trees,release=bind(args,work)
        run.mkdir();stage='prepare'
        try:
            p.save(run/'admission.json',budget)
            for directory in ('stage','symvers'):(work/directory).mkdir(parents=True)
            for n in ('mt76','backports'):
                shutil.copytree(trees[n],work/n,symlinks=True)
                p.require(p.capture(work/n,run/(n+'-inputs.jsonl'))==proof['prepared'][n] and
                          not next((work/n).rglob('*.ko'),None) and not (work/n/'Module.symvers').exists(),'Reused module output')
            p.save(run/'wireless-inputs.json',dict(proof=proof,invocation=os.environ['INVOCATION_ID']))
            pin=p.digest(run/'wireless-inputs.json')
            tc=trees['toolchain']
            env=dict(PATH=f'{tc}/bin:{tc.parent}/host/bin:/usr/local/bin:/usr/bin:/bin',HOME='/tmp',LC_ALL='C',
                     STAGING_DIR=str(work/'stage'))
            for stage,cmd in zip(('mac80211','mt76'),proof['commands'],strict=True):
                with (run/(stage+'.log')).open('xb') as log:
                    subprocess.run(p.sandbox(work)+cmd,env=env,stdin=subprocess.DEVNULL,stdout=log,
                                   stderr=subprocess.STDOUT,check=True,timeout=3600)
                if stage=='mac80211':shutil.copyfile(p.path_under(work,'backports/Module.symvers'),work/'symvers/mac80211.symvers')
            stage='postflight'
            raw=radio.products(obj,work,release)
            p.require(bind(args,work)[0]==proof and p.digest(run/'wireless-inputs.json')==pin,'Wireless inputs changed')
            p.save(run/'wireless-result.json',dict(format='w1700k-current-radio-v1',wireless_inputs_sha256=pin,
                   source_lock_sha256=p.LOCK_PIN,kernel_result_sha256=args.kernel_result,raw=raw,world=False,hardware=False))
            print('Terminal current radio:',p.digest(run/'wireless-result.json'),flush=True)
        except Exception as err:
            p.save(run/'failure.json',dict(stage=stage,error=repr(err),passed=False));raise


def verified(args):
    run=p.directory(p.SCRATCH,args.name);work=p.directory(run,'work')
    result,_=p.read_pinned(run/'wireless-result.json',args.verify)
    inputs,pin=p.read_pinned(run/'wireless-inputs.json',result['wireless_inputs_sha256'])
    proof,obj,_,release=bind(args,work)
    p.require(inputs['proof']==proof and all(p.digest(run/(k+'-inputs.jsonl'))==v['sha256'] for k,v in proof['prepared'].items()),
              'Radio build inputs do not reproduce')
    p.require(result==dict(format='w1700k-current-radio-v1',wireless_inputs_sha256=pin,source_lock_sha256=p.LOCK_PIN,
              kernel_result_sha256=args.kernel_result,raw=radio.products(obj,work,release),world=False,hardware=False),
              'Linked modules or dependency closure differ')
    return result,proof,obj,work,release


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('--preflight',action='store_true')
    for n in ('name','kernel','kernel-input','kernel-result','verify'):cli.add_argument('--'+n)
    args=cli.parse_args()
    if args.preflight:print(json.dumps(dict(**recipes()[0],linked=False,hardware=False),indent=2))
    elif not all((args.name,args.kernel,args.kernel_input,args.kernel_result)):cli.error('Supply the kernel identity, both pins and output name')
    elif args.verify:
        verified(args);print('Verified current radio:',args.verify)
    else:build(args)
