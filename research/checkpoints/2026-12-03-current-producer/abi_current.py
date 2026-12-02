"""Execute the selected OpenWrt target configure rule and read back the package ABI and installed UAPI headers."""
import argparse
import os
from pathlib import Path
import re

import hostapd_support as common
import producer_env as p
import package_abi as previous


def inputs(work):
    _,build,seed,cfg,trees,_=p.sources()
    p.require(not (build/'files/etc/vermagic.txt').exists(),'Unexpected distribution ABI override')
    meta=work/'kernel-meta';obj=work/'headers-obj'
    tc,host=common.apk.tools_for_build()
    selected=common.apk.HERE/'package.mk'
    p.require(p.digest(selected)==p.digest(p.ROOT/selected.relative_to(p.HOST)),'Native package target helper drift')
    args=['/usr/bin/make','-r','-j1','--no-print-directory','-C',str(build/'target/linux/airoha'),'-f','Makefile',
          '-f',str(selected),'TOPDIR='+str(build),'TARGET_BUILD=1','SUBTARGET=an7581','BOARD=airoha',
          'STAGING_DIR_HOST='+str(host),'KERNEL_BUILD_DIR='+str(work/'kbase'),'LINUX_DIR='+str(meta),
          'MKHASH='+str(host/'bin/mkhash'),f'KERNEL_MAKE=/usr/bin/make -j1 -C {trees["kernel"]} O={obj} ARCH=arm64 CROSS_COMPILE={tc}/bin/aarch64-openwrt-linux-musl-',
          'npu-package-abi']
    rules={f:p.digest(p.path_under(build,f)) for f in ('include/kernel-defaults.mk','include/kernel.mk','include/target.mk','target/linux/airoha/Makefile')}
    sb=p.sandbox(work)+['--overlay-src',str(build),'--tmp-overlay',str(build),*args]
    argv=['/usr/bin/timeout','270','/usr/bin/env','-i',f'PATH={tc}/bin:{host}/bin:/usr/local/bin:/usr/bin:/bin','LC_ALL=C','HOME=/tmp',*sb]
    return dict(source_lock_sha256=p.LOCK_PIN,seed_sha256=p.digest(seed),config_sha256=p.digest(cfg),recipe_headers=rules,
                helper_sha256={f:p.digest(p.HERE/f) for f in ('abi_current.py','abi_phase.sh')},
                native_rule_sha256=p.digest(selected),sandbox_sha256=p.digest(Path(sb[0])),argv=argv)


def finish(work,pin,fd):
    lock,_,seed,cfg,_,_=p.sources();meta=p.directory(work,'kernel-meta');require=p.require
    want=os.stat(work.parent/'small-packages.lock');held=os.fstat(fd)
    require((held.st_dev,held.st_ino)==(want.st_dev,want.st_ino),'ABI handoff did not retain the packaging lock')
    recorded,_=p.read_pinned(work/'inputs.json',pin)
    require(recorded==inputs(work) and not (work/'result.json').exists(),'Native phase inputs changed')
    final=p.path_under(meta,'.config.set');f=p.path_under(meta,'.vermagic');abi=f.read_text().strip()
    require(p.digest(p.path_under(meta,'.config.old'))==p.digest(seed) and p.digest(meta/'.config')==p.digest(final) and
            re.fullmatch('[0-9a-f]{32}',abi) and abi==previous.abi_from_set(final.read_bytes()) and
            p.digest(p.LOCK)==p.LOCK_PIN,'Configured ABI disagrees with inputs')
    headers=p.directory(meta,'user_headers/include')
    old,_=p.read_pinned(p.HERE.parent/'2026-12-02-upstream-band-bypass/NATIVE-INPUTS.json',
                        '5a74d263eb96642288116c1579a6ac5cd11aaedf9d12338953621d6d5a02a237')
    prior=old['kernel_package_abi']
    result=dict(source_lock_sha256=p.LOCK_PIN,kernel_release=lock['kernel'],native_target_configure=True,abi=abi,
                abi_file_sha256=p.digest(f),config_sha256=p.digest(final),seed_sha256=p.digest(seed),
                resolved_kernel_config_sha256=p.digest(cfg),user_headers=p.inventory(headers),recipe_headers=recorded['recipe_headers'],
                inputs_sha256=pin,native_log_sha256=p.digest(p.path_under(work,'native-configure.log')),
                predecessor_abi=prior['abi'],buildbot_override=False,kernel_elf_vermagic_is_separate=True,world=False,hardware=False)
    require((headers/'linux/netlink.h').is_file() and all(result[k]==prior[k] for k in
            ('abi','abi_file_sha256','config_sha256','seed_sha256','user_headers')),
            'Unexpected UAPI header, configuration or ABI change; inspect the new output before packaging')
    p.save(work/'result.json',result);print('Current native package ABI:',abi,p.digest(work/'result.json'),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name')
    cli.add_argument('--finish',nargs=2,metavar=('PIN','INHERITED_FD'))
    args=cli.parse_args();root=p.directory(p.SCRATCH,'dec03-2cca-audit')
    if args.finish:finish(p.directory(root,args.name),args.finish[0],int(args.finish[1]))
    else:
        with common.small_lock(root) as fd:
            budget=common.wait_for_budget()
            work=common.apk.new_work(root,args.name);p.save(work/'admission.json',budget)
            (work/'kernel-meta').mkdir();(work/'headers-obj').mkdir()
            proof=inputs(work);p.save(work/'inputs.json',proof);pin=p.digest(work/'inputs.json')
            os.set_inheritable(fd,True)
            os.execv('/bin/sh',['/bin/sh',str(p.HERE/'abi_phase.sh'),str(Path(__file__).resolve()),str(work),pin,str(fd),*proof['argv']])
