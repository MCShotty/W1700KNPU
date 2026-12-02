"""Clean-build the current kernel and first expose both actual composite driver objects."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import shutil
import subprocess

import producer_env as p
from elftools.elf.elffile import ELFFile

DRIVER='drivers/net/ethernet/airoha/'
OBJECTS={DRIVER+'airoha_npu.o':p.link.NEW_EDGES|{'npu_rro_native_reset','npu_rro_reset_mcu_begin','npu_rro_reset_mcu_complete'},
         DRIVER+'airoha-eth.o':{'airoha_ppe_check_skb','airoha_ppe_deinit'}}
NAMES=('vmlinux','Module.symvers','modules.order',DRIVER+'airoha_npu.ko',DRIVER+'airoha-eth.ko')


def objects(obj):
    found={}
    for n,required in OBJECTS.items():
        f=p.path_under(obj,n)
        with f.open('rb') as stream:
            elf=ELFFile(stream)
            p.require(elf.elfclass==64 and elf.little_endian and elf['e_machine']=='EM_AARCH64' and
                      elf['e_type']=='ET_REL','Wrong composite object type')
            defined={s.name for s in elf.get_section_by_name('.symtab').iter_symbols()
                     if s['st_shndx'] not in ('SHN_UNDEF','SHN_ABS') and s['st_info']['type']=='STT_FUNC'}
            p.require(required<=defined,'Missing real driver functions: '+n)
        found[n]=dict(sha256=p.digest(f),checked_definitions=sorted(required))
    return found


def result(obj,release,inputs):
    p.require(p.digest(p.path_under(obj,'.config'))==inputs['config_sha256'] and
              p.path_under(obj,'include/config/kernel.release').read_text().strip()==release,'Kbuild configuration changed')
    outputs={n:p.digest(p.path_under(obj,n)) for n in NAMES}
    table=p.wifi.symvers([obj/'Module.symvers'])
    p.require(all(table.get(e)=='airoha_npu' for e in p.link.NEW_EDGES),'Fresh kernel is missing ownership exports')
    drivers={}
    for n in NAMES[-2:]:
        mod=p.wifi.module(obj/n)
        p.require(mod['vermagic'].split()[0]==release and not set(mod['imports'])-table.keys(),'Unresolved in-tree module: '+n)
        drivers[n]=dict(sha256=mod['sha256'],vermagic=mod['vermagic'],imports=len(mod['imports']),exports=len(mod['exports']))
    with (obj/'vmlinux').open('rb') as f:
        elf=ELFFile(f)
        p.require(elf['e_machine']=='EM_AARCH64' and elf.elfclass==64,'Invalid kernel architecture')
    return dict(outputs=outputs,drivers=drivers,export_names=len(table),composites=objects(obj))


def helper_pins():
    return {x.name:p.digest(x) for x in (Path(__file__).resolve(),Path(p.__file__).resolve())}


def command(obj,trees):
    tc=trees['toolchain']
    env=dict(PATH='/usr/local/bin:/usr/bin:/bin',HOME='/tmp',LC_ALL='C',ARCH='arm64',STAGING_DIR=str(tc.parent),
             CROSS_COMPILE=str(tc/'bin/aarch64-openwrt-linux-musl-'),KBUILD_BUILD_TIMESTAMP='2026-12-02 00:00:00 UTC',
             KBUILD_BUILD_USER='openwrt',KBUILD_BUILD_HOST='w1700k',KBUILD_BUILD_VERSION='1')
    return p.sandbox(obj)+['/usr/bin/make','-C',str(trees['kernel']),'O='+str(obj),'-j1'],env


def check_inputs(run,inputs):
    lock,buildroot,seed,cfg,trees,expected=p.sources()
    argv,env=command(p.directory(run,'kbuild'),trees)
    p.require(inputs['format']=='w1700k-worktree-kernel-input-v1' and inputs['source_lock_sha256']==p.LOCK_PIN and
              inputs['source_audit_sha256']==p.AUDIT_PIN and inputs['clean_output'] is True and
              inputs['paths']=={k:str(v) for k,v in trees.items()} and inputs['source_trees']==expected and
              inputs['config_seed_sha256']==p.digest(seed) and inputs['config_sha256']==p.digest(cfg) and
              inputs['helpers']==helper_pins() and set(p.BASE_SUPPORT)<=inputs['support'].keys() and
              inputs['support']==p.support(inputs['support']) and inputs['board_config_sha256']==p.digest(buildroot/'.config') and
              inputs['argv']==argv and inputs['env']==env and inputs['sandbox_sha256']==p.digest(Path(argv[0])),
              'Wrong selected kernel inputs')
    for name,tree in trees.items():
        p.require(p.digest(p.path_under(run,name+'-inputs.jsonl'))==expected[name]['sha256'] and
                  p.inventory(tree)==expected[name],'Input tree changed: '+name)
    return lock


def verify(run,pin,terminal_pin):
    inputs,_=p.read_pinned(p.path_under(run,'inputs.json'),pin)
    lock=check_inputs(run,inputs)
    doc,_=p.read_pinned(p.path_under(run,'kernel-result.json'),terminal_pin)
    seen=result(p.directory(run,'kbuild'),lock['kernel'],inputs)
    p.require(doc==dict(format='w1700k-worktree-kernel-result-v1',inputs_sha256=pin,source_lock_sha256=p.LOCK_PIN,
              **seen,source_rechecked=True,world=False,hardware=False),'Terminal kernel readback differs')
    return doc


def build(name):
    with ExitStack() as held:
        p.replay.acquire_writers(held)
        budget=p.admission(12<<30)
        lock,buildroot,seed,cfg,trees,expected=p.sources()
        run=p.link.output_name(p.SCRATCH,name);run.mkdir()
        stage='admission'
        try:
            p.save(run/'admission.json',budget)
            obj=run/'kbuild';obj.mkdir()
            captured={k:p.capture(v,run/(k+'-inputs.jsonl')) for k,v in trees.items()}
            p.require(captured==expected,'Source input differs from independent native preparation')
            p.require(not any(obj.iterdir()),'Output is not empty')
            shutil.copyfile(seed,obj/'.config')
            argv,env=command(obj,trees)
            inputs=dict(format='w1700k-worktree-kernel-input-v1',source_lock_sha256=p.LOCK_PIN,source_audit_sha256=p.AUDIT_PIN,
                        paths={k:str(v) for k,v in trees.items()},source_trees=captured,helpers=helper_pins(),support=p.support(p.BASE_SUPPORT),
                        config_seed_sha256=p.digest(seed),config_sha256=p.digest(cfg),board_config_sha256=p.digest(buildroot/'.config'),
                        sandbox_sha256=p.digest(Path(argv[0])),env=env,argv=argv,clean_output=True,invocation=os.environ['INVOCATION_ID'])
            p.save(run/'inputs.json',inputs);pin=p.digest(run/'inputs.json')
            print('Admitted clean current kernel:',pin,flush=True)
            for stage,goals in [('config',['olddefconfig']),('drivers',list(OBJECTS)),('kernel',['vmlinux','modules'])]:
                with (run/(stage+'.log')).open('xb') as log:
                    subprocess.run(argv+goals,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=10800)
                p.require(p.digest(obj/'.config')==inputs['config_sha256'],'Unexpected resolved configuration')
                if stage=='drivers':
                    p.save(run/'driver-objects.json',dict(inputs_sha256=pin,objects=objects(obj),
                           terminal_kernel=False,modules_linked=False,hardware=False))
                    print('Current composite objects:',p.digest(run/'driver-objects.json'),flush=True)
            stage='postflight'
            check_inputs(run,inputs)
            p.require(p.digest(run/'inputs.json')==pin and p.digest(Path(argv[0]))==inputs['sandbox_sha256'],'Build machinery changed')
            p.save(run/'kernel-result.json',dict(format='w1700k-worktree-kernel-result-v1',inputs_sha256=pin,
                   source_lock_sha256=p.LOCK_PIN,**result(obj,lock['kernel'],inputs),source_rechecked=True,world=False,hardware=False))
            print('Terminal current kernel:',p.digest(run/'kernel-result.json'),flush=True)
        except Exception as exc:
            p.save(run/'failure.json',dict(stage=stage,error=repr(exc),passed=False))
            raise


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('name');a.add_argument('--verify',nargs=2,metavar=('INPUT','RESULT'))
    args=a.parse_args()
    if args.verify:print(json.dumps(verify(p.directory(p.SCRATCH,args.name),*args.verify),indent=2))
    else:build(args.name)
