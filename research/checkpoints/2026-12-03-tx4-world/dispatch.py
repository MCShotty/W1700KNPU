"""Build tx4 once with a verified public cache and only the selected checked firmware."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]; CK=HERE.parent; RET=CK/'2026-12-03-npu-txdone-return'
sys.path[:0]=[str(RET),str(CK/'2026-12-03-host-tx'),str(CK/'2026-12-03-npu-tx-submit'),str(ROOT/'tools'),str(ROOT/'tests/npu')]
import qualify
from world import Selection,execute,check_predecessors
from world_inputs import digest,known,need,save
import check
from successor import LOCK,NEW_MANIFEST
import roster
import public_inputs

HOST=Path('/home/captain/W1700KNPU');SCRATCH=HOST/'.local/npu-build-scratch/native-c2'
LINK='dec03-e5a5-tx4'; AREA=SCRATCH/'dec03-e5a5-tx4-world'
PROOF=SCRATCH/'dec03-tx3-return-a'
PAIR=PROOF/'rv32-final-b/logical/checked-pair'
ORIGINAL=SCRATCH/'dec03-e5a5-audit/selected-world/current-pair-a/originals'
SOURCE='4ee6901b31a66dcb4812bd18b1d43ca6a6c2fb80'
CONFIG='d41b2e3ef05be05f11b0bba8f0b2d09f760d02bed18fb80128d387eac611401b'
REV='r38721-merged-e5a5b349ed-tx4'
RECEIPTS={'PREPARED.json':'037be2b55b48af8e9ebfc77aebf20c1a393e54ed60bd298a4fc6f17a014d879b',
          'PACKAGE.json':'accb3c9e616d3174baeb4788c43ef61567de51c99f926c298ebcd963d0abd21a',
          'RESET.json':'b744fd4eaff149f52eba474f3391828eb53c2d79ac265f9ea7edae65e44ed236',
          'TX4.json':'8e916ea9350f082723440e73cc4a34aebf21980483cf5db29d471db6f5fa8b86'}
FILES={'code':'en7581_MT7996_npu_rv32.bin','data':'en7581_MT7996_npu_data.bin','manifest':'w1700k-npu-pair.json'}
PARENT='w1700k-tx1-world-b.service'; OLD_WAIT='w1700k-tx3-after-parent.service'; OLD_CHILD='w1700k-tx3-world-a.service'
WORLD_UNIT='w1700k-tx4-world-'
STANDALONE='810b7312d3cce8ea7c7f61067638a1ee1acf83f76c54c240b6d04cb0298790df'


def git(*args):
    return subprocess.check_output(['git','--no-optional-locks','-C',ROOT,*args],text=True).strip()


def frozen():
    need(ROOT==SCRATCH/LINK and not git('status','--porcelain'),'Unfrozen tx4 project')
    git('merge-base','--is-ancestor',SOURCE,'HEAD')
    need(not git('diff','--name-only',SOURCE,'HEAD','--','firmware','tests/npu','tools/build_npu_pair.py',
                 'tools/build_firmware.py','tools/npu_image.py'),'Firmware producer changed after qualification')
    return git('rev-parse','HEAD')


def receipts():
    return {n:json.loads(known(RET/n,sha).read_bytes()) for n,sha in RECEIPTS.items()}


def selected_stage(lock):
    docs=receipts();prep,pkg,reset,proof=(docs[k] for k in RECEIPTS)
    pins=lock['checked_npu_pair'];pair={FILES[n]:pin for n,pin in pins.items()}|{FILES['manifest']:NEW_MANIFEST}
    need(prep['source_commit']==SOURCE and prep['config_sha256']==CONFIG and
         prep['source_lock']==pkg['source_lock']==reset['source_lock']==proof['return_matrix']['source_lock']==LOCK,
         'Mixed tx4 qualifications')
    need(proof['delta']['identical_builds']==2 and len(proof['rejected_controls'])==3 and
         proof['interleaved']['followup']['packet_returns']==2 and pkg['extracted']==pair and
         pkg['missing_data_refused'] and reset['parked']==[1]*8 and reset['published']['CODE-copied.bin']==pins['code'],
         'Incomplete firmware, package or reset evidence')
    apk=PROOF/'native-apk-a';path=apk/'out/packages/aarch64_cortex-a53/base'/pkg['archive']
    known(path,pkg['archive_sha256']);need(path.stat().st_size==pkg['bytes'],'APK changed')
    stage=apk/'readback/lib/firmware/airoha'
    for directory in (stage,PAIR.parent/'deploy/bin/submit/package'):
        need(directory.resolve(strict=True)==directory and {p.name for p in directory.iterdir()}==set(pair),
             'Unexpected firmware staging directory')
        for n,pin in pair.items():
            f=known(directory/n,pin);need(f.stat().st_mode&0o777==0o644,'Unexpected firmware payload mode')
    for source,key in (('CODE.bin','code'),('DATA.bin','data')):known(PAIR/source,pins[key])
    meta=json.loads(known(PAIR/'manifest.json',NEW_MANIFEST).read_bytes())
    for name,pin in meta['inputs'].items():
        if not name.startswith('.local/'):known(ROOT/name,pin)
    return stage,pair


def radio_matrix(kbuild,radio,pins,lock):
    need(kbuild.resolve(strict=True)==kbuild and radio.resolve(strict=True)==radio,'Unexpected world object root')
    proof=check.driver_cases(PAIR,kbuild,radio,pins=pins,lock_pin=LOCK,firmware=tuple(lock['checked_npu_pair'][n] for n in ('code','data')),
                             manifest_pin=NEW_MANIFEST,retry=True,originals=ORIGINAL)
    expected=receipts()['TX4.json']['return_matrix']
    rows=json.loads(json.dumps(proof['rows']))
    need(rows==expected['rows'] and proof['geometry']==expected['geometry'] and
         proof['kernel_linked_functions'].keys()==expected['kernel_linked_functions'].keys(),
         'Selected kernel or radio behavior differs from tx4')
    return dict(radio=pins,kernel_objects=proof['kernel_objects'],kernel_functions=proof['kernel_linked_functions'],
                geometry=proof['geometry'],cases=[dict(bytes=r['length'],token=r['token'],queue=r['group'],
                unmapped=r['returned']['unmapped_length'],reset_errno=r['returned'].get('reset_errno')) for r in proof['rows']],
                physical_dma_retirement=False)


def world_radio(run,fit):
    lock=json.loads(known(ROOT/'firmware/source-lock.json',LOCK).read_bytes())
    need(fit['revision']==REV and fit['checked_pair']==receipts()['PACKAGE.json']['extracted'],'Not the selected FIT')
    plat=run/'objects/target-aarch64_cortex-a53_musl/linux-airoha_an7581';kernel=plat/('linux-'+lock['kernel'])
    radio=plat/'mt76-2026.10.28~0936617d'
    pins={p:fit['modules'][n]['linked_sha256'] for p,n in [('mt76.ko','mt76'),('mt76-connac-lib.ko','mt76-connac-lib'),
                                                         ('mt7996/mt7996e.ko','mt7996e')]}
    result=radio_matrix(kernel,radio,pins,lock)
    return dict(result,from_world_objects=True,world_kernel_sha256=digest(kernel/'vmlinux'))


def image_check(run,doc,image,rootfs,installed,mods,tmp):
    lock=json.loads(known(ROOT/'firmware/source-lock.json',LOCK).read_bytes());tree=ROOT/lock['build_directory']
    config=known(tree/'.config',CONFIG).read_text();p=doc['profiles'][roster.BOARD]
    cross=run/'upper'/tree.name/'staging_dir/target-aarch64_cortex-a53_musl/image'
    a=roster.audit(image.parent,p,rootfs,lock['kernel'],config,(tree/'tmp/.packageinfo').read_text(),cross,tmp)
    need(a['installed']==installed and len(a['selected'])==216 and
         all(a['modules'][n+'.ko']['sha256']==r['packaged_sha256'] for n,r in mods.items()),'Incomplete tx4 rootfs audit')
    return a


def budgets():
    qualify.UNITS.update({OLD_WAIT:32<<20,OLD_CHILD:1536<<20,'w1700k-tx4-after-tx1.service':32<<20})
    qualify.UNITS.update({WORLD_UNIT+n+'.service':1536<<20 for n in 'ab'})


def reviewed_predecessors():
    old=SCRATCH/'dec03-e5a5-tx1-audit/world-b/dispatch'
    waiter=SCRATCH/'dec03-e5a5-tx3-audit/after-parent-a'
    files=[(old/'launch.json','2160f09010e5c0207f6f7811245ff70fb80c124a63771614e57aae73e5ee565f'),
           (old/'failure.json','629a38b70d2ddb300791956e3f59710a6afff03b64b4426e8354f2fdb34d7f24'),
           (old/'world.log','1b75ba400eef8c9e25b3f527023db5e7f508d6a0b6de81141c0a3325b923feea'),
           (waiter/'failure.json','cbbbaa5087bf779d9b6d0e9596990e359048fdecb3f4e016d62ceb115a4b0874')]
    for path,pin in files:known(path,pin)
    need('ERROR: tools/lz4 failed to build.' in files[2][0].read_text(errors='replace') and
         not (old/'world.json').exists() and not (waiter.parent/'world-a').exists(),'Unexpected predecessor output')
    invokes={PARENT:'2d8377a9cb5142898400d2c72d284cdf',OLD_WAIT:'490e7e526869413abf748af9de576904',OLD_CHILD:''}
    for unit,inv in invokes.items():
        props=['ActiveState','MainPID','InvocationID','Result','ExecMainStatus']
        state=dict(l.split('=',1) for l in subprocess.check_output(['systemctl','--user','show',unit,
                   *['--property='+p for p in props]],text=True).splitlines())
        need([state[p] for p in props]==(['failed','0',inv,'exit-code','1'] if inv else
             ['inactive','0','','success','0']), 'Predecessor status changed: '+unit)
    return dict(units=invokes,parent_log=files[2][1],waiter_failure=files[3][1],missing='lz4-1.10.0.tar.zst')


def compiler_unit(attempt):
    group=Path('/proc/self/cgroup').read_text().strip().split('::',1)[1]
    need(Path(group).name==WORLD_UNIT+attempt+'.service','Not the selected compiler cgroup')
    qualify.growth(group,1536<<20)


def selection():
    return Selection(linked=LINK,pin=LOCK,config=CONFIG,revision=REV,output=AREA,evidence=RET/'PACKAGE.json',
                     module=STANDALONE,previous=PARENT,other_predecessors=(OLD_WAIT,OLD_CHILD),
                     runner=HERE/'dispatch.py',selected_firmware=selected_stage,image_check=image_check,
                     source_cache=public_inputs.selected,cache_check=public_inputs.mounted,
                     radio_check=world_radio,extra_helpers=(HERE/'roster.py',HERE/'public_inputs.py',HERE/'source_closure.py',
                     HERE/'SOURCE-CACHE.json',RET/'successor.py',RET/'check.py',
                     RET/'linux_return.py',RET/'return_peer.py',CK/'2026-12-03-npu-tx-submit/peer.py',
                     CK/'2026-12-03-npu-tx-submit/host.py',CK/'2026-12-03-host-tx/wire.py',
                     ROOT/'tests/npu/test_tx_token_kernel_native.py',ROOT/'tools/verify_merged_image.py'))


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);mode=cli.add_mutually_exclusive_group(required=True)
    mode.add_argument('--probe',action='store_true');mode.add_argument('--world',action='store_true')
    cli.add_argument('--attempt',choices=tuple('abcdef'),default='a');a=cli.parse_args()
    head=frozen();budgets()
    if a.world:
        check_predecessors(selection())
        compiler_unit(a.attempt)
        ready=json.loads((AREA/'ready.json').read_bytes())
        need(ready['source_lock']==LOCK and ready['frozen_head']==head and ready['probe_only'] is True and
             ready['test_cases']==7 and ready['compiler_denial']=='wrong cgroup' and
             ready['predecessors']==reviewed_predecessors() and
             ready['cache_receipt']==digest(HERE/'SOURCE-CACHE.json') and ready['historical_inventory']['modules']>0,
             'Missing qualification for this dispatcher')
    AREA.mkdir(exist_ok=True,mode=0o700)
    execute(a.probe,a.attempt,selection())
    need(frozen()==head,'Dispatcher checkout changed during execution')
