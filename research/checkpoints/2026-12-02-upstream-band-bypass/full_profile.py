"""Run one complete producer-bound positive RV32 profile from the rebased raw reset."""
import argparse
from pathlib import Path
import shutil
import subprocess

import published_runtime as current
import full_caller_replay as positive
import caller_tail_reference as ref
import caller_peer
from link_radio import ROOT, digest, get, path_under, read_pinned, require, save

REFERENCE='1454f8c14d130cea99b9ebaa3fdd38353a0aa0cad2d13702c629d0d5d8116476'
KERNEL_RESULT='a5a0a2aab1ba41c015337b3c4f47c2de15ac7729cc77e11e4b2421cec1d9c5b1'
r=current.link


def bindings(name,pin):
    run=get(r.link.SCRATCH,name)
    d,_=read_pinned(path_under(run,'producer.json'),pin)
    native,_=read_pinned(r.HERE/'NATIVE-INPUTS.json',current.NATIVE)
    refdoc,_=read_pinned(get(r.link.SCRATCH,'ff3d-host-tail-a')/'reference.json',REFERENCE)
    source=ROOT/'firmware/source-lock.json'
    require(d['format']=='w1700k-rebased-module-producer-v1' and
            d['source_lock_sha256']==digest(source)==native['source_lock_sha256']==refdoc['source_lock_sha256'] and
            d['kernel_receipt_sha256']==KERNEL_RESULT and d['kernel_inputs_sha256']==r.INPUT and
            d['kernel_source_lock_sha256']==current.cap.PARENT and d['source_scope_sha256']==r.AUDIT and
            d['checked_pair']==native['checked_firmware']['files'] and
            d['firmware_apk_sha256']==native['checked_firmware']['archive_sha256'] and
            d['wifi_apk_sha256']==native['wifi_scripts']['archive_sha256'] and
            d['wifi_scripts']['recorded_owners_verified'] is True and d['package_readback']['autoload_verified'] is True
            and all(d[k] is False for k in ('world','hardware','modules_loaded','full_rv32_replay')),
            'Wrong current package producer')
    require(refdoc['format']=='w1700k-rebased-rro-reference-v1' and refdoc['caller_sha256']==current.CALLER and
            refdoc['publication_sha256']==current.cap.PUBLISHED and refdoc['checker_sha256']==digest(r.HERE/'host_tail.py') and
            refdoc['positive_total']==19261 and refdoc['raw_firmware_executed'] is False,'Wrong current host oracle')
    require(d['paths']['kernel']==r.KERNEL and d['paths']['packages']=='packages','Unknown build paths')
    obj,_,_=r.wifi.parent(r.KERNEL,KERNEL_RESULT,r.INPUT,'10308e8d63dbd90810e3cb15e1d3698365d5aa7b')
    radio=get(r.link.SCRATCH,d['paths']['radio'])
    raw,_=read_pinned(radio/'wireless-result.json',d['wireless_receipt_sha256'])
    wi,_=read_pinned(radio/'wireless-inputs.json',raw['wireless_inputs_sha256'])
    require(wi['proof']['source_lock_sha256']==d['source_lock_sha256'] and wi['proof']['kernel_receipt_sha256']==KERNEL_RESULT and
            raw['raw']==r.radio.products(obj,get(radio,'work'),d['kernel_release']) and
            sorted(raw['raw']['linked'])==sorted(r.radio.ROOTS)==d['raw_module_roots'] and
            raw['raw']['dependency_closure']==d['closure'],'Radio artifacts drifted')
    pk=get(run,'packages')
    catalog,_=read_pinned(pk/'result.json',d['packages_sha256'])
    require(catalog['package_kernel_abi']==d['package_kernel_abi']==native['kernel_package_abi']['abi'] and
            d['package_readback']['packages']==len(catalog['packages']) and
            d['package_readback']['extracted_modules']==len(catalog['modules'])>=len(d['closure']['modules']),
            'Insufficient native package coverage')
    for row in catalog['packages'].values():
        f=path_under(pk,row['archive'])
        require(digest(f)==row['sha256'] and f.stat().st_size==row['bytes'],'Packaged module changed')
    return d,refdoc


def helper_pins():
    files=[Path(m.__file__).resolve() for m in (current,current.cap,positive,ref,caller_peer,
            current.runtime,current.m,current.runtime.native_cold_observer)]
    files += [r.HERE/'host_tail.py',Path(__file__).resolve()]
    return {str(p.relative_to(ROOT)):digest(p) for p in files}


def run(args):
    import npu_storage_budget as storage
    r.replay.scratch_mount()
    require(shutil.disk_usage(r.link.SCRATCH).free>13<<30 and
            storage.windows_query('W1700K-BuildScratch-20261021')['free_bytes']>13<<30 and
            storage.observe(ROOT)['host']['free_bytes']>(12<<30)+(64<<20),'Insufficient scratch reserve')
    prod,t=bindings(args.producer,args.producer_pin);helpers=helper_pins()
    target=t['profiles'][args.profile];require(target['profile']==args.profile,'Wrong reference profile')
    out=r.link.output_name(r.link.SCRATCH,args.name);out.mkdir()
    save(out/'inputs.json',dict(producer=args.producer,producer_sha256=args.producer_pin,reference_sha256=REFERENCE,
         caller_sha256=current.CALLER,source_lock_sha256=prod['source_lock_sha256'],profile=args.profile,helpers=helpers))
    try:
        state,raw,prefix=current.boot(args.profile)
        require(state.proof['manifest_sha256']==prod['checked_pair']['w1700k-npu-pair.json'] and
                state.proof['code_sha256']==prod['checked_pair']['en7581_MT7996_npu_rv32.bin'],
                'The running pair differs from the package producer')
        classic,exe=ref.build(out)
        require(digest(exe)==t['host_oracle_sha256'],'Actual host oracle changed')
        hostdir=out/'host-reference';hostdir.mkdir()
        host,seq=ref.advance_to_activation(hostdir,classic,exe,raw,state.plan,prefix)
        okay=False
        try:
            extents=prefix['rro_enrollment']['extents']
            active=caller_peer.drive(state,out,raw,extents,host.layout,'activation')
            save(out/'activation.json',active)
            tail=positive.tail(state,active,raw,extents,host,seq,target,out)
            okay=True
        finally:host.close(okay)
        require(helper_pins()==helpers and bindings(args.producer,args.producer_pin)==(prod,t),'Inputs changed during full profile')
        save(out/'result.json',dict(format='w1700k-rebased-raw-positive-profile-v1',**state.proof,producer_sha256=args.producer_pin,
             reference_sha256=REFERENCE,helpers=helpers,initialization=active,tail=tail,positive_requests=target['required_total'],
             modeled_mcu_completions=2050,full_positive_profile=True,independent_terminal_readback=False,physical_retirement=False))
        print('Completed raw positive profile:',args.profile,digest(out/'result.json'),flush=True)
    except Exception as err:
        save(out/'failure.json',dict(profile=args.profile,error=repr(err),passed=False))
        raise
    finally:subprocess.run(['sync','-f',out],check=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--profile',type=int,choices=range(3),required=True)
    for key in ('producer','producer-pin','name'):p.add_argument('--'+key,required=True)
    run(p.parse_args())
