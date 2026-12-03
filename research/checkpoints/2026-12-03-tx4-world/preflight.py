"""Qualify tx4 build inputs and postflight before a serialized full world; never start a compiler."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

import dispatch as d
from verify_merged_image import extract_fit_components


def historical():
    build=d.HOST/'.build/merged-openwrt';out=build/'bin/targets/airoha/an7581'
    doc=json.loads((out/'profiles.json').read_bytes());p=doc['profiles'][d.roster.BOARD]
    e,=[x for x in p['images'] if x['type']=='sysupgrade']
    image=d.known(out/e['name'],'978f9ddd735e860df25ebab52dfeb1ef2b6fa991832c90893c4916dfa335f33f')
    d.need(e['sha256']==d.digest(image),'Different historical profile')
    with TemporaryDirectory(dir=d.AREA) as folder:
        tmp=Path(folder);_,_,parts=extract_fit_components(image,tmp)
        checks=d.roster.audit(out,p,parts['rootfs'],doc['linux_kernel']['version'],(build/'.config').read_text(),
                              (build/'tmp/.packageinfo').read_text(),build/'staging_dir/target-aarch64_cortex-a53_musl/image',tmp)
    d.need(len(checks['installed'])==218 and len(checks['modules'])==78,'Incomplete historical fixture')
    return dict(image_sha256=e['sha256'],revision=doc['version_code'],packages=len(checks['installed']),
                selected=len(checks['selected']),modules=len(checks['modules']),uboot=checks['build_only'],
                current_world=False)


def probe(attempt):
    head=d.frozen();d.budgets();d.qualify.admit()
    subprocess.run([sys.executable,'-B',d.HERE/'dispatch.py','--probe','--attempt',attempt],check=True,timeout=700)
    file=d.AREA/('world-probe-'+attempt)/'dispatch/probe.json'
    result=json.loads(file.read_bytes());docs=d.receipts();package=docs['PACKAGE.json']
    d.need(result['lock']==d.LOCK and result['make']['package_prereq']=='passed' and
           result['namespace']['mounted_firmware']==package['extracted'],'Unqualified world namespace')
    stage=d.SCRATCH/'dec03-e5a5-tx3-audit/radio/mt76';rb=stage.parents[1]/'radio-result.json'
    radio=json.loads(d.known(rb,d.check.TX3).read_bytes());k=d.SCRATCH/'current-2cca-kernel-c/kbuild'
    d.known(k.parent/'kernel-result.json','c68f9d9e2c24382b64eecb768131de10d8d2c5e6b25c0c4203c8dd0a8bbfd0ef')
    lock=json.loads(d.known(d.ROOT/'firmware/source-lock.json',d.LOCK).read_bytes())
    standalone=d.radio_matrix(k,stage,radio['products'],lock)
    hist=historical();sel=d.selection();units=(*sel.other_predecessors,sel.previous)
    for blocker in units:
        def status(*args):
            return 'active' if args[3]==blocker else 'inactive'
        with patch('world.out',side_effect=status):
            try:d.check_predecessors(sel)
            except ValueError as exc:d.need(str(exc).endswith(blocker),'Wrong scheduler exclusion')
            else:raise ValueError('An existing or queued compiler was admitted')
    try:d.known(d.ORIGINAL/'en7581_MT7996_npu_rv32.bin',lock['checked_npu_pair']['code'])
    except ValueError:pass
    else:raise ValueError('Original firmware selected in place of tx4')
    # This unit cannot admit a 1536 MiB compiler even if the live predecessor exits mid-probe.
    denied=subprocess.run([sys.executable,'-B',d.HERE/'dispatch.py','--world','--attempt','a'],
                          text=True,capture_output=True,timeout=140)
    d.need(denied.returncode and 'Not the selected compiler cgroup' in denied.stderr and
           not (d.AREA/'world-a').exists() and d.frozen()==head,'Probe could authorize a compiler')
    reviewed=d.reviewed_predecessors()
    cached=json.loads((d.HERE/'SOURCE-CACHE.json').read_bytes())['authority']
    d.need(result['namespace']['public_archives']==dict(files=cached['total'],pins_sha256=cached['pins_sha256'],
           lz4_download='passed'),'Missing selected archive readback')
    d.save(d.AREA/'ready.json',dict(source_lock=d.LOCK,frozen_head=head,probe_only=True,probe_sha256=d.digest(file),
           config=d.CONFIG,firmware=package['extracted'],native_apk_sha256=package['archive_sha256'],namespace=result['namespace'],
           make=result['make'],test_cases=len(standalone['cases']),standalone_replay=standalone,compiler_denial='wrong cgroup',
           predecessors=reviewed,cache_receipt=d.digest(d.HERE/'SOURCE-CACHE.json'),
           all_scheduler_exclusions=list(units),historical_inventory=hist,full_world=False,hardware=False))
    print('Qualified tx4 world launcher:',d.digest(d.AREA/'ready.json'),flush=True)


if __name__=='__main__':
    c=argparse.ArgumentParser(description=__doc__);c.add_argument('--attempt',choices=tuple('abcdef'),default='c')
    probe(c.parse_args().attempt)
