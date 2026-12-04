"""Read back selected package inputs; never start a build, stage an image, or run package scripts."""
from pathlib import Path
import shutil
import subprocess
from candidate import CK, FW, ROOT, get, i, need, sha


def verify(tmp):
    tx7=get(FW/'TX7.json');r7=get(i['R6']/'TX6P5.json')['packages'];pins=i['identity']()
    rel=get(ROOT/'firmware/source-lock.json')['build_directory'];build=ROOT/rel
    arch=i['RAW'].parents[2]/'release-b';pkg=tx7['package'];area=i['AREA']
    a,=(arch/'one/out').rglob(pkg['archive']);b,=(arch/'two/out').rglob(pkg['archive'])
    core=area/'publish-apk-a'/r7['core_apk'];meta=r7['candidate']
    need(sha(a)==sha(b)==pkg['archive_sha256']==tx7['solver']['selected_archive'] and
         sha(core)==meta['adjacent']['kmod-mt76-core']['sha256'] and pins['lock']==tx7['source_lock'],'Unbound APK selection')
    apk=ROOT/'.build/merged-openwrt/staging_dir/host/bin/apk'
    def unpack(archive,label):
        out=tmp/label;out.mkdir()
        subprocess.run([apk,'--no-network','--allow-untrusted','extract','--no-chown','--destination',out,archive],
                       check=True,capture_output=True,timeout=30)
        need(not any(f.is_symlink() for f in out.rglob('*')),'Unexpected link in pinned package')
        return out
    root=unpack(a,'npu-apk');installed={p.name:sha(p) for p in (root/'lib/firmware/airoha').iterdir()}
    need(installed==pkg['extracted'] and set(installed.values())=={pins['code'],pins['data'],pins['pair']},
         'Different firmware in native APK')
    corefile,=unpack(core,'core-apk').rglob('mt76.ko')
    need(sha(corefile)==meta['adjacent']['kmod-mt76-core']['installed'] and sha(i['CORE'])==pins['core'] and
         sha(i['RADIO'])==meta['module']==pins['radio'],'Wrong kernel module inputs')
    prev=get(CK/'2026-12-03-tx4-world/TERMINAL.json')['tx4_world']
    need(prev['failed_stage']=='world' and 'Insufficient backing reserve' in prev['error'] and not prev['verified_world'],
         'Wrong predecessor world receipt')
    evidence=dict(source_lock=pins['lock'],package=sha(a),extracted=installed,repeated_firmware_archive=sha(b),
                  core_archive=sha(core),installed_core=sha(corefile),linked_core=pins['core'],linked_radio=pins['radio'],
                  radio_archive_from_prior_reproducible_receipt=meta['sha256'],radio_reopened_as_archive=False,
                  prior_world_failure=prev['failure_receipt_sha256'],checked_default_build_directory=rel,
                  candidate_packaged=False,full_fit_verified=False,physical=False)
    backing={k:shutil.disk_usage('/mnt/'+k).free//(1<<20) for k in ('c','d')}
    return evidence,dict(backing_free_mib=backing,floor_mib={'c':40960,'d':16384},above_floor=backing['c']>40960 and
                         backing['d']>16384,selected_worktree=build.is_dir(),
                         selected_images=sorted(str(f.relative_to(build)) for f in (build/'bin/targets/airoha').rglob('*.itb')))
