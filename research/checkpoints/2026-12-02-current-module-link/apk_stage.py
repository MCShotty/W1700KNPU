"""Build and extract the real unsigned OpenWrt package without installing it or running its scripts."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess

from refresh_inputs import HERE, LOCK, ROOT, current_evidence, digest, link, path_under, require, save
from build_firmware import selected_build, stage_checked_pair
import pair_install

FIRMWARE = 'airoha-en7581-mt7996-npu-firmware'
PAIR = link.SCRATCH / 'openwrt-upgrade-20261202/checked-pair'


def tools_for_build():
    config = (ROOT / 'firmware/build.config').read_text().splitlines()
    require('CONFIG_USE_APK=y' in config and '# CONFIG_SIGN_EACH_PACKAGE is not set' in config,
            'This offline package check expects unsigned APKs')
    tc = path_under(ROOT, '.build/merged-openwrt/staging_dir/toolchain-aarch64_cortex-a53_gcc-14.4.0_musl',
                    directory=True)
    return tc, path_under(tc.parent, 'host', directory=True)


def make_args(build, work, package_dir, package_build, stamp, extra=()):
    tc, host = tools_for_build()
    return ['/usr/bin/make', '-r', '-j1', '--no-print-directory', '-C', str(build / package_dir), '-f', 'Makefile',
            '-f', str(HERE / 'package.mk'), 'TOPDIR=' + str(build), 'PKG_BUILD_DIR=' + str(package_build),
            'STAGING_DIR_HOST=' + str(host), 'STAGING_DIR_HOSTPKG=' + str(tc.parent / 'hostpkg'),
            'TOOLCHAIN_DIR=' + str(tc), 'TARGET_CROSS=' + str(tc / 'bin/aarch64-openwrt-linux-musl-'),
            'STAGING_DIR=' + str(work / 'stage'), 'STAGING_DIR_ROOT=' + str(work / 'root'),
            'OUTPUT_DIR=' + str(work / 'out'), 'PACKAGE_DIR=' + str(work / 'out/packages'),
            'PKG_INFO_DIR=' + str(work / 'stage/pkginfo'), 'STAMP_BUILT=' + str(stamp), '-o', str(stamp),
            *extra]


def sandbox(build, work, argv, *, bins=None, kernel_abi=None):
    tc, host = tools_for_build()
    base = [ROOT / link.BWRAP, '--unshare-all', '--die-with-parent', '--ro-bind', '/', '/',
            '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--overlay-src', build, '--tmp-overlay', build,
            '--bind', work, work]
    if bins is not None:
        base.extend(['--ro-bind', bins, build / 'bin'])
    if kernel_abi is not None:
        obj, abi = kernel_abi
        # Present the native ABI file without changing the sealed kernel output.
        base.extend(['--overlay-src', obj, '--tmp-overlay', obj, '--ro-bind', abi, obj / '.vermagic'])
    return subprocess.run([*base, *argv], env=dict(PATH=f'{tc}/bin:{host}/bin:/usr/local/bin:/usr/bin:/bin',
                          HOME='/tmp', LC_ALL='C'), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=240, umask=0o022)


def run_make(build, work, argv, label, **kwargs):
    result = sandbox(build, work, argv, **kwargs)
    with (work / (label + '.log')).open('xb') as log:
        log.write(result.stdout)
    require(result.returncode == 0, label + ': ' + result.stdout.decode(errors='replace')[-1700:])
    return result.stdout.decode()


def check_payload_permissions(doc):
    """Check recorded ACLs; archive extraction deliberately does not chown."""
    for directory in doc['paths']:
        require(directory.get('acl') == dict(mode=0o755,user='root',group='root'),
                'Wrong APK directory permissions or owner: '+str(directory.get('name','/')))
        for f in directory.get('files',[]):
            name = f['name']
            mode = 0o644
            if 'target' in f:
                # The selected kmods only link early autoload entries to their matching rule.
                require(directory.get('name') == 'etc/modules-boot.d' and '/' not in name and
                        f['target'] == (bytes.fromhex('00a0')+('../modules.d/'+name).encode()).hex(),
                        'Unexpected native package link: '+name)
                mode = 0o777
            require(f.get('acl') == dict(mode=mode,user='root',group='root'),
                    'Wrong APK file permissions or owner: '+name)


def apk_metadata(archive):
    _, host = tools_for_build()
    apk = path_under(host, 'bin/apk')
    raw = subprocess.check_output([apk, '--no-network', 'adbdump', '--format', 'json', archive])
    doc = json.loads(raw)
    require(isinstance(doc, dict) and isinstance(doc.get('info'), dict) and isinstance(doc.get('paths'), list),
            'Invalid native APK metadata')
    check_payload_permissions(doc)
    return doc


def extract(build, work, archive, dest):
    _, host = tools_for_build()
    dest.mkdir()
    require(dest.resolve() == dest and dest.is_relative_to(work), 'Unbound APK extraction directory')
    result = sandbox(build, dest, [host / 'bin/apk', '--no-network', '--allow-untrusted', 'extract',
                                   '--no-chown', '--destination', dest, archive])
    require(result.returncode == 0, 'APK extraction failed: ' + result.stdout.decode(errors='replace')[-1200:])


def new_work(root, name):
    root.mkdir(exist_ok=True)
    work = link.output_name(path_under(ROOT / '.local', root, directory=True), name)
    work.mkdir()
    for d in ('stage/pkginfo', 'root', 'out/packages'):
        (work / d).mkdir(parents=True)
    return work


def verify_firmware_archive(build, work, archive, expected, dest, *, version='20261124-r4'):
    meta = apk_metadata(archive)
    require(meta['info']['name'] == FIRMWARE and meta['info']['arch'] == 'aarch64_cortex-a53' and
            meta['info']['version'] == version and meta['info']['depends'] == ['libc'],
            'Wrong firmware package identity or dependency')
    extract(build, work, archive, dest)
    fwroot = path_under(dest, 'lib/firmware/airoha', directory=True)
    hashes = {p.name:digest(path_under(fwroot,p.name)) for p in fwroot.iterdir()}
    roster = {'lib/firmware/airoha/' + n for n in expected} | {'lib/apk/packages/' + FIRMWARE + '.list'}
    require({p.relative_to(dest).as_posix() for p in dest.rglob('*') if not p.is_dir()} == roster and
            not any(p.is_symlink() for p in dest.rglob('*')) and hashes == expected,
            'Unexpected files or bytes in the firmware archive')
    return meta['info'], hashes


def firmware(name):
    evidence = current_evidence()
    require(digest(LOCK) == evidence['source_lock_sha256'], 'Unexpected source lock')
    build = selected_build(ROOT)
    prior = evidence['firmware_install']
    actual = pair_install.check(PAIR.relative_to(ROOT), prior['manifest_sha256'])
    require(actual == prior, 'Wrong firmware inputs or failing install control')
    work = new_work(ROOT / '.local/npu-current-package-stage', name)
    bins = work / 'bin'
    private = bins / 'pair'
    private.mkdir(parents=True)
    for n in pair_install.NAMES:
        shutil.copyfile(path_under(PAIR, n), private / n)
    stage_checked_pair(work, private, 'native-apk')
    package_build = work / 'fw-obj'
    package_build.mkdir()
    # The native install consumes the checked pair directly. Its verified manifest is the external build receipt.
    argv = make_args(build, work, 'package/firmware/linux-firmware', package_build, PAIR / 'manifest.json',
                     ['NPU_PACKAGE=' + FIRMWARE, 'npu-package-archive'])
    run_make(build, work, argv, 'firmware-pack', bins=bins)
    archives = list((work / 'out').rglob('*.apk'))
    require(len(archives) == 1, 'Expected one native firmware APK')
    archive = archives[0]
    meta, hashes = verify_firmware_archive(build, work, archive, prior['installed'], work / 'extracted')
    bad = work / 'missing-data'
    for d in ('stage/pkginfo', 'root', 'out/packages', 'fw-obj', 'bin/npu-checked'):
        (bad / d).mkdir(parents=True)
    for n in ('CODE.bin', 'manifest.json'):
        target = pair_install.NAMES[n]
        shutil.copyfile(path_under(private, 'package/' + target), bad / 'bin/npu-checked' / target)
    invalid = make_args(build, bad, 'package/firmware/linux-firmware', bad / 'fw-obj', PAIR / 'manifest.json',
                        ['NPU_PACKAGE=' + FIRMWARE, 'npu-package-archive'])
    failed = sandbox(build, bad, invalid, bins=bad / 'bin')
    with (bad / 'missing-data.log').open('xb') as f:
        f.write(failed.stdout)
    require(failed.returncode != 0 and b'cannot stat' in failed.stdout and
            pair_install.NAMES['DATA.bin'].encode() in failed.stdout and not next((bad / 'out').rglob('*.apk'), None),
            'Missing DATA did not reject native APK creation')
    require(digest(LOCK) == evidence['source_lock_sha256'], 'Source lock changed')
    save(work / 'result.json', dict(source_lock_sha256=digest(LOCK), manifest_sha256=prior['manifest_sha256'],
         archive=archive.relative_to(work).as_posix(), apk_sha256=digest(archive), apk_bytes=archive.stat().st_size,
         package=meta['name'], version=meta['version'], arch=meta['arch'],
         checked_files=hashes, package_script=digest(HERE / 'package.mk'), producer=digest(Path(__file__)),
         native_openwrt_package=True, rejected_missing_data_archive=True, payload_permissions_verified=True,
         signed=False, installed=False, image=False, hardware=False))
    print('Verified checked firmware archive:', archive, digest(archive))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--name', required=True)
    firmware(p.parse_args().name)
