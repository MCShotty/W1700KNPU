"""Ask the selected OpenWrt download targets for their inputs without fetching or modifying the source."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
HOST=Path(subprocess.check_output(['git','-C',ROOT,'rev-parse','--path-format=absolute','--git-common-dir'],text=True).strip()).parent
SCRATCH=HOST/'.local/npu-build-scratch/native-c2'
AREA=SCRATCH/'dec03-e5a5-audit/selected-world'
LOCK='e4e47ec3301d06d1d557f33e3ad24ab255dc419daef8cb5620a6e35eb2c1b800'
CONFIG='7eeacf8f6256ba9036e1b1b5f4b4221442a66933fb2f2fa488ba5cb4f64f9f12'
DOWNLOAD='d03179adb271ce3eee78ceab72a20289608452fa815c53f4960c6f8de432703f'
TOP='af1fa7826847cab812cea28459dc0cc9946c790a17fd44ce0155cbf71618eb45'
BWRAP='12f8d2268caed87b5325ac1cfe5800e3914018c12549b055e9778e94a70a6f7f'
GOALS=('tools/download','toolchain/download','package/download','target/download')
MARK='W1700K-DL|'
SAFE=re.compile(r'[a-zA-Z0-9_+][a-zA-Z0-9._+~%@=-]*\Z')


def need(ok,msg):
    if not ok:raise ValueError(msg)


def digest(path):
    with path.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


def known(path,pin):
    need(path.resolve(strict=True)==path and path.is_file() and re.fullmatch('[0-9a-f]{64}',pin) and digest(path)==pin,'Wrong authority: '+str(path))
    return path


def save(path,value):
    with path.open('x') as stream:json.dump(value,stream,indent=2);stream.write('\n')


def sources():
    lock=json.loads(known(ROOT/'firmware/source-lock.json',LOCK).read_bytes());build=ROOT/lock['build_directory']
    box=known(HOST/'.local/npu-bwrap-xino-20261021/bin/bwrap',BWRAP)
    need(build.resolve(strict=True)==build and AREA.resolve(strict=True)==AREA and AREA.stat().st_dev!=HOST.stat().st_dev,'Wrong workspace')
    for repo,pin in [(build,lock['openwrt']['base']),*((build/'feeds'/n,r['commit']) for n,r in lock['feeds'].items())]:
        need(subprocess.check_output(['git','-C',repo,'rev-parse','HEAD'],text=True).strip()==pin,'Wrong prepared checkout')
    known(build/'.config',CONFIG);known(build/'include/download.mk',DOWNLOAD);known(build/'include/toplevel.mk',TOP)
    return build,box


def instrument(build):
    source=(build/'include/download.mk').read_text()
    start='  $(DL_DIR)/$(FILE):\n';before,sep,tail=source.partition(start)
    need(sep and tail.count(start)==0 and tail.rstrip().endswith('endef') and tail.count('endef')==1 and
         '  download: $(DL_DIR)/$(FILE)' in before and '$(call DownloadMethod/' in tail,'Download hook changed')
    fields=('CURDIR','FILE','HASH','MIRROR_HASH','VENDOR_FILE','VENDOR_HASH','SOURCE_VERSION','URL','URL_FILE','VENDOR_URL')
    expr=MARK+'|'.join('$('+f+')' for f in fields)+'|$(call dl_method,$(URL),$(PROTO))'
    # Defer make's info call until this particular download target actually executes.
    return before+start+'\t@$$(info '+expr+') :\n\nendef\n'


def parse(log,build,goal):
    found=[]
    for line in log.splitlines():
        if not line.startswith(MARK):continue
        cols=line[len(MARK):].split('|')
        need(len(cols)==11,'Ambiguous download record')
        directory,name,h,mh,v,vh,rev,urls,url_name,vu,method=cols
        need(Path(directory).is_relative_to(build) and SAFE.fullmatch(name) and (not v or SAFE.fullmatch(v)),'Unexpected archive/path')
        found.append(dict(goal=goal,recipe=Path(directory).relative_to(build).as_posix(),file=name,hash=h,mirror_hash=mh,
                          vendor_file=v,vendor_hash=vh,revision=rev,urls=urls.split(),url_file=url_name,vendor_urls=vu.split(),method=method))
    return found


def run(n):
    need(SAFE.fullmatch(n) and not n.startswith('.'),'Unsafe run name')
    build,box=sources();out=AREA/n;out.mkdir(mode=0o700)
    probe=out/'download.mk';probe.write_text(instrument(build))
    tc=HOST/'.build/merged-openwrt/staging_dir/toolchain-aarch64_cortex-a53_gcc-14.4.0_musl'
    host=tc.parent/'host';env=dict(PATH=f'{host}/bin:{tc}/bin:/usr/local/bin:/usr/bin:/bin',LC_ALL='C',HOME='/tmp',GIT_CONFIG_NOSYSTEM='1')
    rows=[]
    for goal in GOALS:
        cmd=[box,'--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev','--tmpfs','/tmp',
             '--overlay-src',build,'--tmp-overlay',build,'--ro-bind',probe,build/'include/download.mk','--chdir',build,
             '/usr/bin/make','-r','-j1','--no-print-directory','V=s','DL_DIR=/tmp/empty-w1700k-dl','TOOLCHAIN_DIR='+str(tc),goal]
        f=out/(goal.split('/')[0]+'.log')
        with f.open('xb') as log:
            proc=subprocess.run(cmd,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=1200)
        need(proc.returncode==0,'Download traversal failed: '+goal+'; see '+str(f))
        group=parse(f.read_text(errors='replace'),build,goal);need(group,'Empty download goal: '+goal)
        rows+=group;print(goal,len(group),flush=True)
    seen={r['file'] for r in rows}
    need({'linux-6.18.64.tar.xz','mt76-2026.10.28~0936617d.tar.zst','hostapd-2026.08.07~831364bf.tar.zst',
          'openssl-3.5.9.tar.gz'}<=seen and digest(build/'.config')==CONFIG and digest(build/'include/download.mk')==DOWNLOAD,
         'Missing selected target or source drift')
    save(out/'roster.json',dict(source_lock_sha256=LOCK,board_config_sha256=CONFIG,rule_sha256=DOWNLOAD,probe_sha256=digest(probe),
                                goals=GOALS,rows=rows,network_used=False,world_built=False))
    print('Roster',digest(out/'roster.json'),len(seen),flush=True)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name');run(cli.parse_args().name)
