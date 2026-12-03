"""Recreate the reviewed official delta on the selected UBI2 + TX5p1 export."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[3]
PARENT = '4a40fed622415f883a8c059bd2c09065a7c874cb'
OLD = '8f4c921a7a322563a63dc4b140a2159aadff5bab'
FT_TIP = 'c0ed13f6e07f450eba52abdcbd6f31b36438e1ac'
TIP = '3e2654d3e69b35e07d1648afd049b47ff0fee870'
CARRIER = 'e5a5b349ede66094990e7518f35c34cc86e1cad0'
WIFI = 'package/network/config/wifi-scripts/'
AP = WIFI+'files-ucode/usr/share/ucode/wifi/ap.uc'
MK = WIFI+'Makefile'
HOSTAPD = WIFI+'files-ucode/usr/share/ucode/wifi/hostapd.uc'
AFE = 'target/linux/airoha/patches-6.18/250-00-v7.4-ASoC-mediatek-common-permit-to-provide-dedicated-reg.patch'
DUP = AFE.replace('reg.patch','regm.patch')
DIRECT = {'package/network/services/dnsmasq/patches/200-ubus_dns.patch',
          'package/utils/nvram/Makefile','package/utils/nvram/files/nvram-bcm53xx.init',
          'target/linux/bcm53xx/base-files/etc/board.d/01_leds','target/linux/bcm53xx/base-files/etc/board.d/02_network',
          'target/linux/bcm53xx/image/Makefile','target/linux/bcm53xx/patches-6.18/327-ARM-dts-BCM5301X-add-Linksys-EA6900.patch'}
TAIL = {'target/linux/apm821xx/patches-6.18/712-net-ibm-emac-use-page_pool-for-RX-buffers.patch',
        'target/linux/apm821xx/patches-6.18/714-net-ibm-emac-fix-TX-skb-double-free-in-emac_full_tx_.patch',
        'target/linux/apm821xx/patches-6.18/715-net-ibm-emac-fix-MR0-write-in-emac_rx_enable.patch',
        'target/linux/qualcommbe/patches-6.18/0368-net-ethernet-qualcomm-edma-spread-Rx-ring-interrupts-over-cores.patch'}
DIRECT |= TAIL
LABEL = b'r38728-merged-3e2654d3e6-tx5p1'
PATCH, LOCK, CFG, VERSION = ('firmware/patches/openwrt.patch','firmware/source-lock.json',
                             'firmware/build.config','firmware/overlay/openwrt/version')
sha = lambda b: hashlib.sha256(b).hexdigest()


def need(ok, why):
    if not ok:
        raise ValueError(why)


def git(repo, *args, env=None, data=None):
    return subprocess.run(['git','-C',str(repo),*args], input=data, stdout=subprocess.PIPE,
                          check=True, env=env).stdout


def sections(patch):
    chunks = re.split(rb'(?m)(?=^diff --git )', patch)
    need(not chunks[0], 'Unexpected patch preamble')
    result = {}
    for chunk in chunks[1:]:
        match = re.fullmatch(rb'diff --git a/(\S+) b/(\S+)', chunk.splitlines()[0])
        need(match and match[1] == match[2] and match[1].decode() not in result,'Unexpected rename/duplicate')
        result[match[1].decode()] = chunk
    return result


def sync(repo, write=False, stage=None):
    old = {n:git(ROOT,'show',PARENT+':'+n) for n in (PATCH,LOCK,CFG,VERSION)}
    need(sha(old[LOCK])=='3231bac8221e5e4735395ba5c212cb4a948c041953d8883b35abf172862c489c' and
         sha(old[PATCH])=='4c507cc9c414028ea93eebd0b874c736faf5645fcab9a5da12a0cff8afac0232','Wrong input')
    lock = json.loads(old[LOCK])
    need(git(repo,'merge-base',TIP,CARRIER).decode().strip()==OLD and
         git(repo,'rev-list','--left-right','--count',TIP+'...'+CARRIER).split()==[b'7',b'32'] and
         git(repo,'merge-base',FT_TIP,TIP).decode().strip()==FT_TIP,'Unexpected ancestry')
    need(set(git(repo,'diff','--name-only','--no-renames',FT_TIP,TIP).decode().splitlines())==TAIL,'Unreviewed tail')
    names = set(git(repo,'diff','--no-renames','--name-only',OLD,TIP).decode().splitlines())
    need(names==DIRECT|{AFE,AP,MK},'Unreviewed upstream delta')
    orig = git(repo,'rev-parse','--path-format=absolute','--git-path','objects').decode().strip()
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d); objects = tmp/'objects'; objects.mkdir()
        env = dict(os.environ,GIT_INDEX_FILE=str(tmp/'index'),GIT_OBJECT_DIRECTORY=str(objects),
                   GIT_ALTERNATE_OBJECT_DIRECTORIES=orig)
        def cmd(*args,data=None):
            return git(repo,*args,env=env,data=data)
        def entry(tree,p):
            row = cmd('ls-tree',tree,'--',p)
            return row.split(b'\t')[0].split()[::2] if row else None
        def blob(tree,p):
            return cmd('show',tree+':'+p)
        def apply(base,patch):
            cmd('read-tree',base);cmd('apply','--cached','--whitespace=nowarn','-',data=patch)
            return cmd('write-tree').decode().strip()
        before=apply(CARRIER,old[PATCH]); changes={}
        for p in DIRECT|{AFE}:
            need(entry(before,p)==entry(OLD,p),'Local change would be overwritten: '+p)
            changes[p]=entry(TIP,p)
        def without_heading(b):
            return re.sub(rb'(?m)^(@@ [^@\n]+ @@)[^\n]*',rb'\1',b)
        need(without_heading(blob(before,DUP))==without_heading(blob(TIP,AFE)) and not entry(TIP,DUP),
             'Carrier AFE patch has a non-equivalent change')
        changes[DUP]=None
        ap=blob(before,AP); mk=blob(before,MK)
        need(ap.count(b'config.auth_secret')==2 and b'config.auth_secret' not in blob(TIP,AP) and
             blob(TIP,AP).count(b'config.auth_server_shared_secret') >= 2,'Unexpected FT logic')
        need(mk.count(b'PKG_RELEASE:=5\n')==1 and b'+ucode-mod-uloop' in mk and
             b'PKG_RELEASE:=6\n' in blob(TIP,MK),'Unexpected wifi package revision/dependency')
        guard = (b"\t\t\tif (!config.auth_secret && !config.key)\n"
                 b"\t\t\t\tnetifd.setup_failed('FT_KEY_CANT_BE_DERIVED');")
        refusal = (b'\t\t\tlet secret = config.auth_server_shared_secret || config.key;\n'
                   b'\t\t\tif (!secret) {\n'
                   b"\t\t\t\tnetifd.setup_failed('FT_KEY_CANT_BE_DERIVED');\n"
                   b"\t\t\t\tdie('FT_KEY_CANT_BE_DERIVED');\n\t\t\t}")
        expression = b'config.auth_secret ?? config.key'
        need(ap.count(guard)==ap.count(expression)==1,'Unexpected downstream FT credential guard')
        ap=ap.replace(guard,refusal).replace(expression,b'secret')
        host=blob(before,HOSTAPD)
        move=b"\tif (fs.stat(file_name))\n\t\tfs.rename(file_name, file_name + '.prev');\n\n"
        publish=b'\tlet config = dump_config(file_name);'
        need(host.count(move)==host.count(publish)==1 and host.index(move)<host.index(publish),'Unexpected config lifecycle')
        host=host.replace(move,b'').replace(publish,move+publish)
        for p,b in [(AP,ap),(HOSTAPD,host),
                    (MK,mk.replace(b'PKG_RELEASE:=5\n',b'PKG_RELEASE:=6\n'))]:
            changes[p]=[entry(before,p)[0],cmd('hash-object','-w','--stdin',data=b).strip()]
        for p,ent in changes.items():
            mode,oid=ent or [b'0',b'0'*40]
            cmd('update-index','--index-info',data=mode+b' '+oid+b'\t'+p.encode()+b'\n')
        after=cmd('write-tree').decode().strip()
        need(set(cmd('diff','--name-only','--no-renames',before,after).decode().splitlines())==set(changes),'Unexpected patched delta')
        prior=sections(old[PATCH]); prior.update(sections(cmd('diff','--no-renames','--binary','--abbrev=7',
                                                            CARRIER,after,'--',*sorted(changes))))
        patch=b''.join(prior[k] for k in sorted(prior))
        need(apply(CARRIER,patch)==after,'Cumulative patch does not recreate integrated tree')
        pins={r['path']:r for r in lock['openwrt']['changed_files']}
        need(DUP not in pins and not (DIRECT|{AFE,MK}) & pins.keys(),'Unexpected previous local pins')
        for p in names|{HOSTAPD}:
            need(not (ROOT/'firmware/overlay/openwrt'/p).exists(),'Shadowed integration path: '+p)
            pins[p]={'mode':oct(int(entry(after,p)[0],8)&0o777),'path':p,'sha256':sha(blob(after,p))}
        need(not entry(after,DUP) and not (ROOT/'firmware/overlay/openwrt'/DUP).exists(),'Duplicate survives')
        pins['version']['sha256']=sha(LABEL+b'\n')
        lock['openwrt']['changed_files']=[pins[p] for p in sorted(pins)]
    lock.update(official_openwrt_integrated=TIP, snapshot='ubi2-20261203-3e2654d3-checked-npu-tx5p1',
                build_directory='.build/openwrt-ubi2-20261203-3e26-tx5p1')
    need(old[CFG].count(old[VERSION].strip())==1,'Unexpected config label')
    result={PATCH:patch,LOCK:(json.dumps(lock,indent=2)+'\n').encode(),
            CFG:old[CFG].replace(old[VERSION].strip(),LABEL),VERSION:LABEL+b'\n'}
    if stage is not None:
        stage.mkdir(exist_ok=False)
        for n,buf in result.items():
            dest=stage/n;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(buf)
    elif write:
        need(all((ROOT/n).read_bytes()==old[n] for n in result),'Refusing to overwrite changed sources')
        for n,buf in result.items():
            (ROOT/n).write_bytes(buf)
    need(all(((stage or ROOT)/n).read_bytes()==buf for n,buf in result.items()),'Integrated export differs')
    return dict(parent=PARENT,common=OLD,official=TIP,carrier=CARRIER,official_only=7,carrier_only=32,
                before=before,after=after,direct=sorted(DIRECT|{AFE}),adapted=[MK,AP],local_prepublication_fix=HOSTAPD,removed_duplicate=DUP,
                commits=git(repo,'rev-list','--reverse',OLD+'..'+TIP).decode().splitlines(),
                sha256={n:sha(buf) for n,buf in result.items()})


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('git_dir',type=Path)
    mode=p.add_mutually_exclusive_group()
    mode.add_argument('--write',action='store_true');mode.add_argument('--stage',type=Path)
    a=p.parse_args();print(json.dumps(sync(a.git_dir,a.write,a.stage),indent=2))
