"""Verify the full W1700K package manifest, module owners/ABI and separately built chainloader."""
from collections import defaultdict
import hashlib
import io
from pathlib import Path, PurePosixPath
import re
import subprocess

from elftools.elf.elffile import ELFFile

BOARD='gemtek_w1700k-ubi'
UBOOT='u-boot-an7581_gemtek_w1700k'
NAME=re.compile(r'[A-Za-z0-9][A-Za-z0-9_+.~-]*\Z')
MODULE=re.compile(r'[A-Za-z0-9_+.-]+\.ko\Z')


def need(ok,msg):
    if not ok:raise ValueError(msg)


def sha(data):return hashlib.sha256(data).hexdigest()


def sumfile(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()


def manifest_rows(text):
    result={}
    for line in text.splitlines():
        n,sep,version=line.partition(' - ')
        need(sep and NAME.fullmatch(n) and version and not any(c.isspace() for c in version)
             and n not in result,'Invalid or duplicate package manifest row')
        result[n]=version
    need(result,'Empty package manifest')
    return result


def database(text,kernel):
    versions={};providers=defaultdict(set);owners={};target=f'lib/modules/{kernel}'
    for block in text.strip().split('\n\n'):
        fields={};folder=None;modules=[]
        for line in block.splitlines():
            need(len(line)>=2 and line[1]==':','Invalid installed database line')
            key,value=line[0],line[2:]
            if key in ('P','V','p'):
                need(key not in fields,'Duplicate APK identity or provides');fields[key]=value
            elif key=='F':folder=value
            elif key=='R' and value.endswith('.ko') and folder and (folder=='lib/modules' or folder.startswith('lib/modules/')):
                need(folder==target and MODULE.fullmatch(value),'Module outside selected kernel release')
                modules.append(value)
        n=fields.get('P','');v=fields.get('V','')
        need(NAME.fullmatch(n) and v and n not in versions,'Missing or duplicate installed APK')
        versions[n]=v
        for raw in fields.get('p','').split():
            name=re.split(r'[=<>~]',raw,maxsplit=1)[0]
            if NAME.fullmatch(name):providers[name].add(n)
        for mod in modules:
            need(mod not in owners,'Two APK owners for '+mod);owners[mod]=n
    return versions,providers,owners


def selected(config,packageinfo):
    choices={s[15:-2] for s in config.splitlines() if s.startswith('CONFIG_PACKAGE_') and s.endswith('=y')}
    names={l[9:] for l in packageinfo.splitlines() if l.startswith('Package: ')}
    need(choices and names and UBOOT in choices & names,'Missing selected board bootloader')
    return choices & names,choices-names


def match_roster(names,versions,providers):
    result={}
    for name in sorted(names-{UBOOT}):
        hits={name} if name in versions else providers.get(name,set())
        need(len(hits)==1,'Missing or ambiguous selected package: '+name)
        result[name]=next(iter(hits))
    return result


def chainloader(target,profile,stage,tmp):
    row,=[r for r in profile['images'] if r['type']=='chainload-uboot.itb']
    name=row['name'];need(name==profile['image_prefix']+'-chainload-uboot.itb','Wrong chainloader name')
    image=target/name;pre='an7581_gemtek_w1700k-'
    need(not image.is_symlink() and sumfile(image)==row['sha256']==sumfile(stage/(pre+'chainload-u-boot.itb')),
         'Wrong board chainloader archive')
    prop=lambda node,key:subprocess.check_output(['fdtget',image,node,key],text=True).strip()
    nodes=subprocess.check_output(['fdtget','-l',image,'/images'],text=True).splitlines()
    need(prop('/configurations','default')=='conf-uboot' and len(nodes)==2,'Wrong chainloader selection')
    result={}
    for tag,kind in [('kernel','kernel'),('fdt','flat_dt')]:
        ref=prop('/configurations/conf-uboot',tag)
        need(ref in nodes and prop('/images/'+ref,'type')==kind,'Wrong U-Boot FIT component')
        comp=prop('/images/'+ref,'compression')
        need(comp in (('lzma','none') if tag=='kernel' else ('none',)),'Unexpected U-Boot compression')
        source=stage/(pre+('u-boot.dtb' if tag=='fdt' else 'u-boot.'+('lzma' if comp=='lzma' else 'bin')))
        out=tmp/('chainloader-'+tag)
        subprocess.run(['dumpimage','-T','flat_dt','-p',str(nodes.index(ref)),'-o',out,image],
                       check=True,stdout=subprocess.DEVNULL,timeout=40)
        need(out.stat().st_size and sumfile(out)==sumfile(source),'U-Boot payload differs from staging: '+tag)
        result[tag]=sumfile(out)
    return {'sha256':row['sha256'],'components':result}


def audit(target,profile,rootfs,kernel,config,info,stage,tmp):
    prefix=profile['image_prefix'];need(NAME.fullmatch(prefix) and prefix.endswith('-'+BOARD),'Unexpected profile filename')
    pm=target/(prefix+'.manifest');need(not pm.is_symlink(),'Indirect package manifest')
    manifest=manifest_rows(pm.read_text())
    def command(*args):
        return subprocess.check_output(['unsquashfs','-processors','1','-mem','16M',*args],timeout=120)
    raw=command('-cat',rootfs,'lib/apk/db/installed').decode()
    versions,providers,owners=database(raw,kernel)
    need(versions==manifest,'FIT rootfs and generated manifest package versions differ')
    names,switches=selected(config,info);resolved=match_roster(names,versions,providers)
    need(set(versions)-set(resolved.values())=={'kernel'},'Unexpected packages outside selected configuration')
    # The selected U-Boot package produces an image artifact, not an installed Linux package.
    boot=chainloader(target,profile,stage,tmp)
    folder=tmp/'all-kmods'
    command('-no-xattrs','-no-progress','-d',folder,rootfs,'lib/modules')
    module_root=folder/'lib/modules';files={p.name:p for p in module_root.rglob('*.ko')}
    need(owners and files.keys()==owners.keys() and all(p.parent==module_root/kernel for p in files.values())
         and len(files)==len(list(module_root.rglob('*.ko'))),'Packaged modules differ from APK-owned modules')
    mods={}
    for n,p in sorted(files.items()):
        need(p.is_file() and not p.is_symlink(),'Indirect kernel module')
        data=p.read_bytes();elf=ELFFile(io.BytesIO(data));mod=elf.get_section_by_name('.modinfo')
        tags=[x.decode() for x in mod.data().split(b'\0') if x.startswith(b'vermagic=')] if mod else []
        need(elf['e_machine']=='EM_AARCH64' and elf.little_endian and tags==['vermagic='+kernel+' SMP mod_unload aarch64'],
             'Wrong module architecture or ABI: '+n)
        mods[n]=dict(package=owners[n],sha256=sha(data))
    return dict(manifest_sha256=sumfile(pm),rootfs_db_sha256=sha(raw.encode()),installed=versions,
                selected=resolved,build_only={UBOOT:boot},config_switches=sorted(switches),modules=mods,
                hardware=False)
