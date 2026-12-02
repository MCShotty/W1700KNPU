"""Build a separate hash-verified public source cache; the actual world will have no network."""
import argparse
from collections import Counter
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
from tempfile import NamedTemporaryFile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from world_inputs import AREA, CONFIG, GOALS, HOST, LOCK, SAFE, SCRATCH, digest, known, need, save, sources

ROSTER='48be2b9180b2f34f9e5aa919f103310701a8b015a679f5734eae53267ab7bcab'
LIMIT=5<<30
MAX_FILE=2<<30
MIRROR='https://sources.openwrt.org/'


def catalog(doc):
    need(doc['source_lock_sha256']==LOCK and doc['board_config_sha256']==CONFIG and tuple(doc['goals'])==GOALS
         and set(GOALS)=={r['goal'] for r in doc['rows']},'Unbound source discovery')
    expected={}
    for r in doc['rows']:
        name=r['file'];method=r['method']
        need(SAFE.fullmatch(name) and not r['vendor_file'] and method in ('default','git','github_archive'),'Unsupported download method or filename')
        pin=r['hash'] if method=='default' else r['mirror_hash']
        need(re.fullmatch('[a-f0-9]{64}',pin) and expected.setdefault(name,pin)==pin,'Missing/conflicting SHA-256: '+name)
    need(len(expected)==123,'Incomplete selected download roster')
    return expected


def floors(remaining):
    sys.path.insert(0,str(HOST/'tools'))
    import npu_storage_budget as storage
    import npu_successor_replay as replay
    replay.scratch_mount()
    primary=storage.observe(HOST);secondary=storage.windows_query('W1700K-BuildScratch-20261021')
    need(primary['host']['vhd_path']==r'D:\WSL\Ubuntu\ext4.vhdx' and secondary['vhd_path']==
         r'C:\Users\captain\W1700K-BuildScratch\2026-10-21-native-wsl-v1\distro\ext4.vhdx','Unexpected backing storage')
    need(min(primary['guest']['free_bytes'],primary['host']['free_bytes'])>(12<<30)+(128<<20) and
         min(shutil.disk_usage(AREA).free,secondary['free_bytes'])>(16<<30)+remaining,'Insufficient backing reserve')
    return dict(source_free=primary['host']['free_bytes'],scratch_free=secondary['free_bytes'],remaining_budget=remaining)


class DirectOnly(HTTPRedirectHandler):
    def redirect_request(self,*args):return None


def transfer(stream,folder,name,pin,remaining):
    need(SAFE.fullmatch(name) and re.fullmatch('[a-f0-9]{64}',pin),'Unsafe cache target')
    dest=folder/name;need(not os.path.lexists(dest),'Refusing to replace a cache entry')
    h=hashlib.sha256();total=0;start=time.monotonic()
    with NamedTemporaryFile(dir=folder.parent,prefix='partial-',delete=True) as tmp:
        while buf:=stream.read(1<<20):
            total+=len(buf)
            need(total<=min(MAX_FILE,remaining) and time.monotonic()-start<900,'Archive outside size/time allowance: '+name)
            h.update(buf);tmp.write(buf)
        need(total and h.hexdigest()==pin,'Downloaded content differs from recipe: '+name)
        tmp.flush();os.fsync(tmp.fileno());os.fchmod(tmp.fileno(),0o444)
        os.link(tmp.name,dest)
    return total


def run(name,resume=False):
    need(SAFE.fullmatch(name),'Unsafe run name');sources()
    roster=json.loads(known(AREA/'roster-a/roster.json',ROSTER).read_bytes());expected=catalog(roster)
    work=AREA/name;cache=work/'archives';auth=dict(source_lock_sha256=LOCK,roster_sha256=ROSTER,expected=len(expected),max_bytes=LIMIT)
    if not resume:
        work.mkdir(mode=0o700);cache.mkdir(mode=0o700);save(work/'authority.json',auth)
    need(work.resolve(strict=True)==work and cache.resolve(strict=True)==cache and json.loads((work/'authority.json').read_bytes())==auth,
         'Unrecognized cache')
    fd=os.open(work/'cache.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        need(not (work/'result.json').exists() and not set(x.name for x in cache.iterdir())-expected.keys(),'Extraneous/finalized cache')
        roots=[(HOST/'.build/openwrt/dl').resolve(strict=True),SCRATCH/'dec03-e5a5-audit/mt76-dl',
               SCRATCH/'dec03-2cca-audit/dl',SCRATCH/'rebase-ff3d-20261202/selected-userspace-dl']
        need(all(r.resolve(strict=True)==r and r.is_dir() for r in roots),'Unrecognized public input directory')
        opener=build_opener(ProxyHandler({}),DirectOnly());rows={};inspected=[];used=0;next_check=0;errors={}
        for filename,pin in sorted(expected.items()):
            if used>=next_check:
                inspected.append(floors(LIMIT-used));next_check=used+(512<<20)
            dest=cache/filename
            if os.path.lexists(dest):
                known(dest,pin);size=dest.stat().st_size;origin='retained'
            else:
                origin=None
                for i,root in enumerate(roots):
                    f=root/filename
                    if f.is_file() and f.resolve(strict=True)==f and digest(f)==pin:
                        with f.open('rb') as stream:size=transfer(stream,cache,filename,pin,LIMIT-used)
                        origin='local-'+str(i);break
                if origin is None:
                    url=MIRROR+quote(filename,safe='~._-')
                    for attempt in range(2):
                        try:
                            with opener.open(Request(url,headers={'User-Agent':'OpenWrt-source-cache/1'}),timeout=35) as stream:
                                need(stream.status==200 and stream.url==url,'Unexpected mirror response')
                                size=transfer(stream,cache,filename,pin,LIMIT-used)
                        except (HTTPError,URLError,TimeoutError,ConnectionError) as exc:
                            errors[filename]=str(exc)[:180]
                            if isinstance(exc,HTTPError) and exc.code in (403,404,410):break
                            continue
                        origin='openwrt-mirror';errors.pop(filename,None);break
                    if origin is None:continue
            known(dest,pin);used+=size;need(used<=LIMIT,'Cache exceeded its budget')
            rows[filename]=dict(sha256=pin,bytes=size,origin=origin)
            print(f'{len(rows)}/{len(expected)} {origin} {filename}',flush=True)
        if errors:
            print('Unavailable:',json.dumps(errors,sort_keys=True),flush=True)
            raise ValueError('Incomplete authenticated cache; valid entries retained for explicit resume')
        need(rows.keys()==expected.keys() and {p.name for p in cache.iterdir()}==set(expected),'Incomplete cache')
        for f,pin in expected.items():known(cache/f,pin)
        save(work/'result.json',dict(**auth,archives=rows,bytes=used,origins=dict(Counter(r['origin'] for r in rows.values())),
             observations=inspected+[floors(0)],complete=True,world=False,hardware=False))
        print('Verified public inputs',digest(work/'result.json'),flush=True)
    finally:os.close(fd)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('name');cli.add_argument('--resume',action='store_true')
    args=cli.parse_args();run(args.name,args.resume)
