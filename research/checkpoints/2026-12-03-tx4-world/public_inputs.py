"""Stage the selected world's public, recipe-authenticated sources without modifying older caches."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from urllib.parse import quote
from urllib.request import ProxyHandler, Request, build_opener

from source_closure import CONFIG, HERE, w
import source_cache as cache

AREA = w.SCRATCH/'dec03-e5a5-tx4-world'
LEGACY = w.AREA/'public-cache-a/archives'
PARENT = '48be2b9180b2f34f9e5aa919f103310701a8b015a679f5734eae53267ab7bcab'
SOURCE = 'b29287ee0a47d1eda74f60d920bf223fdc90768e3194945db0b327b1ae581c8b'
BUDGET = 512 << 20
LOCAL = AREA/'compile-cache-a'
CLOSURE = AREA/'closure-b/closure.json'


def encoded(pins):
    return hashlib.sha256(json.dumps(pins, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def combined(parent, graph):
    result = dict(parent)
    for name, pin in graph.items():
        w.need(w.SAFE.fullmatch(name) and re.fullmatch('[0-9a-f]{64}', pin) and result.setdefault(name,pin)==pin,
               'Archive identity conflicts: ' + name)
    return result


def authority(path):
    graph=json.loads(path.read_bytes())
    w.need(graph['config']==CONFIG and graph['metadata_only'] and not graph['network'] and graph['compiled']>0,
           'Not a selected compile closure')
    parent=cache.catalog(json.loads(w.known(w.AREA/'roster-a/roster.json',PARENT).read_bytes()))
    pins=combined(parent,graph['archives'])
    extra={n:s for n,s in sorted(pins.items()) if n not in parent}
    w.need('lz4-1.10.0.tar.zst' in extra,'Prior failure not covered')
    return parent,pins,dict(source_lock=SOURCE,config=CONFIG,parent_roster=PARENT,closure=w.digest(path),
             compile_recipes=graph['compiled'],aggregate_omitted_recipes=len(graph['missing_from_aggregate']),
             compiled_archives=len(graph['archives']),parent_archives=len(parent),total=len(pins),pins_sha256=encoded(pins),
             supplements=extra,world_built=False)


def verify(archives,pins):
    w.need(archives.resolve(strict=True)==archives and {p.name for p in archives.iterdir()}==set(pins),
           'Incorrect public archive file set')
    for name,sha in pins.items():
        w.need(w.known(archives/name,sha).stat().st_mode & 0o777 == 0o444, 'Public input must be read-only: '+name)


def prepare(resume=False):
    parent,pins,proof=authority(CLOSURE)
    if not resume:
        LOCAL.mkdir(mode=0o700)
        (LOCAL/'archives').mkdir(mode=0o700)
        w.save(LOCAL/'authority.json',proof)
    w.need(json.loads((LOCAL/'authority.json').read_bytes())==proof and not (LOCAL/'result.json').exists(),
           'Unrecognized or already completed cache')
    folder=LOCAL/'archives'
    w.need(folder.resolve(strict=True)==folder and not {p.name for p in folder.iterdir()}-pins.keys(), 'Unexpected cache entries')
    roots=[(w.HOST/'.build/merged-openwrt/dl').resolve(strict=True),(w.HOST/'.build/openwrt/dl').resolve(strict=True),
           w.SCRATCH/'dec03-2cca-audit/dl',w.SCRATCH/'rebase-ff3d-20261202/selected-userspace-dl']
    opener=build_opener(ProxyHandler({}),cache.DirectOnly())
    cache.floors((37<<30)+BUDGET)
    copied=0
    for name,pin in sorted(pins.items()):
        dest=folder/name
        if name in parent:
            src=w.known(LEGACY/name,pin)
            w.need(src.stat().st_mode & 0o777 == 0o444,'Unexpected parent mode')
            if not os.path.lexists(dest):
                os.link(src,dest,follow_symlinks=False)
            w.need(src.samefile(dest),'Parent input was duplicated or substituted')
            continue
        if os.path.lexists(dest):
            size=w.known(dest,pin).stat().st_size
        else:
            src=next((p for root in roots if (p:=root/name).is_file() and p.resolve()==p and w.digest(p)==pin),None)
            if src is not None:
                with src.open('rb') as stream:
                    size=cache.transfer(stream,folder,name,pin,BUDGET-copied)
            else:
                url=cache.MIRROR+quote(name,safe='~._-')
                with opener.open(Request(url,headers={'User-Agent':'OpenWrt-source-cache/1'}),timeout=40) as stream:
                    w.need(stream.status==200 and stream.url==url,'Unexpected public mirror response')
                    size=cache.transfer(stream,folder,name,pin,BUDGET-copied)
        copied+=size
        w.need(copied<=BUDGET,'Public cache copy budget exceeded')
        print('verified',name,size,flush=True)
    verify(folder,pins)
    cache.floors(37<<30)
    w.save(LOCAL/'result.json',dict(proof,copied_bytes=copied,parent_hardlinks=len(parent)))
    print('Verified cache',len(pins),w.digest(LOCAL/'result.json'),flush=True)


def selected(build,old,expected):
    w.known(build/'.config',CONFIG)
    parent,pins,proof=authority(CLOSURE)
    recorded=json.loads((HERE/'SOURCE-CACHE.json').read_bytes())
    receipt=json.loads(w.known(LOCAL/'result.json',recorded['local_receipt_sha256']).read_bytes())
    w.need(old==LEGACY and expected==parent and recorded['authority']==proof and
           receipt==dict(proof,copied_bytes=recorded['copied_bytes'],parent_hardlinks=len(parent)), 'Wrong selected cache')
    folder=LOCAL/'archives'
    verify(folder,pins)
    return folder


def mounted(base,env,dest):
    signed=json.loads((HERE/'SOURCE-CACHE.json').read_bytes())['authority']
    code=("import hashlib,json,sys;from pathlib import Path; p=Path(sys.argv[1]); pins={};\n"
          "for f in p.iterdir():\n assert f.is_file() and not f.is_symlink() and f.stat().st_mode&511==292\n"
          " with f.open('rb') as stream:pins[f.name]=hashlib.file_digest(stream,'sha256').hexdigest()\n"
          "print(len(pins),hashlib.sha256(json.dumps(pins,sort_keys=True,separators=(',',':')).encode()).hexdigest())")
    import subprocess
    result=subprocess.check_output([*base,'/usr/bin/python3','-B','-c',code,dest/'dl'],env=env,text=True).split()
    w.need(result==[str(signed['total']), signed['pins_sha256']], 'Mounted archives differ from selection')
    subprocess.run([*base,'/usr/bin/make','-r','-s','-j1','-C',dest/'tools/lz4','TOPDIR='+str(dest),'download'],
                   env=env,check=True,timeout=90)
    return dict(files=signed['total'],pins_sha256=signed['pins_sha256'],lz4_download='passed')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--resume',action='store_true')
    prepare(p.parse_args().resume)
