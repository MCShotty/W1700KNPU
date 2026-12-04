"""Verify both path namespaces against the actual raw pair and the independent loader outputs."""
from hashlib import sha256
import json
from pathlib import Path


def verify(pins,root,raw,logical,pub,pair_doc):
    def need(ok,msg):
        if not ok:raise ValueError(msg)
    def relative(name):
        p=Path(name);need(not p.is_absolute() and '..' not in p.parts,'Unsafe member name: '+str(p));return p
    def read(base,rel):
        path=(base/rel).resolve();path.relative_to(base.resolve());return path.read_bytes()
    def pin(path,digest):
        need(pins.get(str(path.relative_to(root)))==digest,'Missing or different frozen input: '+str(path))
    need(raw!=logical,'Expected distinct pair namespaces');hashes={}
    def alias(rel,pair_key=None):
        rel=relative(rel);data=read(raw,rel);digest=sha256(data).hexdigest()
        for base in (raw,logical):pin(base/rel,digest)
        if pair_key:need(digest==pair_doc[pair_key],'Qualification mismatch: '+str(rel))
        hashes[str(rel)]=digest;return data
    manifest=json.loads(alias('manifest.json','manifest'));symbols=manifest['symbol_files'];hosts=manifest['host_files']
    need(len(symbols)==len(set(symbols.values()))==23 and len(hosts)==2,'Unexpected firmware member set')
    alias('CODE.bin','code');alias('DATA.bin','data')
    for name in (*symbols.values(),*hosts):
        alias((root/relative(name)).relative_to(logical))
    need(len(hashes)==3+len(symbols)+len(hosts),'Overlapping raw, component, or host members')
    nominal=pair_doc['loader']['nominal'];published={}
    for name,key in (('CODE-copied.bin','copied_code'),('DATA-published.bin','published_data')):
        digest=sha256(read(pub,Path(name))).hexdigest();pin(pub/name,digest)
        need(digest==nominal[key],'Changed loader publication: '+name);published[key]=digest
    need(published['copied_code']==pair_doc['code'] and published['published_data']!=pair_doc['data'],
         'Raw DATA substituted for the runtime publication')
    encoded=json.dumps(hashes,sort_keys=True,separators=(',',':')).encode()
    return dict(alias_sha256=sha256(encoded).hexdigest(),aliased_files=len(hashes),components=len(symbols),
                host_files=len(hosts),nominal=published,raw={key:pair_doc[key] for key in ('manifest','code','data')})
