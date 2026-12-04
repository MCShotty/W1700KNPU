"""Bind offline tests to actual loader-copied CODE and published DATA, never raw DATA."""
from pathlib import Path
from tempfile import TemporaryDirectory
from stage_build import HERE,READER,INGRESS,get,digest,need,published

NAMES=('selected','reader','consumer')
def check(views):
    b=get(HERE/'STAGE_PAIR.json');old=get(READER/'READER_PAIR.json');s=get(INGRESS/'PAIR.json')['build']['selected']
    pins=[(s['code'],s['published_data']),(old['build']['code'],old['loader']['rows']['candidate']['runtime_data']),
          (b['build']['code'],b['loader']['rows']['candidate']['runtime_data'])]
    need(len(views)==3 and all(tuple(map(digest,v))==pin for v,pin in zip(views,pins,strict=True)),'Unrecognized runtime pair')
    return views,b
def inputs(cache=None):
    if cache is not None:
        base=Path(cache)
        return check(tuple(tuple((base/n/f).read_bytes() for f in ('CODE','DATA')) for n in NAMES))[0]
    with TemporaryDirectory(dir='/dev/shm') as t:views,proof=published(Path(t))
    v,p=check(views);need(p==proof,'Different checked loader');return v
