"""Bind both complete loader memory views; an unprovisioned DATA file is never a runtime input."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from cold_build import HERE,get,need,digest,published


def check(views):
    r=get(HERE/'COLD_PAIR.json');pins=[(r['loader']['rows'][n]['copied'],r['loader']['rows'][n]['runtime_data']) for n in ('parent','candidate')]
    need(len(views)==2 and all(tuple(map(digest,v))==pin for v,pin in zip(views,pins,strict=True)),'Unidentified cold loader pair')
    return views


def inputs(cache=None):
    if cache is not None:return check(tuple(tuple((Path(cache)/n/f).read_bytes() for f in ('CODE','DATA')) for n in ('selected','cold')))
    with TemporaryDirectory(dir='/dev/shm') as t:v,proof=published(Path(t))
    need(proof==get(HERE/'COLD_PAIR.json'),'Different actual loader result')
    return check(v)


if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('fresh',type=Path);p=a.parse_args().fresh;v=inputs();p.mkdir(mode=0o700,exist_ok=False)
    for n,pair in zip(('selected','cold'),v,strict=True):
        base=p/n;base.mkdir()
        for k,blob in zip(('CODE','DATA'),pair,strict=True):
            with (base/k).open('xb') as f:f.write(blob)
    inputs(p);print('Checked cold loader views available')
