"""Admission of the selected and new *published* primary pair, not firmware installation."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from primary_build import HERE,get,digest,need,published
from many_fifo import Many,r

NAMES=('selected','primary')
def check(views):
    proof=get(HERE/'PRIMARY_PAIR.json');rows=proof['loader']['rows']
    pins=[(rows[n]['copied'],rows[n]['runtime_data']) for n in ('parent','candidate')]
    need(len(views)==len(pins) and all(tuple(map(digest,p))==v for p,v in zip(views,pins,strict=True)),'Unrecognized primary loader CODE/DATA')
    return views


def inputs(cache=None):
    if cache is None:
        with TemporaryDirectory(dir='/dev/shm') as t:views,proof=published(Path(t))
        need(proof==get(HERE/'PRIMARY_PAIR.json'),'Primary publication differs from receipt')
        return check(views)
    return check(tuple(tuple((Path(cache)/n/k).read_bytes() for k in ('CODE','DATA')) for n in NAMES))


class PrimaryGuest(Many):
    """Map one exact loader publication from reset; only used for isolated primary-function fixtures."""
    def __init__(self,code,data):
        proof=get(HERE/'PRIMARY_PAIR.json')['loader']['rows']
        need((digest(code),digest(data)) in {(r['copied'],r['runtime_data']) for r in (proof['parent'],proof['candidate'])},
             'Guest requires exact selected or primary publication')
        super().__init__(code,data)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('new_cache',type=Path);a=p.parse_args();views=inputs()
    a.new_cache.mkdir(mode=0o700,exist_ok=False)
    for name,pair in zip(NAMES,views,strict=True):
        folder=a.new_cache/name;folder.mkdir()
        for k,blob in zip(('CODE','DATA'),pair,strict=True):
            with (folder/k).open('xb') as f:f.write(blob)
    check(inputs(a.new_cache));print('Bound primary loader views')
