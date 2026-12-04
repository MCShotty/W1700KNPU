"""Paths and content-bound inputs for the RX ingress reconstruction."""
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];CK=HERE.parent
PRE=CK/'2026-12-04-rx-delivery'
sys.path.insert(0,str(PRE))
import candidate as parent
from candidate import digest,sha,get,need

def selected():
    pin=parent.i['identity']();pair=parent.i['RAW'];pub=parent.i['PUB']
    code=(pub/'CODE-copied.bin').read_bytes();data=(pub/'DATA-published.bin').read_bytes()
    raw=(pair/'DATA.bin').read_bytes()
    parent.image.validate(code,raw,get(pair/'manifest.json'));parent.checker.nominal(code,raw,code,data)
    need(digest(data)==pin['published_data'] and digest(raw)==pin['data'] and digest(code)==pin['code'],
         'Not the selected C loader output')
    return code,data
