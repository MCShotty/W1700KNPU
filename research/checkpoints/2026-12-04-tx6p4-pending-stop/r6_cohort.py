"""Select the complete tx6p4 radio and compare its live constructor against the complete r5 run."""
from functools import partial
from pathlib import Path
import sys
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
PRE=HERE.parent/'2026-12-04-tx6p3-activation';sys.path.insert(0,str(PRE))
import cohort as r5

c,need,HW,AREA=r5.c,r5.need,r5.HW,r5.AREA
LOCK='f2225f0dfcd6369f5b4e732742897db7d0cad497e55c7ee66d1d8a7d6bc2e446'
R6='257f54d17723c75dd3508550e838f73b12e5459d9c5ef446a8fb0e693b2e525d'


def modules(current):
    parent=r5.modules(True);ko=AREA/'radio-hold-b/mt7996e.ko';doc=r5.get(PRE/'TX6P4.json')
    need(doc['source_lock']==LOCK and doc['parent_lock']==r5.LOCK and doc['packages']['rebuild_equal'] and
         r5.sha(ko)==R6==doc['module']['module']==doc['packages']['candidate']['module'] and
         doc['module']==r5.get(ko.parent/'module.json') and doc['module']['parent']==r5.R5,'Wrong r6 module or package')
    return [(ko,R6,b,e) if current and f.name==ko.name else (f,h,b,e) for f,h,b,e in parent]


def selected(parent,module):
    p=r5.ROOT/'firmware/source-lock.json'
    need(not parent and module is None and r5.sha(p)==LOCK,'Not the frozen tx6p4 source lock')
    return modules(True),LOCK,r5.get(p)


if __name__=='__main__':
    ref=AREA/'current-a/proof/result.json';pin=r5.get(PRE/'CURRENT.json')['constructor']
    check=partial(r5.compare_result,reference=ref,reference_hash=pin,old_lock=r5.LOCK,new_lock=LOCK,
                  radio=R6,select_modules=modules)
    with patch.object(c.st,'selected',selected):r5.live.run(Path(sys.argv[1]).resolve(),check)
