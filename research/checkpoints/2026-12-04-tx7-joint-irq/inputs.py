"""Inputs for the complete TX7 cold run; keep the raw builder view separate from the loader outputs."""
from hashlib import sha256
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2];CK=HERE.parent
HW=CK/'2026-12-04-npu-hw-start';R6=CK/'2026-12-04-tx6p4-pending-stop';R5=CK/'2026-12-04-tx6p3-activation'
FW=CK/'2026-12-04-rx-order-pair';AREA=ROOT/'.local/maintenance-disk-20261204/npu-hw-start'
SCRATCH=ROOT/'.local/npu-build-scratch/native-c2';PAIR=SCRATCH/'dec04-tx6p6-rx-order/selected-b'
RAW=PAIR/'logical/checked-pair';LOGICAL=SCRATCH/'openwrt-upgrade-20261202/checked-pair'
PUB=PAIR/'publication/nominal';LOCK='fcc181b2e143dc356b20aa516f3241e7c1846b90bb40655e498711649dd4d105'
PREV_LOCK='f2225f0dfcd6369f5b4e732742897db7d0cad497e55c7ee66d1d8a7d6bc2e446'
CORE=AREA/'publish-core-a/mt76.ko';RADIO=AREA/'radio-hold-b/mt7996e.ko'
def get(p):return json.loads(p.read_bytes())
def sha(p):return sha256(p.read_bytes()).hexdigest()
def need(ok,msg):
    if not ok:raise ValueError(msg)


def identity():
    fw=get(FW/'PAIR.json');release=get(FW/'TX7.json');old=get(R6/'TX6P5.json')
    need(release['source_lock']==fw['runtime']['selected_lock']==sha(PAIR/'build-lock.json')==LOCK and
         old['source_lock']==release['parent_lock'] and old['parent_lock']==PREV_LOCK and
         sha(CORE)==fw['linux_modules']['core']==old['module']['module'] and
         sha(RADIO)==fw['linux_modules']['radio']==old['packages']['candidate']['module'] and
         sha(RAW/'manifest.json')==release['manifest']==fw['manifest'] and
         fw['loader']['publication_receipt']==sha(PAIR/'publication/result.json') and
         fw['runtime']['default_boot_receipt']==sha(PAIR/'boot/rx-standard/result.json') and
         sha(RAW/'CODE.bin')==sha(PUB/'CODE-copied.bin')==fw['code']==release['pair']['code'] and
         sha(RAW/'DATA.bin')==fw['data']==release['pair']['data'] and
         sha(PUB/'DATA-published.bin')==fw['loader']['nominal']['published_data'] and
         fw['runtime']['default_reset_equal'],'Unverified selected inputs')
    return dict(lock=LOCK,predecessor=PREV_LOCK,core=sha(CORE),radio=sha(RADIO),pair=fw['manifest'],
                loader=fw['loader']['publication_receipt'],code=fw['code'],data=fw['data'],published_data=sha(PUB/'DATA-published.bin'))


def freeze():
    ident=identity();m=get(RAW/'manifest.json')
    names=[HERE/'cohort7.py',HERE/'inputs.py',HERE/'stages_r7.py',HERE/'packet_driver.py',R6/'r6_cohort.py',
           R6/'stages_r6.py',R6/'probe.py',R6/'TX6P5.json',R6/'PENDING.json',FW/'TX7.json',FW/'PAIR.json',
           ROOT/'tools/npu_image.py',CORE,CORE.parent/'core.json',AREA/'hold-a/proof/result.json',
           PAIR/'build-lock.json',PAIR/'publication/result.json',PAIR/'boot/rx-standard/result.json',
           PUB/'CODE-copied.bin',PUB/'DATA-published.bin']
    paths={x:x for x in names}
    for rel in ['CODE.bin','DATA.bin','manifest.json',*[str((ROOT/s).relative_to(LOGICAL)) for s in
                [*m['symbol_files'].values(),*m['host_files']]]]:
        file=RAW/rel;paths[file]=file;paths[LOGICAL/rel]=file
    return ident,paths
