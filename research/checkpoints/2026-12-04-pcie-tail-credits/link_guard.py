"""Relocate the real r5 radio beside the parent so its exact startup entry can be compared on one owner."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile

HERE=Path(__file__).resolve().parent;sys.path.insert(0,str(HERE.parent/'2026-12-04-rro-constructor'))
import constructor as c


def build():
    area=HERE.parents[2]/'.local/maintenance-disk-20261204/npu-hw-start'
    folder=area/'rro-fix-a';info=json.loads((folder/'module.json').read_bytes());radio=folder/'mt7996e.ko'
    core=area.parent/'fwdl-retirement/core-a/mt76.ko';pin='bf4234e280df22b7a7db0bd1e649dc4e19a0106aa76b431728051c464a963d89'
    mods=[(core,pin,*c._dma.MODULES[0][2:]),*c._dma.MODULES[1:]]
    mods=[(radio,info['module'],0x17000000,entry) if path.name==radio.name else (path,h,base,entry)
          for path,h,base,entry in mods]
    prev=None
    for _ in range(2):
        with tempfile.TemporaryDirectory() as t:
            elfs,_,_=c._dma.make(Path(t),mods);p,=[e for e in elfs if e.name=='mt7996e.elf']
            with p.open('rb') as fd:
                e=c.l.ELFFile(fd);sy=e.get_section_by_name('.symtab');sym,=sy.get_symbol_by_name('mt7996_dma_rro_start')
                admit,=sy.get_symbol_by_name('mt76_npu_io_admit')
                s=e.get_section(sym['st_shndx']);v=sym['st_value'];off=v-s['sh_addr'];body=s.data()[off:off+sym['st_size']]
            proof=dict(radio=info['module'],core=pin,entry=v,bytes=len(body),io_admit=admit['st_value'],sha256=sha256(body).hexdigest())
            c.need(0x17000000<=v<v+len(body)<0x17100000 and (prev is None or (proof,body)==prev),'Different relocated guard')
            prev=proof,body
    (folder/'guard.bin').write_bytes(body);(folder/'guard.json').write_text(json.dumps(proof,sort_keys=True)+'\n')
    return proof


if __name__=='__main__':print(json.dumps(build(),sort_keys=True))
