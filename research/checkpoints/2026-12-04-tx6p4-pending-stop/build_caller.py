"""Build a tiny caller twice; bind its lock services to the same complete radio link."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile
from r6_cohort import AREA,HERE,R6,c,modules,need


def build():
    out=AREA/'r6-caller';out.mkdir(mode=0o700);prior=None
    for _ in range(2):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);elfs,hooks,_=c._dma.make(p,modules(True))
            src=HERE/'reset_call.S';obj=p/'caller.o';img=p/'caller.elf'
            subprocess.run(['aarch64-linux-gnu-as','-o',obj,src],check=True)
            subprocess.run(['aarch64-linux-gnu-ld','--no-relax','-Ttext=0x17610000','-e','w1700k_locked_reset',obj,'-o',img],check=True)
            with next(e for e in elfs if e.name=='mt7996e.elf').open('rb') as f:
                sy=c.l.ELFFile(f).get_section_by_name('.symtab')
                calls={n:sy.get_symbol_by_name(n)[0]['st_value'] for n in
                       ('mutex_lock','mutex_unlock','mt7996_dma_reset','mt7996_dma_hold_npu','mt7996_mac_reset_work')}
            need(all(calls[k]==hooks[k] for k in ('mutex_lock','mutex_unlock')),'Inconsistent kernel linkage')
            blob=img.read_bytes();rec=dict(elf=sha256(blob).hexdigest(),source=sha256(src.read_bytes()).hexdigest(),module=R6,calls=calls)
            if prior:need(prior==(rec,blob),'Caller or radio link did not reproduce')
            prior=rec,blob
    (out/'caller.elf').write_bytes(blob);(out/'caller.json').write_text(json.dumps(rec,sort_keys=True)+'\n')
    return rec


if __name__=='__main__':print(json.dumps(build(),sort_keys=True))
