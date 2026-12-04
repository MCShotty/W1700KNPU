"""Build a separately qualified host execution of the pinned RAM comparison loop."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
CORE=ROOT/'firmware/npu'
PINS={'cold-txdone.c':'ba3b84d0abfde53eb6c4f467c079a3dc51b09770b3739a2c7786b2c2e9fd1826',
      'cold-txdone.h':'89603ef51444274cb9892806e8e4c6894b68fa0a673cf4239669ec06f4ecfbd3',
      'cold-tx-buffer.c':'2657742489291bcc24f3434f7dfe3745b43fb7327b3679c9796767087914ba18',
      'cold-tx-buffer.h':'e215142ec7d56354d0989695debcb3a46a7243afb082cf78404c5b266bd72776',
      'cold-rx-event.c':'0ab94125e9d875ca960bc93d01397858d1a7aef06954b0e2f7e0ad3acea7b543'}


def build(out):
    import unicorn
    def digest(b):return sha256(b).hexdigest()
    if any(digest((CORE/n).read_bytes())!=pin for n,pin in PINS.items()):raise ValueError('Changed selected scan source')
    src=(CORE/'cold-txdone.c').read_text().split('int npu_cold_txdone_memory_live(',1)[1]
    body=src[src.index('    ring = '):src.index('    return npu_cold_txdone_live(')]
    alias=(CORE/'cold-rx-event.c').read_text().split('uint32_t npu_cold_rx_event_value(',1)[1].split('\n}',1)[0]
    inc='uint32_t npu_cold_rx_event_value('+alias+'\n}\n'
    geo=(CORE/'cold-tx-buffer.c').read_text()
    geometry=geo[geo.index('uint32_t npu_cold_txbuf_bytes('):geo.index('static uint32_t metadata_count(')]+\
             geo[geo.index('static int range('):geo.index('int npu_cold_txbuf_plan_valid(')]
    lib=Path(unicorn.__file__).resolve().parent;out.mkdir(exist_ok=True)
    previous=None
    for _ in range(2):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);(p/'scan-body.inc').write_text(body);(p/'scan-alias.inc').write_text(inc)
            (p/'geometry.inc').write_text(geometry)
            subprocess.run(['cc','-O2','-std=c11','-Wall','-Wextra','-Werror','-shared','-fPIC','-fvisibility=hidden',
                            '-I'+str(CORE),'-I'+str(p),'-I'+str(lib/'include'),HERE/'scan.c','-L'+str(lib/'lib'),
                            '-l:libunicorn.so.2','-o',p/'scan.so'],check=True,timeout=45)
            blob=(p/'scan.so').read_bytes()
            if previous is not None and previous!=blob:raise ValueError('Scan observer rebuild differs')
            previous=blob
    info=dict(source=PINS,body=digest(body.encode()),alias=digest(inc.encode()),geometry=digest(geometry.encode()),
              base='e1803e859c0975076aca6a790b013dae0c6ed9a7ff959aa14c408a262bb890ac',adapter=digest((HERE/'scan.c').read_bytes()),
              library=digest(previous),selected_desc10='7721b6f8a4cc9f1aab5fee2bedd3f2e188d142046704eeda8eff7466a740bfda')
    (out/'scan.so').write_bytes(previous);(out/'scan-build.json').write_text(json.dumps(info,sort_keys=True,indent=2)+'\n')
    return info


if __name__=='__main__':print(json.dumps(build(Path(sys.argv[1]))))
