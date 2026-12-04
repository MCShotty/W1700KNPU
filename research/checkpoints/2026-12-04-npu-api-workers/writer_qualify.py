"""Execute the loader's exact writer and publication island in the isolated two-sided ABI/ordering probe."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

from many_fifo import HERE,ROOT,r
from ingress_inputs import digest,sha,selected,need

WORK=HERE/'workers/07-descriptor-writer'
sys.path.insert(0,str(WORK))
import check_tx7_rx_writer as q


def run():
    code,data=selected()
    linker=shutil.which('ld.lld') or str(ROOT/'.local/npu-barrier/lld/usr/lib/llvm-21/bin/ld.lld')
    need(Path(linker).is_file(),'No RV32 linker')
    os.environ['PATH']=str(Path(linker).parent)+os.pathsep+os.environ['PATH']
    with TemporaryDirectory(dir='/dev/shm') as t:image=bytearray(q.build(t))
    checks={}
    for name,a,z in (('writer',q.NATIVE,0x8400f638-q.NATIVE),('publication',q.ISLAND,16)):
        i=a-q.BASE;stock=code[a-r.CODE:a-r.CODE+z];replay=bytes(image[i:i+z])
        need(len(stock)==len(replay)==z and z>0,'Outside selected CODE')
        checks[name]=dict(start=a,bytes=z,selected=digest(stock),fixture=digest(replay),
                          differing_offsets=[i for i,(p,s) in enumerate(zip(replay,stock,strict=True)) if p!=s])
        image[i:i+z]=stock
    need(not checks['publication']['differing_offsets'],'Reassembled publication island differs')
    wire,raw,held=q.run_matrix(bytes(image))
    need(wire>raw>0 and held>0,'No reserved-bit or held-ACTIVE separation')
    return dict(code=digest(code),published_data=digest(data),functions=checks,defined_pairs=wire,
                raw_equal_pairs=raw,held_pairs=held,source={p.name:sha(p) for p in (WORK/'tx7_rx_writer.c',
                WORK/'check_tx7_rx_writer.py',Path(__file__))},gdma='synthetic boundary',caller='synthetic index step',
                native_selected_writer=True,installed=False,physical=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    v=run();s=json.dumps(v,indent=2,sort_keys=True)+'\n';p=HERE/'WRITER.json'
    if args.write:p.write_text(s)
    else:need(p.read_bytes()==s.encode(),'Writer matrix replay differs')
    print(v['defined_pairs'],'defined matches;',v['raw_equal_pairs'],'raw matches;',v['held_pairs'],'held pairs')
