"""Shared immutable inputs for the checked host/firmware teardown replay."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path[:0]=[str(HERE.parent/'2026-12-03-tx4-stop-ownership'),str(ROOT/'tests/npu'),str(ROOT/'tools')]
import lifecycle as j
import test_rro_wire_native_pair as rpc
from test_bootstrap_native import ADM, BOOT

S=j.S
COLD=S/'dec03-e5a5-audit/selected-world'
CALL=COLD/'current-callers-a'
CALLPIN='7cc708652bfdc3d4a2f103c910aa27718b6eeb9cd46b8a8c8c4790acf981cef6'
MT=S/'dec03-e5a5-tx3-audit/radio/mt76'
PUBLISHED=j.PUB/'nominal'
need=j.require


def words(data):
    return struct.unpack('<'+'I'*(len(data)//4),data)


def alias(dma):
    return (dma&0x3fffffff)|0x40000000


def frames(blob):
    pos=0
    while pos<len(blob):
        tag,seq,op,arg,n,m=struct.unpack_from('<6I',blob,pos);pos+=24
        need(tag==0x31435252 and m==30356 and n in (0,8192,65536) and pos+256+m+n<=len(blob),'Bad caller frame')
        yield seq,op,arg,blob[pos:pos+256],blob[pos+256:pos+256+m],blob[pos+256+m:pos+256+m+n]
        pos+=256+m+n


def source_trace():
    doc=json.loads(j.checked(CALL/'result.json',CALLPIN))
    for n in ('mt7996/init.c','mt7996/mt7996.h'):j.checked(MT/n,doc['source'][n])
    return j.checked(CALL/'caller-0.bin',doc['profiles'][0]['trace_sha256'])


def recompile():
    sys.path.insert(0,str(HERE.parent/'2026-12-02-upstream-band-bypass'))
    import capture_caller as cap
    prior=json.loads(j.checked(CALL/'result.json',CALLPIN))
    parts=cap.extracts({n:(MT/n).read_text() for n in prior['source']})
    sha=lambda data:hashlib.sha256(data).hexdigest()
    need({n:sha(v) for n,v in parts.items()}==prior['fragments'],'Selected caller fragments differ')
    trace=source_trace();frames_=frames(trace);first=next(frames_)
    dmas=[words(f[3])[24] for f in frames_ if f[1]==2]
    payload=first[3][32:248]+struct.pack('<141I',first[0]-1,len(dmas),*dmas)
    cfg=j.checked(S/'dec03-e5a5-audit/current-driver-compile-a/obj/.config',
                  '97646c6b9504d1853cae468973e40e9807e848913ca9afb64a60e51af44c7af0')
    wed=b'CONFIG_NET_MEDIATEK_SOC_WED=y' in cfg.splitlines()
    with tempfile.TemporaryDirectory() as out:
        out=Path(out)
        for n,v in parts.items(): (out/n).write_bytes(v)
        core=ROOT/'firmware/npu';bin_=out/'caller'
        subprocess.run(['clang','-std=gnu11','-O1','-g','-Wall','-Wextra','-Werror','-Wno-sign-compare',
                        '-Wno-unused-function','-fsanitize=address,undefined','-fno-sanitize-recover=all',
                        '-fno-omit-frame-pointer',*(['-DCONFIG_NET_MEDIATEK_SOC_WED'] if wed else []),'-I',out,'-I',core,
                        ROOT/'tests/npu/fixtures/synced_rro_caller.c',core/'rro-lifetime.c',core/'rro-wire.c',
                        '-o',bin_],check=True,timeout=120)
        rebuilt=subprocess.run([bin_,'trace','0'],input=payload,stdout=subprocess.PIPE,check=True,timeout=90,
                               env=dict(os.environ,ASAN_OPTIONS='detect_leaks=1:halt_on_error=1')).stdout
    need(rebuilt==trace,'Selected initializer did not reproduce every frame and prefill byte')
    return dict(fragments=prior['fragments'],trace_sha256=sha(trace),trace_bytes=len(trace),frames=270,wed=wed)
