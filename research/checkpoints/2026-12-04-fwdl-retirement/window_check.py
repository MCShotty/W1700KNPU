"""Compile the exact candidate helper and exercise it with independent FIFO endpoints."""
from pathlib import Path
import os
import subprocess
import tempfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
PATCH=ROOT/'firmware/overlay/openwrt/package/kernel/mt76/patches/904-w1700k-bound-fwdl-retirement.patch'


def window_check(sanitize=False):
    first=PATCH.read_text().split('\n@@ ')[1].splitlines()[1:]
    code='\n'.join(line[1:] for line in first if line.startswith('+'))+'\n'
    if not code.startswith('static int\nmt76_dma_tx_cleanup_last(') or code.count('{')!=1:
        raise ValueError('Unexpected candidate helper')
    with tempfile.TemporaryDirectory() as tmp:
        t=Path(tmp);(t/'selected.inc').write_text(code);exe=t/'window'
        flags=['-fsanitize=address,undefined','-fno-omit-frame-pointer'] if sanitize else []
        subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-O2',*flags,'-I',t,
                        HERE/'window_fixture.c','-o',exe],check=True,timeout=40)
        text=subprocess.check_output([exe],env={**os.environ,'UBSAN_OPTIONS':'halt_on_error=1'},text=True,timeout=40)
    expected=2+sum(n*(n-1)*(n+3) for n in (3,5,7,16,31,64,128))
    if int(text)!=expected:raise ValueError('Incomplete guard matrix')
    return expected


if __name__=='__main__':print(window_check(True))
