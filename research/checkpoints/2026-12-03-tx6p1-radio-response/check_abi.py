"""Use the recorded AArch64 compiler options without writing build-tree outputs."""
import json
import os
from pathlib import Path
import shlex
import subprocess

from rom_asset import digest, need

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
M = ROOT / '.local/npu-build-scratch/native-c2/dec03-e5a5-tx3-audit/radio/mt76'
COMMAND = '792057ca0c4d555defc4c0b69e513004c02f824cb8a8b976f02913429410d390'
CC = '7f770a9b898c9c2ffce1bea614e10a520d0ee55f2dfcc3b6d9a35d9da76e06d4'


def check():
    cmdfile = M / '.npu.o.cmd'
    need(digest(cmdfile) == COMMAND, 'Wrong Kbuild command')
    args = shlex.split(cmdfile.read_text().splitlines()[0].split(' := ', 1)[1])
    need(digest(Path(args[0])) == CC and args[-4:] == ['-c', '-o', 'npu.o', 'npu.c'],
         'Wrong selected compiler or output arguments')
    flags = [arg for arg in args[:-4] if not arg.startswith('-Wp,-MMD,')]
    source = HERE / 'layout_check.c'
    stage = ROOT / '.local/npu-build-scratch/native-c2/current-2cca-radio-a/work/stage'
    subprocess.run([*flags, '-fsyntax-only', str(source)], cwd=M, check=True, timeout=90,
                   env={**os.environ, 'STAGING_DIR': str(stage), 'LC_ALL': 'C'})
    return dict(compiler=CC, kbuild=COMMAND, assertions=digest(source), result='pass')


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
