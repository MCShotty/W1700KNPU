"""Compile the real host TX queue, writer and cleanup; use normal skb/DMA/token fixtures."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / 'tests/npu'))
from test_memory_preflight import block

def functions(mt):
    dma, npu, fmt = [(mt / n).read_text() for n in ('dma.c', 'npu.c', 'airoha_offload.h')]
    def extract(src, name):
        return block(src, r'^(?:static\s+)?(?:bool|int|void)\s+' + name + r'\([^;{]*?\)\s*\{')
    define = re.search(r'^#define MT76_NPU_TX_RESERVED[^\n]+', dma, re.M).group()
    tokens = ('NPU_TX_DMA_DESC_LEN_MASK', 'NPU_TX_DMA_DESC_VEND_LEN_MASK', 'NPU_TX_DMA_DESC_DONE_MASK', 'NPU_TXWI_LEN')
    fields = '\n'.join(re.search(r'^#define ' + n + r'\s+[^\n]+',fmt,re.M).group() for n in tokens)
    struct = re.search(r'^struct airoha_npu_tx_dma_desc \{[^}]+\} __packed;', fmt, re.M).group()
    body = '\n'.join([define, extract(dma,'mt76_dma_npu_tx_slot_ready'), extract(npu,'mt76_npu_dma_add_buf'),
                      extract(npu,'mt76_npu_txdesc_cleanup'), extract(dma,'mt76_dma_tx_queue_skb')])
    return ('#define BIT(n) (1U<<(n))\n#define GENMASK(h,l) ((UINT32_MAX<<(l)) & (UINT32_MAX>>(31-(h))))\n'
            'typedef uint64_t u64;\n#define __packed __attribute__((packed))\n' + fields + '\n' + struct), body


def run(mt, work):
    fmt, body = functions(mt)
    template = (HERE / 'enqueue.c').read_text().replace('/* ACTUAL_FORMAT */',fmt)
    mutations = {'no-free-slot-reserve':('MT76_NPU_TX_RESERVED\t5','MT76_NPU_TX_RESERVED\t4'),
                 'ignore-owner':('& NPU_TX_DMA_DESC_DONE_MASK);','& NPU_TX_DMA_DESC_DONE_MASK & 0);'),
                 'only-check-start':('addr > U32_MAX - (len - 1)','addr > U32_MAX'),
                 'missing-publish-barrier':('dma_wmb();','if (!q->ndesc) dma_wmb();'),
                 'ignore-length':('len > FIELD_MAX(NPU_TX_DMA_DESC_LEN_MASK)','false')}
    records = {}
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        out = Path(temporary)
        for name, change in [('actual',None),*mutations.items()]:
            current = body
            if change:
                if body.count(change[0]) != 1:
                    raise ValueError('Mutation no longer selects one expression: ' + name)
                current = body.replace(*change)
            src = template.replace('/* ACTUAL_TX */',current)
            file = out / (name+'.c')
            file.write_text(src)
            binary = out / name
            cmd = [shutil.which('clang'), '-std=gnu11','-Wall','-Wextra','-Werror','-Wno-unused-parameter',
                   '-Wno-sign-compare','-Wno-address-of-packed-member','-O1','-fsanitize=undefined,address',
                   '-fno-omit-frame-pointer',file,'-o',binary]
            subprocess.run(cmd,check=True)
            res = subprocess.run([binary],cwd=out,capture_output=True,text=True,timeout=30,env=dict(os.environ,
                ASAN_OPTIONS='detect_leaks=1:halt_on_error=1',UBSAN_OPTIONS='halt_on_error=1'))
            if change:
                if res.returncode != -6 or 'Assertion' not in res.stderr:
                    raise ValueError('Did not reject '+name+': '+res.stderr)
                records[name] = 'assertion rejected'
            else:
                if res.returncode:
                    raise ValueError(res.stderr)
                records[name] = json.loads(res.stdout)
                records['source_sha256'] = hashlib.sha256(src.encode()).hexdigest()
    return records


if __name__ == '__main__':
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mt76',type=Path)
    p.add_argument('temporary_parent',type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.mt76,a.temporary_parent),indent=2))
