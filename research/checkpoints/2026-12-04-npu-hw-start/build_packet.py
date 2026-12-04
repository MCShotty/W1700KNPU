"""Compile a synthetic skb constructor and link the selected kernel's actual IDR/radix code."""
import json
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import tempfile

import build_radio as radio
from build import ELFFile, MT, ROOT, digest, need

K=ROOT/'.local/npu-build-scratch/native-c2/current-2cca-kernel-c/kbuild/lib'
PINS={'idr.o':'9588ea8db18855df879999e4f477a3a87668d1e7d13e762a478b74e100061b91',
      'radix-tree.o':'bca742ae789b5d9edaa74c5a69f66bd347e46f5707a12c7b16e6c7fbaa45f82d'}
OFF={'skb_bytes':'sizeof(struct sk_buff)','drv':'offsetof(struct mt76_dev, drv)','dsz':'offsetof(struct mt76_driver_ops, txwi_size)',
     'token':'offsetof(struct mt76_dev, token)','count':'offsetof(struct mt76_dev, token_count)',
     'start':'offsetof(struct mt76_dev, token_start)','size':'offsetof(struct mt76_dev, token_size)',
     'cache':'offsetof(struct mt76_dev, txwi_cache)','cache_bytes':'sizeof(struct mt76_txwi_cache)',
     'skb':'offsetof(struct mt76_txwi_cache, skb)','addr':'offsetof(struct mt76_txwi_cache, npu_dma_addr)',
     'len':'offsetof(struct mt76_txwi_cache, npu_dma_len)','phy_idx':'offsetof(struct mt76_txwi_cache, phy_idx)',
     'be':'MT_TXQ_BE','qhead':'offsetof(struct mt76_queue, head)','qtail':'offsetof(struct mt76_queue, tail)',
     'qwed':'offsetof(struct mt76_queue, wed_regs)','vendor':'NPU_TXWI_LEN','txd':'MT_TXD_SIZE',
     'fw_token':'offsetof(struct mt76_connac_fw_txp, token)','fw_nbuf':'offsetof(struct mt76_connac_fw_txp, nbuf)',
     'fw_buf':'offsetof(struct mt76_connac_fw_txp, buf)','fw_len':'offsetof(struct mt76_connac_fw_txp, len)'}
SKB='''
void w1700k_fixture_skb(struct sk_buff *, unsigned char *, u32);
int w1700k_submit_frame(struct mt76_phy *, struct sk_buff *);
int w1700k_submit_frame(struct mt76_phy *p, struct sk_buff *skb)
{
    struct mt76_queue *q = p->q_tx[MT_TXQ_BE];
    int ret;
    spin_lock_bh(&q->lock);
    ret = p->dev->queue_ops->tx_queue_skb(p, q, MT_TXQ_BE, skb, NULL, NULL);
    if (ret >= 0)
        p->dev->queue_ops->kick(p->dev, q);
    spin_unlock_bh(&q->lock);
    return ret;
}
void w1700k_fixture_skb(struct sk_buff *skb, unsigned char *head, u32 size)
{
    struct ieee80211_tx_info *info;
    skb->head = skb->data = head;
    skb->end = 2048;
    skb->tail = skb->len = size;
    refcount_set(&skb->users, 1);
    atomic_set(&skb_shinfo(skb)->dataref, 1);
    skb->protocol = cpu_to_be16(0x88b5);
    skb_set_queue_mapping(skb, MT_TXQ_BE);
    info = IEEE80211_SKB_CB(skb);
    info->flags = IEEE80211_TX_CTL_HW_80211_ENCAP | IEEE80211_TX_CTL_NO_ACK;
    info->hw_queue = 1 << 2;
}
'''


def build(out):
    for name,pin in PINS.items():need(digest((K/name).read_bytes())==pin,'Different kernel object: '+name)
    args=shlex.split((MT/'mt7996/.init.o.cmd').read_text().splitlines()[0].split(' := ',1)[1])
    opts=[a for a in args[:-4] if not a.startswith('-Wp,-MMD,')]
    pre=(MT/'mt7996/init.c').read_text().split('static const struct ieee80211_iface_limit if_limits_global',1)[0]
    layout={'kernel':PINS}
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);source=d/'fixture.c';obj=d/'fixture.o'
        source.write_text(pre+SKB+'const u32 fixture_fields[] = {\n'+',\n'.join(OFF.values())+'\n};\n')
        cmd=[*opts,'-g0','-iquote',str(MT/'mt7996'),'-c','-o',obj,source]
        subprocess.run(cmd,cwd=MT,check=True);a=obj.read_bytes();subprocess.run(cmd,cwd=MT,check=True)
        need(a==obj.read_bytes(),'Unstable skb fixture');(out/'packet.o').write_bytes(a)
        with obj.open('rb') as fd:
            elf=ELFFile(fd);sy=elf.get_section_by_name('.symtab');s,=sy.get_symbol_by_name('fixture_fields')
            raw=elf.get_section(s['st_shndx']).data()[s['st_value']:s['st_value']+s['st_size']]
            layout['fields']=dict(zip(OFF,struct.unpack('<'+'I'*len(OFF),raw)))
        defined=set();undefined=set()
        for n in PINS:
            with (K/n).open('rb') as fd:
                sy=ELFFile(fd).get_section_by_name('.symtab')
                for s in sy.iter_symbols():
                    if s.name and s['st_info']['bind']!='STB_LOCAL':
                        (undefined if s['st_shndx']=='SHN_UNDEF' else defined).add(s.name)
        with obj.open('rb') as fd:
            undefined.update(s.name for s in ELFFile(fd).get_section_by_name('.symtab').iter_symbols()
                             if s.name and s['st_shndx']=='SHN_UNDEF')
        imports={n:0x17700000+16*i for i,n in enumerate(sorted(undefined-defined))}
        cmd=['aarch64-linux-gnu-ld','--no-relax','-S','-Ttext=0x17400000','-e','idr_alloc',
             *['--defsym='+n+'='+hex(a) for n,a in imports.items()],'-o',d/'kernel.elf',*[K/n for n in PINS]]
        subprocess.run(cmd,check=True);b=(d/'kernel.elf').read_bytes();subprocess.run(cmd,check=True)
        need(b==(d/'kernel.elf').read_bytes(),'Unstable kernel link');(out/'kernel.elf').write_bytes(b)
        subprocess.run(['aarch64-linux-gnu-ld','--no-relax','-S','-Ttext=0x17500000','-e','w1700k_fixture_skb',
                        *['--defsym='+n+'='+hex(a) for n,a in imports.items()],'-o',out/'packet.elf',obj],check=True)
        layout.update(service=imports,fixture=digest((out/'packet.elf').read_bytes()),linked_kernel=digest(b))
    (out/'packet-layout.json').write_text(json.dumps(layout,sort_keys=True,indent=2)+'\n')
    print(json.dumps(layout))


if __name__=='__main__':build(Path(sys.argv[1]))
