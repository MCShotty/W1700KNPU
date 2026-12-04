"""Compile only the retained PHY/queue portions of the selected radio registration."""
import json
from pathlib import Path
import shlex
import struct
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent;PRE=HERE.parent/'2026-12-04-rro-constructor'
sys.path.insert(0,str(PRE))
from build import ELFFile, MT, PINS, digest, image, need

FIELDS={'phys':'offsetof(struct mt76_dev, phys)','held_phys':'offsetof(struct mt76_dev, npu_dma.phys)',
        'held_queues':'offsetof(struct mt76_dev, npu_dma.queues)','held_count':'offsetof(struct mt76_dev, npu_dma.queue_count)',
        'radio_bytes':'sizeof(struct mt7996_phy)','mphy_bytes':'ALIGN(sizeof(struct mt76_phy), 8)',
        'qtx':'offsetof(struct mt76_phy, q_tx)','band':'offsetof(struct mt76_phy, band_idx)',
        'priv':'offsetof(struct mt76_phy, priv)','pdev':'offsetof(struct mt76_phy, dev)',
        'radio_dev':'offsetof(struct mt7996_phy, dev)','radio_mphy':'offsetof(struct mt7996_phy, mt76)',
        'psd':'MT_TXQ_PSD','npu_flag':'MT_QFLAG_NPU','tx_type':'MT76_WED_Q_TX',
        'type_shift':'__builtin_ctz(MT_QFLAG_WED_TYPE)','ring_shift':'__builtin_ctz(MT_QFLAG_WED_RING)',
        'irq':'offsetof(struct mt76_dev, mmio.npu_irq)','bar':'offsetof(struct mt76_dev, mmio.phy_addr)',
        'qflags':'offsetof(struct mt76_queue, flags)','claimed':'offsetof(struct mt7996_dev, npu_txd_claimed)',
        'prepared':'offsetof(struct mt7996_dev, npu_txd_prepared)','token':'offsetof(struct mt76_dev, token_start)'}


def build(out):
    for n,pin in PINS.items():need(digest((MT/'mt7996'/n).read_bytes())==pin,'Selected input mismatch: '+n)
    src=(MT/'mt7996/init.c').read_text()
    orig=src[src.index('static int mt7996_register_phy('):src.index('static void\nmt7996_unregister_phy(')]
    preamble=src[:src.index('static const struct ieee80211_iface_limit if_limits_global')]
    head=orig[:orig.index('\tret = mt7996_eeprom_parse_hw_cap(')]
    queue=orig[orig.index('\tif (is_mt7996(&dev->mt76) &&'):orig.index('\tret = mt76_register_phy(')]
    tail=orig[orig.index('\treturn 0;\n\nerror:'):]
    fn='int w1700k_phy_queue(struct mt7996_dev *dev, enum mt76_band_id band)'
    unit=(preamble+fn+';\n'+head.replace('static int mt7996_register_phy(struct mt7996_dev *dev, enum mt76_band_id band)',fn)
          .replace('u32 mac_ofs, hif1_ofs','u32 hif1_ofs')+queue+tail+
          'const u32 w1700k_start_fields[] = {\n'+',\n'.join(FIELDS.values())+'\n};\n')
    args=shlex.split((MT/'mt7996/.init.o.cmd').read_text().splitlines()[0].split(' := ',1)[1])
    need(args[-4:]==['-c','-o','mt7996/init.o','mt7996/init.c'],'Unexpected compile command')
    opts=[a for a in args[:-4] if not a.startswith('-Wp,-MMD,')]
    report={'selected':PINS,'slices':[digest(v.encode()) for v in (head,queue,tail)]}
    out.mkdir(exist_ok=True)
    for iteration in range(2):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);obj=d/'init.o';c=d/'radio.c'
            if not iteration:
                subprocess.run([*opts,'-c','-o',obj,'mt7996/init.c'],cwd=MT,check=True,timeout=90)
                a,b=image(obj),image(MT/'mt7996/init.o')
                need(a==b,'Selected original allocated sections or relocations changed')
                report['original_sections']=len(a[0]);report['original_relocations']=sum(map(len,a[1].values()))
            c.write_text(unit);subprocess.run([*opts,'-g0','-iquote',str(MT/'mt7996'),'-c','-o',obj,c],
                                             cwd=MT,check=True,timeout=90)
            if iteration:
                need(obj.read_bytes()==(out/'radio.o').read_bytes(),'Separate clean build differs')
                break
            (out/'radio.o').write_bytes(obj.read_bytes());report['object_sha256']=digest(obj.read_bytes())
            with obj.open('rb') as stream:
                e=ELFFile(stream);sy=e.get_section_by_name('.symtab');field,=sy.get_symbol_by_name('w1700k_start_fields')
                raw=e.get_section(field['st_shndx']).data()[field['st_value']:field['st_value']+field['st_size']]
                report['fields']=dict(zip(FIELDS,struct.unpack('<'+'I'*len(FIELDS),raw)))
                report['imports']=sorted(s.name for s in sy.iter_symbols() if s.name and s['st_shndx']=='SHN_UNDEF')
    (out/'layout.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))


if __name__=='__main__':build(Path(sys.argv[1]))
