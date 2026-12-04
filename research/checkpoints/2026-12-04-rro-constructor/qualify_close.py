"""Verify the follow-on reset and CLOSE without treating the pending MCU as a reply."""
import argparse
import json
from audit import audit_reset, expected_journal, require
from build import MT as SOURCE, PINS
from elftools.elf.elffile import ELFFile
from qualify_constructor import AREA, CROSS_RUN, HERE, ROOT, sha


def check_layout():
    path=SOURCE/'mt7996/mt7996e.ko';require(sha(path)==PINS['mt7996e.ko'],'Other radio module')
    expected={'mt7996_npu_rro_reset_owner':(57536,dict(endpoint=0,bindings=16,retained=24,pending=40,
                    held=56,lock=72,closing=108,inflight=109,joined=110,retained_once=111,records=136)),
              'mt7996_npu_rro_reset_record':(56,dict(generation=24,ticket=28,id=44,phase=49)),
              'mt7996_npu_rro_ba_binding':(24,dict(serial=0,reset_serial=8,wlan_id=16,primary_wlan_id=18,tid=20))}
    found={}
    with path.open('rb') as fd:
        for cu in ELFFile(fd).get_dwarf_info().iter_CUs():
            name=cu.get_top_DIE().attributes.get('DW_AT_name')
            if not name or not name.value.endswith(b'npu-rro-reset.c'):continue
            for die in cu.iter_DIEs():
                a=die.attributes;name=a.get('DW_AT_name')
                if die.tag!='DW_TAG_structure_type' or not name or 'DW_AT_byte_size' not in a:continue
                n=name.value.decode()
                if n not in expected:continue
                members={ch.attributes['DW_AT_name'].value.decode():ch.attributes['DW_AT_data_member_location'].value
                         for ch in die.iter_children() if ch.tag=='DW_TAG_member' and 'DW_AT_name' in ch.attributes}
                size,offsets=expected[n]
                require(a['DW_AT_byte_size'].value==size and all(members[k]==v for k,v in offsets.items()),
                        'Reset layout differs in selected radio DWARF: '+n)
                found[n]=dict(bytes=size,offsets=offsets)
    require(found.keys()==expected.keys(),'Missing selected reset debug types')
    return found


def qualify(label):
    run=(AREA/label).resolve(strict=True);require(run.parent==AREA,'Unexpected run')
    p=run/'proof';src=HERE/'after_live.py';pins=json.loads((run/'inputs.json').read_bytes())
    require(pins[str(src.relative_to(ROOT))]==sha(src) and sha(p/'wire.json')==CROSS_RUN,'Wrong constructor or continuation')
    r=json.loads((p/'close.json').read_bytes());before=r['pre_close'];after=r['post_close']
    b=json.loads((p/'wire.json').read_bytes());rows=json.loads((p/'close-wire.json').read_bytes())
    require(audit_reset(rows,b,9)==r['wire'] and r['mode']=='fresh-constructor-continuation' and
            r['synthetic_ba']==dict(id=9,wlan=42,tid=5,serial=17) and r['reset_effects']==2050 and
            before==json.loads((p/'worker-at-mcu.json').read_bytes()) and
            before['header']==[0x314f5252,0,2,139,129,130,1,0,0,0,0,0,0,0,0] and
            after['header']==[0x314f5252,0,3,139,129,131,1,131,1,0,0,0,0,0,0] and
            before['record']==after['record']==[1,1,130,4,0,0] and before['sha256']!=after['sha256'] and
            before['sha256']==expected_journal(rows[:-1]) and after['sha256']==expected_journal(rows),
            'No witnessed reset/CLOSE transfer or incorrect journals')
    require(r['actual_worker'] and r['mcu_entry_not_executed'] and not r['radio_reply'] and
            r['duplicate_close_messages']==0 and r['provider_error']==-108 and not r['cpu_join'] and
            not r['physical_drains'] and not r['physical_router'],'Not a retained in-flight stop')
    return dict(run=label,wire_sha256=sha(p/'close-wire.json'),result_sha256=sha(p/'close.json'),
                runtime_sha256=sha(src),constructor_wire=CROSS_RUN,radio_layout=check_layout(),**r)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('label');p.add_argument('--write',action='store_true')
    a=p.parse_args();result=json.dumps(qualify(a.label),sort_keys=True,indent=2)+'\n'
    if a.write:(HERE/'CLOSE_EVIDENCE.json').write_text(result)
    else:print(result,end='')
