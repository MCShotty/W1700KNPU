"""Re-run all twelve submitted reviewers against the actual files in their read-only sandboxes."""
import argparse
import json
from pool_workers import invoke
from pool_pair import HERE, need, sha

PRE = """
import dataclasses as dc, hashlib, json, os
from pathlib import Path
h=Path(os.environ['W26_HERE']); old=Path(os.environ['W25_HERE'])
source=lambda k: Path(os.environ[k]).read_bytes()
"""
POST = """
raw=json.dumps(result,sort_keys=True,separators=(',',':')).encode()
print(json.dumps(dict(measured=summary,report_sha256=hashlib.sha256(raw).hexdigest())))
"""
CHECKS = {
1: """
import actual_image as m
z=m.actual_inputs(); r=z.report
result=dict(delta=dc.asdict(r.delta),routes=[dc.asdict(o) for o in r.routes],boot=dc.asdict(z.boot))
summary=dict(changed=r.delta.changed_bytes,elf_extents_including_hooks=len(r.functions),hook_bytes=r.hook_bytes,
             route_bytes=r.route_bytes,c_body_bytes=r.c_body_bytes)
assert list(summary.values())==[670,10,16,644,58]
""",
2: """
import w26_reinit as m
e=source('W26_REINIT_REFERENCE_ELF'); z=m.check_elf(e); b=m.extract_elf_body(e)
assert b==source('W26_PARENT_CODE')[0x4e1c:0x4e76]
result=dc.asdict(z);summary=dict(bytes=len(b),instructions=len(z.instructions),transfers=len(z.transfers))
assert (len(b),len(z.instructions),len(z.transfers))==(90,27,4)
""",
3: """
import w26_bootref as m
b=m.section_from_elf(source('W26_BOOT_REFERENCE_ELF')); flow=m.verify_section(b)
assert b==source('W26_PARENT_CODE')[0x4e76:0x4f4a]
result=[dc.asdict(c) for c in flow]
widths=[];i=0
while i<len(b):
    n=4 if b[i]&3==3 else 2;widths.append(n);i+=n
assert i==212 and len(widths)==69
summary=dict(bytes=len(b),instructions=len(widths),transfers=len(flow))
""",
4: """
import actual_families as m
result=m.actual_inputs(); s=result['secondary_pop']
assert s['disposition']=='quarantined' and set(s['checked_images'])=={'child','parent','selected'}
summary=dict(families=len(result['families']),checked_images=sorted(s['checked_images']),selected_secondary_pop=s['status'])
""",
5: """
import actual_initializer as m
result=m.actual_inputs()
summary={k:result[k] for k in ('fixed_stores','fill_stores','observed_builder_writes','wait_entries')}
assert list(summary.values())==[15,73728,73743,1]
""",
6: """
import actual_locks as m
result=m.actual_inputs()
summary=dict(paired_boundaries=len(result['cases']),modeled_callees=result['modeled_callees'],resumed_prefixes=result['resumed_prefixes'])
assert summary['paired_boundaries']>4 and result['modeled_callees']==[] and not result['resumed_prefixes']
""",
7: """
import actual_reset as m
result=m.actual_inputs();s=result['public_reset']
summary={k:s[k] for k in ('hart','prior_halfwords_verified_per_case','regular_halfwords_unchanged_per_case','full_guards_unchanged')}
summary['placements']=sorted(s['cases'])
assert summary['placements']==['normal','swapped'] and s['prior_halfwords_verified_per_case']==16384 and s['regular_halfwords_unchanged_per_case']==28672 and s['full_guards_unchanged']
""",
8: """
import actual_routes as m
result=m.join_actual(**m.actual_inputs())
summary=dict(hooks=len(result['hooks']),standalone_cases=len(result['standalone_reset']['cases']),
             fresh_execution=result['scope']['execution_performed'],all_callers_known=result['scope']['all_callers_known'])
assert summary['standalone_cases']==6 and not summary['all_callers_known'] and not summary['fresh_execution']
""",
9: """
import actual_cold as m
result=m.check_actual(*m.actual_inputs())
summary=dict(sequence=result['sequence_comparison'],cold_reinit=result['cold_reinit_public_entries'],separate_reset=result['separate_pre_use_reinit'])
assert summary['sequence']=='matched' and list(summary['cold_reinit'].values())==[0,0]
""",
10: """
import w26_loader as m
c=Path(os.environ['W26_LOADER_CAPTURE']); names=dict(input_code='CODE.bin',before_code='CODE-before.bin',copied='CODE-copied.bin',
  input_data='DATA.bin',before_data='DATA-before.bin',published_data='DATA-published.bin',row_json='row.json')
paths={sub.name:{k:sub/v for k,v in names.items()} for sub in c.iterdir() if sub.is_dir()}
result=m.actual_inputs(old/'PAIR.json',h/'PAIR.json',h/'LOADER_OBS.json',
    w26_sha256='f61f955d695863bdbdd8d21d1636dc453cf63ed6c41b7f9b9d6b8690ac1a3550',
    loader_sha256='13f8f7fea45e713e1ee3b4b303af50c213a89d27e24787d968878bc74ffcdfe3',snapshot_paths=paths)
summary={k:len(result[k]) for k in ('accepted','refused','snapshots_checked','row_json_checked','digest_photos_only')}
summary['corruption']=result['corruption_relation']
assert list(summary.values())==[3,5,48,8,0,'snapshot-verified']
""",
11: """
import actual_extent as m
result=m.actual_inputs()
summary=dict(regular_boundaries=sorted(result['cases']),boot_fields=sorted(result['boot']),physical=result['physical'])
assert len(result['cases'])==2 and not result['physical']
""",
12: """
import actual_handoff as m
result=m.actual_inputs()
summary=dict(handoffs=len(result['cases']),cold_to_fixture=result['boot_to_fixture'],external_drain=result['external_drain'])
assert summary['handoffs']==6 and summary['cold_to_fixture']==dict(status='independent',same_owner=False,composed=False)
assert all(row['parent']['same_guest'] and row['child']['same_guest'] for row in result['cases'].values())
"""}


def run(numbers):
    rows={}
    for n in numbers:
        role,=(HERE/'workers').glob(f'{n:02d}-*')
        rows[role.name]=invoke(n,PRE+CHECKS[n]+POST)
        print(role.name,rows[role.name]['measured'],flush=True)
    return dict(workers=sha(HERE/'WORKERS.json'),pair=sha(HERE/'PAIR.json'),checks=rows,physical=False)


if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--only',type=int,nargs='+',choices=CHECKS)
    ap.add_argument('--write',action='store_true');a=ap.parse_args()
    rec=run(a.only or sorted(CHECKS));out=HERE/'CHECKS.json'
    if a.only:need(not a.write,'Partial review is not a qualification record')
    else:
        s=json.dumps(rec,sort_keys=True,indent=2)+'\n'
        if a.write:out.write_text(s)
        else:need(s==out.read_text(),'Actual reviewer outputs changed')
