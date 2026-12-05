"""Run independently authored checkers with fresh CPU and loader measurements, keeping their proof scopes explicit."""
import argparse
import json
from return_pair import HERE,W24,CACHE,sha,digest,get,need,views
from return_workers import invoke


def loader():
    env=dict(previous=sha(W24/"PAIR.json"),current=sha(HERE/"PAIR.json"),offset=get(HERE/"LOADER.json")["raw_data_descriptor_offset"])
    return invoke(9,"""import json,os,w25_loader as w
from pathlib import Path
d=Path(os.environ["W25_HERE"]);prior=Path(os.environ["W24_HERE"]);raw=Path(os.environ["W25_LOADER_CAPTURE"])
keys={"input_code":"CODE.bin","input_data":"DATA.bin","copied":"CODE-copied.bin","published_data":"DATA-published.bin","row_json":"row.json"}
samples={s.name:{k:(s/n).read_bytes() for k,n in keys.items()} for s in raw.iterdir() if s.is_dir()}
pins=json.load(open("/out/observations.json"))
r=w.verify((prior/"PAIR.json").read_bytes(),(d/"PAIR.json").read_bytes(),(d/"LOADER.json").read_bytes(),
           w24_sha256=pins["previous"],w25_sha256=pins["current"],descriptor_offset=pins["offset"],snapshots=samples)
print(json.dumps(r))
""",env)


def reset():
    code,data=views()["child"];l=get(HERE/"LOADER.json")["cases"]
    need((digest(code),digest(data))==(l["candidate"]["copied"],l["candidate"]["published_data"]),"Independent loader pins differ")
    approval=dict(schema="w25-cold-approval/v1",pair=sha(HERE/"PAIR.json"),child=dict(code=digest(code),runtime_data=digest(data)))
    return invoke(12,"""import json,os,w25_cold as w
from pathlib import Path
cur=Path(os.environ["W25_HERE"]);pre=Path(os.environ["W24_HERE"])
r=w.compare((pre/"BOOT.json").read_bytes(),(cur/"BOOT.json").read_bytes(),(cur/"PAIR.json").read_bytes(),
            Path("/out/observations.json").read_bytes())
print(json.dumps({k:r[k] for k in ("result","w25_pair_sha256","matched_added_probes","historical_return_probes")}))
""",approval)


def actual(num,module,projection):
    """Keep a reproducible digest of the full checker result and only the relevant public fields."""
    return invoke(num,"import json,hashlib,"+module+" as w\nx=w.actual_inputs()\n"+projection+
                  "\na['result_sha256']=hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':')).encode()).hexdigest()\nprint(json.dumps(a))")


CHECKS={
    "contract":lambda:actual(1,"actual_link_contract","a={k:x[k] for k in ('sha256','acquire','a0_zero','release_tail','coverage')}"),
    "oracle":lambda:actual(2,"actual_put_oracle","a={k:v for k,v in x.items() if type(v) in (int,bool)}"),
    "queue":lambda:actual(3,"actual_queue_chain","a=dict(x)"),
    "lock":lambda:actual(4,"actual_lock_history","a={k:x[k] for k in ('normal_histories','pending_histories','physical','engine_retirement_observed')}"),
    "table":lambda:actual(5,"actual_table_lifetime","a={k:x[k] for k in ('inputs_unchanged','runs','cases')}"),
    "assembly":lambda:actual(6,"actual_reference","a={k:x[k] for k in ('address','bytes','instructions','retained_bytes','changed_width','changed_words','reference_elf_matches_w24')}"),
    "callers":lambda:actual(7,"actual_caller_selection","a=dict(images=x['verified_code_images'],consumer=x['images']['w25']['return_consumer'],integrated_call=x['w24_c']['put'],via_listed_sites=x['runtime']['via_listed_sites'])"),
    "continuity":lambda:actual(8,"actual_service_capture","a={k:v for k,v in x.items() if k not in ('cases','limits')}"),
    "loader":loader,
    "prefix":lambda:actual(10,"actual_prefix","a=dict(x)"),
    "accounting":lambda:actual(11,"actual_layout","a=dict(totals=x['totals'],negative_controls=x['negative_controls'],pair=x['pair_sha256'])"),
    "reset":reset,
}


def run():
    r={name:f() for name,f in CHECKS.items()}
    need(r["oracle"]["paired_cases"]==24 and r["queue"]["transactions_per_image"]==476 and r["table"]["inputs_unchanged"] and
         r["assembly"]["reference_elf_matches_w24"] and r["assembly"]["instructions"]==42,"Source/CPU independent qualification changed")
    need(r["accounting"]["totals"]["different_raw_bytes"]==98 and r["continuity"]["matched_cases"]==29 and
         r["prefix"]["paired_prefixes"]==26 and r["callers"]["via_listed_sites"] is False,"Scope attribution changed")
    need(len(r["loader"]["accepted"])==3 and len(r["loader"]["refused"])==5 and r["loader"]["one_bit_corruption_checked"] and
         len(r["loader"]["row_json_checked"])==8 and not r["loader"]["prefill_pin_only"],"Incomplete independent loader replay")
    need(r["reset"]["matched_added_probes"]["observed_sites"]["id_return_public"]==0,"Incorrect attribution of shared cold helpers")
    return dict(pair=sha(HERE/"PAIR.json"),put=sha(HERE/"RETURN.json"),chain=sha(HERE/"CHAIN.json"),prefix=sha(HERE/"PREFIX.json"),
                boot=sha(HERE/"BOOT.json"),results=r,physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=run();s=json.dumps(r,sort_keys=True,indent=2)+"\n";dest=HERE/"CHECKS.json"
    if a.write:dest.write_text(s)
    else:need(s==dest.read_text(),"Independent review results differ")
    print(len(r["results"]),"independent actual-input worker checks verified")
