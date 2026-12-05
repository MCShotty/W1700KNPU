"""Run independent worker implementations on real inputs, and publish only bounded evidence summaries."""
import argparse
import json

from outer_pair import HERE,sha,digest,get,need
from workers_qa import invoke


def abi():
    return invoke(3,"""import json,w24_capture as w
x=w.actual_inputs()
print(json.dumps({k:{side:v[side]["summary"] for side in ("parent","child")} for k,v in x["cases"].items()}))""")


def static_contract():
    return invoke(1,"""import json,w24_contract as w
x=w.actual_inputs();print(json.dumps({k:x[k] for k in ("normal_selectors","native_resume","elf_sha256","calls","returns","parent")}))""")


def field_lifetimes():
    return invoke(6,"""import json,rx_history_io as w
x=w.actual_inputs();status=w.check_inputs(x)
print(json.dumps({k:dict(events=len(v["reference"]),same=v["reference"]==v["candidate"],checked=k in status,
                         receipt=v["receipt"],source=x["source"]["kind"]) for k,v in x["cases"].items()}))""")


def byte_comparison():
    return invoke(4,"""import json,w24_actual as w
r=w.actual_inputs()
print(json.dumps({k:r[k] for k in ("status","sections","caller_links","helper_counts","negative_controls","negative_control_count","source_selectors")}))""")


def loader():
    return invoke(5,"import capture_adapter as w,dataclasses,json; print(json.dumps(dataclasses.asdict(w.actual_inputs())))")


def profile():
    return invoke(8,"""import json,os,host_adapter as h
r=h.actual_inputs(outer_elf=os.environ["W24_ELF"],forward_elf=os.environ["W24_FORWARD_ELF"],publisher_elf=os.environ["W24_PUBLISHER_ELF"])
assert r["passed"] and not r["physical"]
print(json.dumps({k:dict(parent=v["parent"]["inclusive"],child=v["child"]["inclusive"],
              counter_match=v["matches_runtime_profile"],mhartid_visits=v["mhartid_visits"]) for k,v in r["cases"].items()}))""")


def cold():
    return invoke(9,"""import json,reset_compare as w
a,b=w.checkpoint_dirs()
r=w.compare_receipts((a/"BOOT.json").read_bytes(),(b/"BOOT.json").read_bytes(),(a/"FULL_PAIR.json").read_bytes(),
                     (b/"PAIR.json").read_bytes(),w23_publisher_pair=(a/"PAIR.json").read_bytes())
print(json.dumps({k:r[k] for k in ("status","added_entry_counts","references","controls")}))""")


def callers():
    return invoke(12,"""import json,w24_evidence_join as e
r=e.join(e.actual_inputs());c=r["caller_coverage"];i=r["selected_integrated_coverage"]
print(json.dumps(dict(static_only=c["kind"],same_window=c["identical_worker_window"],worker_digest=c["worker_window_sha256"],
                      caller_edges=len(c["edges"]),ordinary_cases=len(i["cases"]),standalone_cases=len(r["standalone_coverage"]["cases"]),
                      natural_selection_observed=r["natural_selection_observed"],worker_to_public_runtime_coverage=r["worker_to_public_runtime_coverage"],
                      production_selected=i["production_selected"],physical=r["physical"])))""")


CHECKS={"static":static_contract,"abi":abi,"bytes":byte_comparison,"loader":loader,"fields":field_lifetimes,
        "profile":profile,"reset":cold,"callers":callers}


def run():
    rows={k:fn() for k,fn in CHECKS.items()}
    for v in rows["abi"].values():
        need(v["parent"]["logical_sha256"]==v["child"]["logical_sha256"] and v["parent"]["band_pointer"]!=v["child"]["band_pointer"],
             "Worker did not verify the actual distinct frames")
    need(rows["bytes"]["negative_control_count"]>=13 and rows["reset"]["status"]=="match","Unqualified independent comparison")
    need(rows["static"]["normal_selectors"]==[0,1] and rows["static"]["parent"]["overlay_sha256"]==get(HERE/"PAIR.json")["build"]["code"] and
         set(rows["fields"])=={"ready","refused","empty"} and all(r["same"] and r["checked"] for r in rows["fields"].values()),
         "Independent public-source or descriptor history mismatch")
    need(rows["loader"]["profile"]=="w24" and len(rows["loader"]["accepted"])==3 and
         len(rows["loader"]["refused_without_side_effects"])==5,"Incomplete loader output replay")
    need(not rows["callers"]["natural_selection_observed"] and rows["callers"]["ordinary_cases"]==29,"Caller and service evidence conflated")
    return dict(pair=sha(HERE/"PAIR.json"),service=sha(HERE/"SERVICE.json"),boot=sha(HERE/"BOOT.json"),results=rows,physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=run();s=json.dumps(r,sort_keys=True,indent=2)+"\n";dest=HERE/"WORK_CHECKS.json"
    if a.write:dest.write_text(s)
    else:need(dest.read_text()==s,"Independent checks changed")
    print("Actual CPU ABI, image-delta, instruction counts, cold reset and caller evidence compared")
