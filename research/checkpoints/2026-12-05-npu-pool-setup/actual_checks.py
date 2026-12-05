"""Run the twelve final worker implementations against measured firmware, ELF and trace inputs."""
import argparse
import json
from setup_workers import invoke
from setup_pair import HERE,need,sha

PRE="""
import hashlib,io,json,os
from pathlib import Path
read=lambda n:Path(os.environ[n]).read_bytes()
"""
DIRECT={
2:"""
import leaf
z=leaf.verify(io.BytesIO(read("W28_PARENT_CODE")),io.BytesIO(read("W28_LEAF_ELF")))
body=leaf.loaded_leaf(io.BytesIO(read("W28_LEAF_ELF")))
assert body==read("W28_PARENT_CODE")[0x4ccc:0x4d0e] and len(z.stores)==8
r=dict(bytes=len(body),instructions=len(z.instructions),stores=len(z.stores),sha256=hashlib.sha256(body).hexdigest())
""",
3:"""
import builder
r=builder.verify_images(read("W28_PARENT_CODE"),read("W28_CHILD_CODE"),read("W28_ELF"))
assert r["bytes"]==212 and r["boundaries"]==69 and len(r["getters"])==3
""",
10:"""
import loader
r=loader.verify(Path(os.environ["W28_CAPTURE"]),Path(os.environ["W28_HERE"]),Path(os.environ["W27_HERE"]),
               child_code=Path(os.environ["W28_CHILD_CODE"]),parent_code=Path(os.environ["W28_PARENT_CODE"]),selected_code=Path(os.environ["W28_SELECTED_CODE"]))
assert r["mode"]=="byte-backed-capture-audit" and not r["physical"] and not r["production_selected"]
"""}
POST="""
assert isinstance(r,dict) and r
s=json.dumps(r,sort_keys=True,separators=(',',':')).encode()
assert len(s)<=65536
print(json.dumps(dict(report_sha256=hashlib.sha256(s).hexdigest(),bytes=len(s),fields=sorted(r),
                      measured={k:v for k,v in r.items() if type(v) in (int,bool) and not k.lower().endswith(('pc','ptr','address'))})))
"""


def run(nums):
    rows={}
    for n in nums:
        d,=(HERE/"workers").glob(f"{n:02d}-*")
        rows[d.name]=invoke(n,PRE+DIRECT.get(n,"import actual\nr=actual.check()\n")+POST)
        print(d.name,rows[d.name]["report_sha256"][:12],rows[d.name]["measured"],flush=True)
    return dict(pair=sha(HERE/"PAIR.json"),workers=sha(HERE/"WORKERS.json"),checks=rows,physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--only",type=int,nargs="+");ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=run(a.only or range(1,13))
    if a.only:need(not a.write,"Cannot publish a partial review")
    else:
        f=HERE/"CHECKS.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
        if a.write:f.write_text(s)
        else:need(f.read_text()==s,"Changed worker result")
