"""Make local content-addressed photos of fully allocated CPU fixtures. Never publish raw captures."""
import argparse
import json
from pathlib import Path
import secondary_pair as p
from secondary_pair import HERE,CACHE,digest,sha,get,need
import secondary_run as sim


def run(root):
    root.mkdir(mode=0o700,exist_ok=False);blobs=root/"blobs";blobs.mkdir()
    def photos(regions):
        refs={}
        for base,b in regions.items():
            pin=digest(b);path=blobs/pin
            if not path.exists():path.write_bytes(b)
            else:need(path.read_bytes()==b,"Inconsistent shared contents")
            refs[hex(base)]=pin
        return refs
    index={};ims=p.views()
    for kind in ("return","prefix","dual"):
        prior=get(HERE/(kind.upper()+".json"));rows={}
        for key,r in prior["cases"].items():
            category=key.split(":")[1] if kind=="return" else ("last" if kind=="prefix" or r["placement"] else "last-room")
            s=sim.Scene(r["hart"],r["placement"],r["statistics"],category);ops=key.split(":")[-1] if kind=="dual" else "S"
            stop=key.split(":")[-1] if kind=="prefix" else None
            before,parent,child=sim.compare(ims,s,ops,stop);need(sim.summary(before,(parent,child),s)==r,"Re-run did not reproduce "+key)
            rows[key]=dict(small=s.fixture.small,regular=s.fixture.regular,regular_slot=s.fixture.old_regular,regular_ticket=s.fixture.ticket,
                slot=s.params[0],occupied=s.params[1],held=s.params[2],before=photos(before),ops=ops,stop=stop,
                raw={side:dict(after=photos(v["after"]),stages=[[n,photos(b)] for n,b in v["stages"]],detail=v["detail"],
                              marks=v["marks"],source=v["source"],program=v["program"],halt=v["halt"]) for side,v in (("parent",parent),("child",child))})
        index[kind]=rows
    out=root/"index.json";out.write_text(json.dumps(index,sort_keys=True,separators=(",",":"))+"\n")
    return dict(pair=sha(HERE/"PAIR.json"),index=sha(out),cases={k:len(v) for k,v in index.items()},distinct_buffers=len(list(blobs.iterdir())),
                buffer_bytes=sum(b.stat().st_size for b in blobs.iterdir()),physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--export",action="store_true");ap.add_argument("--write",action="store_true");a=ap.parse_args()
    from tempfile import TemporaryDirectory
    with TemporaryDirectory(dir="/dev/shm") as t:r=run(CACHE/"reviewer-inputs" if a.export else Path(t)/"photos")
    out=HERE/"HISTORIES.json";s=json.dumps(r,sort_keys=True,indent=2)+"\n"
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Different reviewer input photos")
    print(r["cases"],r["distinct_buffers"],"distinct photo buffers")
