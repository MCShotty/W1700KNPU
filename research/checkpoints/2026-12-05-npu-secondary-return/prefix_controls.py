"""Finish fresh identical scenarios (not resumed stops) to measure proper prefixes for both images."""
import argparse
import json
import secondary_pair as p
from secondary_pair import HERE,sha,need,get
import secondary_run as sim


def run():
    ims=p.views();old=get(HERE/"PREFIX.json")["cases"];controls={}
    for h in (0,7):
        scene=sim.Scene(h,bool(h),True,"last")
        before,pa,ch=sim.compare(ims,scene);summary=sim.summary(before,(pa,ch),scene);cuts={}
        for stop in sim.STOP:
            b,l,r=sim.compare(ims,scene,stop=stop);key=f"h{h}:{stop}"
            need(b==before and sim.summary(b,(l,r),scene)==old[key],"Not the exact initial fixture")
            for x,full in ((l,pa),(r,ch)):
                n=len(x["events"]);need(n<len(full["events"]) and x["detail"]==full["detail"][:n] and not x["stages"],"Not a strict prefix of the actual PC-bearing history")
                need(full["detail"][n][0]==x["halt"],"Stop was not the next real instruction accessing pool data")
            cuts[stop]=dict(events=n,parent_next=pa["detail"][n],child_next=ch["detail"][n])
        controls[f"h{h}"]=dict(before=summary["before"],program=summary["program"],parent=pa["detail"],child=ch["detail"],after=summary["after"],cuts=cuts)
    return dict(pair=sha(HERE/"PAIR.json"),prefix=sha(HERE/"PREFIX.json"),controls=controls,resumed=False,physical=False)


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args();r=run()
    s=json.dumps(r,sort_keys=True,indent=2)+"\n";f=HERE/"PREFIX_FULL.json"
    if a.write:f.write_text(s)
    else:need(s==f.read_text(),"Different prefix controls")
    print("12 strict measured prefixes of matching complete public-return histories")
