"""Exercise the documented primary initializer extent, with separate fixture ownership and two real counter wraps."""
import argparse
import json
import return_run as m
from return_pair import HERE,get,views,need,sha,digest


def run():
    imgs=views();size=get(HERE/"PAIR.json")["build"]["sections"][".return_text"]["bytes"];rows={}
    for h in (0,7):
        for last in (False,True):
            for stats in (False,True):
                n=0x4000;producer=n-1 if last else n-2
                s=m.Fixture(n,producer-4,3,stats,h,h,7,19,total=0xffffffff,stat=0xffffffff)
                before=m.fixture(s,imgs["child"][1]);need(before==m.fixture(s,imgs["parent"][1]),"Different starting pools")
                ticket=0x3fff
                need(ticket in s.tokens()[1],"Token is not exclusively CPU owned")
                a,b=m.compare(imgs,s,ticket,size,before=before)
                after=m.Memory(b["after"]);at=2*producer+m.TABLE_AT-m.TABLE
                old=before[m.TABLE];new=b["after"][m.TABLE]
                need((after.read(m.COUNT,4),after.read(m.PROD,2),after.read(m.CONS,2))==(0,(producer+1)%n,s.consumer)
                     and after.read(m.STATS+0x4c,4)==(0 if stats else 0xffffffff),"Wrong full-size counter or cursor")
                need(old[:at]==new[:at] and old[at+2:]==new[at+2:] and new[at:at+2]==ticket.to_bytes(2,"little"),
                     "Another slot or a guard byte changed")
                rows[f"h{h}:{'last' if last else 'penultimate'}:{int(stats)}"]=dict(old_slot=producer,next=after.read(m.PROD,2),
                     id=ticket,total=after.read(m.COUNT,4),stats=after.read(m.STATS+0x4c,4),stats_present=stats,
                     consumer=after.read(m.CONS,2),ordered=m.sha_events(b["events"]),whole_table=digest(new),table_storage_bytes=len(new))
    return dict(pair=sha(HERE/"PAIR.json"),cases=rows,primary_table_entries=0x4000,physical=False,
                scope="Pre-owned fixture matching the native initializer's first table extent, not a live device mapping.")


if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--write",action="store_true");a=ap.parse_args()
    r=run();s=json.dumps(r,sort_keys=True,indent=2)+"\n";out=HERE/"LARGE_POOL.json"
    if a.write:out.write_text(s)
    else:need(out.read_text()==s,"Full-size return evidence changed")
    print(len(r["cases"]),"full-size paired puts; eight total wraps and four optional-stat wraps")
