"""Verify an observational V2 status following the complete checked hardware setup."""
import struct


def need(ok,why):
    if not ok:raise ValueError(why)


def words(s):return struct.unpack('<20I',bytes.fromhex(s))


def verify_status(rows,extra):
    need(len(rows)==339 and len(extra)==340 and extra[:-1]==rows,'Different pending owner')
    seq,req,flags,reply=extra[-1];a=words(req);b=words(reply)
    earlier=[words(r[1]) for r in rows if len(r[1])==160 and words(r[1])[2]==0x3243514e]
    need(bool(earlier),'No prior session');previous=earlier[-1]
    need(seq==340 and flags==7 and a[:6]==(63,0,0x3243514e,2,80,3) and a[6]==1 and
         a[7:9]==previous[7:9] and a[17:19]==previous[17:19] and
         a[16]==words(rows[-1][1])[6]+1 and not any(a[9:16]) and not a[19],'Wrong STATUS request')
    wanted=list(a);wanted[2]=0x3252514e;wanted[9:16]=[0,0x27,255,0,0,0,0]
    need(tuple(wanted)==b,'Stale or unqualified STATUS response')
    return dict(wire=seq,operation=3,sequence=b[16],generation=b[6],capabilities=b[10],parked=b[11],
                ready=b[12],drained=b[13],released=b[14],armed=b[15],token=8192,retained=True,received_v2_status=True,reclaim=False)
