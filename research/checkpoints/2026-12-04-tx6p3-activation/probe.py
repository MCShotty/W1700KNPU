"""Follow a submitted token through the actual selected r5 owner's STOP and STATUS."""
import json
import runpy
from cohort import HW, c, need

lane=runpy.run_path(str(HW/'packet_lane.py'))


def inspect(s,kernel,identity,txwi,q):
    lane['pending_stop'](s,kernel,identity,txwi,q)
    rv=s.rv;before=bytes(rv.mem_read(c.g.j.STATE,104));slot=bytes(s.u.mem_read(q['desc'],208))
    serial=s.wire.pos;old=s.wire.path;s.wire.path=s.out/'status-wire.json'
    try:rc=s.call('v2-status',s.h.sym['npu_linux_control_exchange'][0],(c.hc.CTRL,3))
    finally:s.wire.path=old
    seq,raw,flags,resp=s.wire.rows[-1];a=c.g.words(bytes.fromhex(raw));b=c.g.words(bytes.fromhex(resp))
    need(rc==0 and serial==339 and s.wire.pos==seq==340 and flags==7 and a[2]==0x3243514e and b[2]==0x3252514e and
         b[5]==3 and b[6]==1 and b[7:9]==a[7:9] and b[9:16]==(0,0x27,255,0,0,0,0) and
         b[16:19]==a[16:19] and bytes(rv.mem_read(c.g.j.STATE,104))==before and
         s.call('after-v2',kernel['idr_find'],(identity,8192))==txwi and slot==bytes(s.u.mem_read(q['desc'],208)),
         'STATUS changed pending ownership or returned an unexpected session')
    (s.out/'current-status.json').write_text(json.dumps(dict(wire=seq,operation=3,sequence=b[16],generation=b[6],
        capabilities=b[10],parked=b[11],ready=b[12],drained=b[13],released=b[14],armed=b[15],token=8192,
        retained=True,received_v2_status=True,reclaim=False))+'\n')


def exercise(s):lane['exercise'](s,after_packet=inspect)
