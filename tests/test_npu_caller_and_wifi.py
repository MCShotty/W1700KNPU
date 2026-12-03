from copy import deepcopy
from pathlib import Path
import hashlib
import sys
import unittest
from unittest import mock

CHECKPOINTS = Path(__file__).resolve().parents[1] / 'research/checkpoints'
# The carrier checks can have already imported refresh_inputs with a temporary search path.
with mock.patch.object(sys, 'path', [str(CHECKPOINTS / '2026-12-02-current-module-link'),
                                     str(CHECKPOINTS / '2026-12-02-npu-module-build'), *sys.path]):
    import caller_trace as c
    import wifi_package as wifi


class CallerOrder(unittest.TestCase):
    def test_publication_interleaves_with_backing(self):
        ext=[dict(role=0,index=0),dict(role=0,index=1),dict(role=1,index=0),dict(role=1,index=1),
             dict(role=2,index=0),dict(role=5,index=0)]
        self.assertEqual(list(c.ordering(ext)),[(1,0),(2,0),(2,1),(2,2),(3,0),(2,3),(3,1),
                                                (2,4),(2,5),(3,128),(4,0)])

    def test_framing_refuses_truncation_bad_length_and_trailing_bytes(self):
        h=c.HEADER.pack(c.MAGIC,23,2,0,0,30356)
        payload=bytes(256+30356)
        self.assertEqual(len(list(c.frames(h+payload))),1)
        for raw in (h+payload[:-1],h+payload+b'!',bytes(c.HEADER.size)+payload,
                    c.HEADER.pack(c.MAGIC,23,2,0,1,30356)+payload+b'A'):
            with self.assertRaises(ValueError):
                list(c.frames(raw))


class WifiArchive(unittest.TestCase):
    def setUp(self):
        self.pin=hashlib.sha256(b'wifi').hexdigest()
        self.roster={'sbin/wifi':dict(mode=0o755,sha256=self.pin)}
        d=lambda:dict(mode=0o755,user='root',group='root')
        f=lambda:dict(mode=0o644,user='root',group='root')
        self.doc={'info':dict(name='wifi-scripts',arch='noarch',depends=['netifd','ucode-mod-nl80211']),
                  'paths':[{'acl':d()},*({'name':n,'acl':d()} for n in ('lib','lib/apk')),
                           {'name':'lib/apk/packages','acl':d(),'files':[{'name':'wifi-scripts.list','acl':f()}]},
                           {'name':'sbin','acl':d(),'files':[{'name':'wifi','acl':d(),'hash':self.pin}]}]}

    def test_native_modes_include_executable_scripts(self):
        self.assertEqual(wifi.contents(self.doc,self.roster),[])
        bad=deepcopy(self.doc)
        bad['paths'][-1]['files'][0]['acl']['mode']=0o775
        self.assertEqual(wifi.contents(bad,self.roster),['sbin/wifi'])
        bad['paths'][-1]['acl']['user']='nobody'
        self.assertEqual(wifi.contents(bad,self.roster),['sbin','sbin/wifi'])

    def test_missing_duplicate_unknown_or_changed_payload_refused(self):
        for kind in ('missing','duplicate','new','bytes','link'):
            doc=deepcopy(self.doc);last=doc['paths'][-1];f=last['files'][0]
            if kind=='missing': last['files']=[]
            if kind=='duplicate': last['files'].append(deepcopy(f))
            if kind=='new': f['name']='unexpected'
            if kind=='bytes': f['hash']='b'*64
            if kind=='link': f['target']='00a0'
            with self.subTest(kind=kind),self.assertRaises(ValueError):
                wifi.contents(doc,self.roster)
