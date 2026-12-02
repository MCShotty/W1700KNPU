import hashlib
from pathlib import Path
import sys
import unittest
from unittest import mock

CP = Path(__file__).resolve().parents[1] / 'research/checkpoints/2026-12-02-upstream-band-bypass'
with mock.patch.object(sys, 'path', [str(CP), *sys.path]):
    import link_radio
from npu_replay_proof import QualificationError


class KernelEquivalenceTests(unittest.TestCase):
    old = '.prepared_' + '1' * 32
    new = '.prepared_' + '2' * 32
    row = dict(kind='file', uid=1000, gid=1000, mode=0o644, sha256=hashlib.sha256(b'').hexdigest())

    def test_empty_stamp_renamed(self):
        link_radio.equivalent_kernel({self.old: [self.row, None], self.new: [None, self.row.copy()]})

    def test_no_kernel_payload_or_metadata_change_is_allowed(self):
        for new_name in ('.config', '.prepared_bad', 'drivers/' + self.new):
            with self.subTest(new_name=new_name), self.assertRaises(QualificationError):
                link_radio.equivalent_kernel({self.old:[self.row,None],new_name:[None,self.row]})
        for edits in (dict(uid=0),dict(mode=0o664),dict(kind='link'),dict(sha256='a'*64)):
            with self.subTest(edits=edits), self.assertRaises(QualificationError):
                link_radio.equivalent_kernel({self.old:[self.row,None],self.new:[None,dict(self.row,**edits)]})
        for change in ({self.old:[self.row,None]}, {self.old:[self.row,None],self.new:[self.row,None]},
                       {self.old:[self.row,None],self.new:[self.row,self.row]},
                       {self.old:[self.row,None],self.new:[None,self.row],'drivers/net.c':[None,self.row]}):
            with self.subTest(paths=list(change)), self.assertRaises(QualificationError):
                link_radio.equivalent_kernel(change)
        nonempty = dict(self.row, sha256='b'*64)
        with self.assertRaises(QualificationError):
            link_radio.equivalent_kernel({self.old:[nonempty,None],self.new:[None,nonempty]})


if __name__ == '__main__':
    unittest.main()
