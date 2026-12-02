import os
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
import unittest

from hostapd_support import small_lock


class SmallLock(unittest.TestCase):
    def test_contention_and_reuse(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            with small_lock(root):
                with self.assertRaises(BlockingIOError):
                    with small_lock(root):self.fail('Two packagers admitted')
            with small_lock(root):pass

    def test_link_rejected(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp);target=root/'target';target.touch(mode=0o600)
            os.link(target,root/'small-packages.lock')
            with self.assertRaises(ValueError):
                with small_lock(root):self.fail('Aliased lock accepted')

    def test_native_phase_permissions_and_lock_survive_exec(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp);work=root/'sample';work.mkdir()
            verifier=root/'readback.py'
            verifier.write_text('import os, sys\nfrom pathlib import Path\n'
                                'assert os.fstat(int(sys.argv[-1])).st_ino == '
                                '(Path(__file__).parent/"small-packages.lock").stat().st_ino\n')
            with small_lock(root) as fd:
                subprocess.run(['/bin/sh',Path(__file__).with_name('abi_phase.sh'),verifier,work,'pin',str(fd),
                                '/bin/sh','-c','mkdir "$1/headers" && touch "$1/headers/marker"','sh',work],
                               umask=0o002,pass_fds=(fd,),check=True)
            self.assertEqual(stat.S_IMODE((work/'headers').stat().st_mode),0o755)
            self.assertEqual(stat.S_IMODE((work/'headers/marker').stat().st_mode),0o644)
