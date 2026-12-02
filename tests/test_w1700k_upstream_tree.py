"""An official sync must preserve upstream bytes, modes and deletions."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'research/checkpoints/2026-12-02-upstream-dma-heaps'))
from verify_upstream import changed, upstream_files


class OfficialTreeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tree = Path(self.temp.name)
        self.git('init', '-q')
        self.old = self.tree / 'old'
        self.new = self.tree / 'new'
        self.old.write_bytes(b'old\n')
        self.before = self.commit()
        self.old.unlink()
        self.new.write_bytes(b'new\n')
        self.new.chmod(0o755)
        self.after = self.commit()
        self.names = changed(self.tree, self.before, self.after)

    def git(self, *args):
        return subprocess.check_output(['git', '-C', self.tree, '-c', 'user.name=Test',
                                        '-c', 'user.email=test@example.invalid', '-c', 'commit.gpgsign=false', *args])

    def commit(self):
        self.git('add', '-A')
        self.git('commit', '-qm', 'fixture')
        return self.git('rev-parse', 'HEAD').decode().strip()

    def check(self):
        return upstream_files(self.tree, self.tree, self.after, self.names)

    def test_added_and_removed_paths(self):
        self.assertEqual(self.check(), {'paths': 2, 'present': 1, 'deleted': 1})

    def test_wrong_bytes_and_mode(self):
        self.new.write_bytes(b'BAD\n')
        with self.assertRaisesRegex(ValueError, 'contents or mode'):
            self.check()
        self.new.write_bytes(b'new\n')
        self.new.chmod(0o644)
        with self.assertRaisesRegex(ValueError, 'contents or mode'):
            self.check()

    def test_dangling_symlink_is_not_a_deletion(self):
        self.old.symlink_to('missing')
        with self.assertRaisesRegex(ValueError, 'deletion'):
            self.check()

    def test_reversed_history_is_not_an_upgrade(self):
        with self.assertRaisesRegex(ValueError, 'ancestry'):
            changed(self.tree, self.after, self.before)


if __name__ == '__main__':
    unittest.main()
