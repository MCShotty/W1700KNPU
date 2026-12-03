import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / 'research/checkpoints/2026-12-03-openwrt-ft-sync/board_inputs.py'
spec = importlib.util.spec_from_file_location('w1700k_board_inputs', SOURCE)
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)


class BoardInputs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.old = Path(tmp.name) / 'old'
        self.new = Path(tmp.name) / 'new'
        for scope in board.SCOPES:
            directory = self.old / scope
            directory.mkdir(parents=True)
            (directory / 'input').write_bytes(b'fixture')
        target = self.old / 'target/linux/airoha'
        for name in ('dts/an7581-w1700k-ubi.dts', 'an7581/config-6.18', 'image/an7581.mk'):
            path = target / name
            path.parent.mkdir()
            path.touch()
        config = b'CONFIG_TARGET_airoha=y\nCONFIG_TARGET_airoha_an7581=y\nCONFIG_TARGET_airoha_an7581_DEVICE_gemtek_w1700k-ubi=y\n'
        (self.old / '.config').write_bytes(config + board.OLD + b'\n')
        shutil.copytree(self.old, self.new)
        (self.new / '.config').write_bytes(config + board.NEW + b'\n')

    def test_only_release_label(self):
        result = board.compare(self.old, self.new)
        self.assertEqual(set(result['equal_scopes']), set(board.SCOPES))
        self.assertFalse(result['full_image'] or result['hardware'])

    def test_generic_patch_content(self):
        (self.new / 'target/linux/generic/input').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'changed inputs'):
            board.compare(self.old, self.new)

    def test_mode_and_symlink(self):
        p = self.new / 'package/kernel/mt76/input'
        p.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'changed inputs'):
            board.compare(self.old, self.new)
        p.unlink()
        p.symlink_to(self.old / 'package/kernel/mt76/input')
        with self.assertRaisesRegex(ValueError, 'changed inputs'):
            board.compare(self.old, self.new)

    def test_board_selection(self):
        p = self.new / '.config'
        p.write_bytes(p.read_bytes().replace(b'CONFIG_TARGET_airoha=y', b'CONFIG_TARGET_other=y'))
        with self.assertRaisesRegex(ValueError, 'config differs'):
            board.compare(self.old, self.new)
