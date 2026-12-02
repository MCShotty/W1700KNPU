import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'research/checkpoints/2026-12-02-current-module-link'))
from refresh_inputs import transformed


def encode(rows):
    return ''.join(json.dumps(row, sort_keys=True, separators=(',',':')) + '\n' for row in rows).encode()


class RefreshInventory(unittest.TestCase):
    def test_preserves_all_other_bytes_and_permissions(self):
        a, b = 'a'*64, 'b'*64
        row = dict(mode=0o644, kind='file', sha256=a, uid=1000, gid=1000)
        with TemporaryDirectory() as td:
            table = Path(td) / 'inputs'
            table.write_bytes(encode([('old', row), ('rest', dict(row, mode=0o755))]))
            actual = transformed(table, {'old':('new',a,b)})
            expected = encode([('new', dict(row,sha256=b)), ('rest',dict(row,mode=0o755))])
            self.assertEqual(actual['sha256'], hashlib.sha256(expected).hexdigest())
            self.assertEqual(actual['entries'], 2)

    def test_missing_duplicate_nonfile_or_wrong_input_cannot_be_transformed(self):
        row = dict(kind='file',sha256='a'*64)
        with TemporaryDirectory() as td:
            table = Path(td) / 'inputs'
            for rows in ([], [('old',row)]*2, [('old',dict(row,kind='link'))], [('old',dict(row,sha256='x'))]):
                table.write_bytes(encode(rows))
                with self.subTest(rows=rows), self.assertRaises(ValueError):
                    transformed(table, {'old':('new','a'*64,'b'*64)})
