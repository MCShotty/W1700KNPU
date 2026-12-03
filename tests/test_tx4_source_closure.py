"""The compiler graph and the aggregate download target are not the same selection."""
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parents[1]/'research/checkpoints/2026-12-03-tx4-world'
sys.path.insert(0, str(HERE))
import public_inputs as cache
import source_closure as closure


DB = """# Files
world: old
# files hash-table stats:
# Files
world: /stage/stamp/.tools_compile
/stage/stamp/.tools_compile:
\t@+/scripts/timestamp.pl -n $(tools/stamp-compile) tools || /usr/bin/make --no-print-directory $(tools/flags-compile) tools/compile
tools/compile: tools/fs/compile
tools/download: tools/fs/download
tools/fs/compile: tools/lz4/compile package/lib/host/compile
\t$(call subdir_variant,tools,fs,compile,__default)
tools/fs/download:
\t$(call subdir_variant,tools,fs,download,__default)
tools/lz4/compile:
\t$(call subdir_variant,tools,lz4,compile,__default)
tools/lz4/download:
\t$(call subdir_variant,tools,lz4,download,__default)
package/lib/host/compile:
\t$(call subdir_btype,package,lib,compile,host)
package/lib/host/download:
\t$(call subdir_btype,package,lib,download,host)
tools/unused/compile:
\t$(call subdir_variant,tools,unused,compile,__default)
# files hash-table stats:
"""


class ClosureTests(unittest.TestCase):
    def test_resolves_recursive_stamp_host_and_transitive_source(self):
        rules = closure.database(DB.splitlines())
        compiled, seen, direct, query = closure.selected(rules)
        self.assertEqual(len(compiled), 3)
        self.assertEqual(len(direct), 1)
        self.assertIn('tools/compile', seen)
        self.assertNotIn('old', seen)
        self.assertNotIn('tools/unused/compile', seen)
        self.assertEqual(query, ['package/lib/host/download','tools/fs/download','tools/lz4/download'])

    def test_rejects_incomplete_graph_or_wrong_host_variant(self):
        with self.assertRaisesRegex(ValueError, 'Incomplete'):
            closure.database(DB.splitlines()[:-1])
        bad = DB.replace('subdir_btype,package,lib,download,host','subdir_btype,package,lib,download,target')
        with self.assertRaisesRegex(ValueError, 'matching query'):
            closure.selected(closure.database(bad.splitlines()))

    def test_rejects_unpinned_unsafe_or_conflicting_archives(self):
        row=dict(file='pkg.tgz',method='git',hash='x',mirror_hash='a'*64,vendor_file='')
        self.assertEqual(closure.fingerprints([row,row]), {'pkg.tgz':'a'*64})
        for change in (dict(file='../oops'),dict(mirror_hash='skip'),dict(mirror_hash='b'*64),
                       dict(vendor_file='unverified.tar.gz')):
            with self.assertRaises(ValueError):
                closure.fingerprints([row,dict(row,**change)])
        with self.assertRaisesRegex(ValueError, 'conflicts'):
            cache.combined({'old.tgz':'a'*64},{'old.tgz':'b'*64})
        self.assertEqual(cache.encoded({'a':'b','x':'y'}),cache.encoded({'x':'y','a':'b'}))
