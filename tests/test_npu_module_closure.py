from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import npu_module_closure as closure

MAGIC = '6.18.64 SMP mod_unload aarch64'


def row(name, dependencies=(), imports=(), exports=(), namespaces=()):
    return dict(name=name, depends=set(dependencies), imports=set(imports), exports=set(exports),
                namespaces=set(namespaces), vermagic=MAGIC, sha256=name, bytes=100)


class ModuleClosure(unittest.TestCase):
    def setUp(self):
        self.rows = {'radio': row('radio', ['nf_flow'], ['module_api', 'core_api']),
                     'nf_flow': row('nf_flow', ['nf_tables'], ['tables_api'], ['module_api']),
                     'nf_tables': row('nf_tables', [], ['core_api'], ['tables_api'], ['RADIO'])}
        self.owners = {'module_api':('nf_flow',''), 'tables_api':('nf_tables',''),
                       'core_api':('vmlinux','')}
        self.core = {'core_api'}

    def run_graph(self):
        def load(n):
            if n not in self.rows:
                raise ValueError('missing actual module')
            return self.rows[n]
        return closure.resolve(['radio'], self.owners, self.core, load, MAGIC)

    def test_includes_indirect_actual_providers_before_their_users(self):
        graph = self.run_graph()
        self.assertEqual(graph['load_order'], ['nf_tables', 'nf_flow', 'radio'])
        self.assertEqual(graph['modules']['radio']['imported_from'], {'nf_flow':1, 'vmlinux':1})

    def test_rejects_missing_module_and_table_only_exports(self):
        del self.rows['nf_tables']
        with self.assertRaisesRegex(ValueError, 'missing actual'):
            self.run_graph()
        self.rows['nf_tables'] = row('nf_tables')
        with self.assertRaisesRegex(ValueError, 'does not actually export'):
            self.run_graph()

    def test_rejects_missing_actual_kernel_symbol(self):
        self.core.clear()
        with self.assertRaisesRegex(ValueError, 'vmlinux does not actually export'):
            self.run_graph()

    def test_rejects_forged_dependency_wrong_magic_and_shadowed_owner(self):
        for mutate in ('name','missing-dep','extra-dep','vermagic','owner','unknown'):
            with self.subTest(mutate=mutate):
                self.setUp()
                r = self.rows['radio']
                if mutate == 'name': r['name'] = 'other'
                elif mutate == 'missing-dep': r['depends'].clear()
                elif mutate == 'extra-dep': r['depends'].add('unused')
                elif mutate == 'vermagic': r['vermagic'] = '6.18.52'
                elif mutate == 'owner': self.owners['module_api'] = ('nf_tables','')
                else: del self.owners['core_api']
                with self.assertRaises(ValueError):
                    self.run_graph()

    def test_namespaced_export_requires_an_import(self):
        self.owners['module_api'] = ('nf_flow','RADIO')
        with self.assertRaisesRegex(ValueError, 'namespace'):
            self.run_graph()
        self.rows['radio']['namespaces'].add('RADIO')
        self.run_graph()

    def test_rejects_cycle(self):
        self.rows['radio']['exports'].add('reverse')
        self.rows['nf_tables']['imports'].add('reverse')
        self.rows['nf_tables']['depends'].add('radio')
        self.owners['reverse'] = ('radio','')
        with self.assertRaisesRegex(ValueError, 'Cyclic'):
            self.run_graph()

    def test_rejects_module_path_aliases_and_duplicate_normalized_names(self):
        with TemporaryDirectory() as td:
            root = Path(td)
            order = root / 'modules.order'
            for text in ('one/foo-bar.o\ntwo/foo_bar.o\n', '../escape.o\n', '/absolute.o\n',
                         'two//name.o\n', 'one.a\n'):
                order.write_text(text)
                with self.subTest(text=text), self.assertRaises(ValueError):
                    closure.module_index([('kernel',root)])
            order.write_text('one/foo-bar.o\n')
            self.assertEqual(closure.module_index([('kernel',root)])['foo_bar'], ('kernel',root,'one/foo-bar.ko'))

    def test_refuses_duplicate_symvers_owner(self):
        with TemporaryDirectory() as td:
            t = Path(td) / 'Module.symvers'
            line = '0x00000000\tfoo\ta/foo-bar\tEXPORT_SYMBOL_GPL\tNS\n'
            t.write_text(line)
            self.assertEqual(closure.read_symvers([t]), {'foo':('foo_bar','NS')})
            t.write_text(line + line.replace('a/foo-bar', 'vmlinux'))
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                closure.read_symvers([t])
