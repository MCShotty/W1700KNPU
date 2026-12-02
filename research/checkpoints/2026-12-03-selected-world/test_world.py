import hashlib
import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from source_cache import catalog, transfer
from world_build import BUDGET, bootstrap_only, disk_ok
from world_inputs import CONFIG, GOALS, LOCK, instrument


class CacheTests(unittest.TestCase):
    def roster(self):
        return dict(source_lock_sha256=LOCK,board_config_sha256=CONFIG,goals=GOALS,rows=[
            dict(file=f'public-{i}.gz',hash='a'*64,mirror_hash='x',method='default',vendor_file='',goal=GOALS[i%4])
            for i in range(123)])

    def test_expected_and_identical_duplicate(self):
        doc=self.roster();doc['rows'].append(doc['rows'][0].copy());self.assertEqual(len(catalog(doc)),123)

    def test_reject_conflicting_duplicate(self):
        doc=self.roster();doc['rows'].append(doc['rows'][0]|{'hash':'b'*64})
        with self.assertRaises(ValueError):catalog(doc)

    def test_reject_unknown_and_unbound_downloads(self):
        for drift in ({'file':'../file'},{'file':'/root/x'},{'vendor_file':'unbound'},{'method':'other'},
                      {'method':'git','mirror_hash':'skip'},{'hash':'x'}):
            with self.subTest(drift=drift):
                doc=self.roster();doc['rows'][0].update(drift)
                with self.assertRaises(ValueError):catalog(doc)

    def test_github_and_git_use_mirror_hash(self):
        for method in ('git','github_archive'):
            doc=self.roster();doc['rows'][0].update(method=method,hash='x',mirror_hash='b'*64)
            self.assertEqual(catalog(doc)['public-0.gz'],'b'*64)

    def test_atomic_publish_and_bad_inputs(self):
        with TemporaryDirectory() as temp:
            parent=Path(temp);cache=parent/'cache';cache.mkdir();data=b'public archive';pin=hashlib.sha256(data).hexdigest()
            for h,lim in [('0'*64,100),(pin,2)]:
                with self.assertRaises(ValueError):transfer(io.BytesIO(data),cache,'p.xz',h,lim)
                self.assertFalse(any(cache.iterdir()));self.assertEqual(list(parent.iterdir()),[cache])
            self.assertEqual(transfer(io.BytesIO(data),cache,'p.xz',pin,100),len(data))
            self.assertEqual((cache/'p.xz').read_bytes(),data);self.assertEqual((cache/'p.xz').stat().st_mode&0o777,0o444)
            with self.assertRaises(ValueError):transfer(io.BytesIO(data),cache,'p.xz',pin,100)
            (cache/'broken').symlink_to('absent')
            with self.assertRaises(ValueError):transfer(io.BytesIO(data),cache,'broken',pin,100)


class Limits(unittest.TestCase):
    def test_only_native_unconfigured_toolchain_skeleton_is_allowed(self):
        with TemporaryDirectory() as temp:
            stage=Path(temp);tc=stage/'toolchain-aarch64_cortex-a53_gcc-14.4.0_musl'
            for rel in ('lib','stamp','usr/include','usr/lib'):(tc/rel).mkdir(parents=True)
            for rel in ('lib32','lib64'):(tc/rel).symlink_to('lib')
            f=tc/'info.mk';f.write_text('TARGET_CROSS=\nGCC_VERSION=unknown\nLIBC_TYPE=unknown\nLIBC_URL=unknown\nLIBC_VERSION=unknown\nLIBC_SO_VERSION=unknown\n')
            bootstrap_only(stage)
            stale=tc/'lib/libc.so';stale.touch()
            with self.assertRaises(ValueError):bootstrap_only(stage)
            stale.unlink();f.write_text('GCC_VERSION=old\n')
            with self.assertRaises(ValueError):bootstrap_only(stage)
    def test_volume_and_growth_are_independent(self):
        g=1<<30;first={'scratch_free':60*g,'guest_disk_free':100*g};now={'scratch_free':50*g,'source_free':13*g}
        self.assertTrue(disk_ok(first,now,95*g))
        for snapshot,guest in [(now|{'scratch_free':16*g},95*g),(now|{'source_free':12*g+(128<<20)},95*g),
                               (now,16*g),(now,first['guest_disk_free']-BUDGET-1),(now|{'scratch_free':60*g-BUDGET-1},95*g)]:
            self.assertFalse(disk_ok(first,snapshot,guest))

    def test_unknown_make_rule_refused(self):
        with TemporaryDirectory() as temp:
            root=Path(temp);(root/'include').mkdir();(root/'include/download.mk').write_text('download: all\n')
            with self.assertRaises(ValueError):instrument(root)


if __name__=='__main__':unittest.main()
