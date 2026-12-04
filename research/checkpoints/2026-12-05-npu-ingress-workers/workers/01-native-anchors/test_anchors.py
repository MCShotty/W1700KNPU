"""Build and inspect scratch ELFs, never execute them."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from verify_anchors import CheckError, SPANS, verify_linked, verify_object


ROOT = Path(__file__).resolve().parent


def run(args, check=True):
    args = [os.fspath(arg) for arg in args]
    result = subprocess.run(args, capture_output=True, text=True)
    if check and result.returncode:
        raise RuntimeError(f"{args!r}\n{result.stdout}{result.stderr}")
    return result


class AnchorsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="anchor-test-")
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)
        cls.prefix = os.environ.get("CROSS_COMPILE") or "riscv64-unknown-elf-"
        cls.obj = cls.work / "anchors.o"
        run([cls.prefix + "as", "-march=rv32imac", "-mabi=ilp32", "-mno-relax",
             "-o", cls.obj, ROOT / "anchors.S"])

    @classmethod
    def link(cls, script, output, check=True):
        return run([cls.prefix + "ld", "-m", "elf32lriscv", "--no-relax", "-n",
                    "-T", script, "-o", output, cls.obj], check=check)

    def test_normal_build(self):
        elf = self.work / "anchors.elf"
        self.link(ROOT / "anchors.ld", elf)
        verify_object(self.obj)
        verify_linked(elf)

    def test_reject_misplacement(self):
        normal = (ROOT / "anchors.ld").read_text(encoding="ascii")
        for tag, vma, _ in SPANS:
            with self.subTest(anchor=tag):
                before = f".anchor.{tag} {vma:#x} :"
                self.assertEqual(normal.count(before), 1)
                moved = normal.replace(before, f".anchor.{tag} {vma+2:#x} :")
                script = self.work / f"moved-{tag}.ld"
                output = self.work / f"moved-{tag}.elf"
                script.write_text(moved, encoding="ascii")
                rejected = self.link(script, output, check=False)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn(f"{tag}: wrong VMA", rejected.stderr)

                # Isolated negative fixture: link the same object with real
                # relocations at +2, removing ASSERTs only in the temp script.
                unchecked = "\n".join(line for line in moved.splitlines()
                                      if not line.lstrip().startswith("ASSERT("))
                script.write_text(unchecked + "\n", encoding="ascii")
                self.link(script, output)
                with self.assertRaisesRegex(CheckError, rf"\.anchor\.{tag}: VMA {vma+2:#010x}"):
                    verify_linked(output)


if __name__ == "__main__":
    unittest.main()
