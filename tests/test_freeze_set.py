from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vulnfixloop.freeze_set import tree_hash


class FreezeSetTest(unittest.TestCase):
    def test_tree_hash_is_stable_and_content_sensitive(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "a.txt").write_text("one", encoding="utf-8")
            sub = root / "sub"
            sub.mkdir()
            (sub / "b.txt").write_text("two", encoding="utf-8")
            first = tree_hash(root)
            self.assertEqual(first, tree_hash(root))
            (sub / "b.txt").write_text("three", encoding="utf-8")
            self.assertNotEqual(first, tree_hash(root))

    def test_tree_hash_changes_on_rename(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "a.txt").write_text("same", encoding="utf-8")
            before = tree_hash(root)
            (root / "a.txt").rename(root / "b.txt")
            self.assertNotEqual(before, tree_hash(root))


if __name__ == "__main__":
    unittest.main()
