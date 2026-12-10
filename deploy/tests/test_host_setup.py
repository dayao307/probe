#!/usr/bin/env python3
"""在临时目录模拟 sysfs；测试不使用 root，也不触及真实内核。"""

import contextlib
import importlib.machinery
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


HOST = importlib.machinery.SourceFileLoader(
    "host_setup", str(Path(__file__).resolve().parents[1] / "scripts/probe-host-setup")
).load_module()


class HugepagesTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.enterContextCompat(patch.object(HOST, "SYSFS", self.root))
        self.output = io.StringIO()
        self.enterContextCompat(contextlib.redirect_stdout(self.output))
        self.pages = HOST.page_dir(1)
        self.pages.mkdir(parents=True)
        self.total = self.pages / "nr_hugepages"
        self.total.write_text("4\n")
        (self.pages / "free_hugepages").write_text("3\n")
        self.backup = self.root / "node1.json"

    def enterContextCompat(self, manager):
        self.addCleanup(manager.__exit__, None, None, None)
        return manager.__enter__()

    def test_dry_run_apply_restore(self):
        HOST.change(1, 6, self.backup, False)
        self.assertEqual(self.total.read_text(), "4\n")
        self.assertFalse(self.backup.exists())
        self.assertIn("仅预演", self.output.getvalue())
        HOST.change(1, 6, self.backup, True)
        self.assertEqual(self.total.read_text(), "6\n")
        HOST.change(1, 6, self.backup, True)
        with self.assertRaises(FileExistsError):
            HOST.change(1, 7, self.backup, True)
        self.assertEqual(self.total.read_text(), "6\n")
        HOST.restore(1, self.backup, False)
        self.assertEqual(self.total.read_text(), "6\n")
        HOST.restore(1, self.backup, True)
        self.assertEqual(self.total.read_text(), "4\n")
        self.assertFalse(self.backup.exists())

    def test_partial_write_restores_original(self):
        with patch.object(HOST, "set_total", side_effect=[5, 4]) as write:
            with self.assertRaisesRegex(ValueError, "已自动恢复"):
                HOST.change(1, 6, self.backup, True)
        self.assertEqual([entry.args for entry in write.call_args_list], [(1, 6), (1, 4)])
        self.assertTrue(self.backup.exists())

    def test_failed_rollback_preserves_backup(self):
        with patch.object(HOST, "set_total", side_effect=[5, OSError("busy")]):
            with self.assertRaisesRegex(ValueError, "自动回退失败"):
                HOST.change(1, 6, self.backup, True)
        self.assertTrue(self.backup.exists())

    def test_refuses_shrink_below_allocated(self):
        with self.assertRaisesRegex(ValueError, "低于已占用"):
            HOST.change(1, 0, self.backup, True)
        self.assertFalse(self.backup.exists())

    def test_refuses_corrupt_backup(self):
        self.backup.write_text('{"node":1,"original":true,"requested":6}')
        with self.assertRaisesRegex(ValueError, "备份无效"):
            HOST.restore(1, self.backup, True)
        self.assertEqual(self.total.read_text(), "4\n")


if __name__ == "__main__":
    unittest.main()
