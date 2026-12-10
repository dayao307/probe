import importlib.machinery
import importlib.util
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch


def load(name):
    path = Path(__file__).resolve().parents[1] / "scripts" / name
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


db, hook, remove = map(load, ("probe-db-init", "probe-program-hook", "probe-uninstall"))


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)

    def test_db_backup_before_ddl_and_repeated_init(self):
        share = self.root / "share" / "db"
        share.mkdir(parents=True)
        for name in ("clickhouse.sql", "pcap_index.sql", "ip_user.sql"):
            (share / name).write_bytes(b"CREATE TABLE IF NOT EXISTS demo;")
        args = SimpleNamespace(clickhouse_database="probe", clickhouse_config="client.xml",
                               backup_dir=self.root, yes=False)
        with patch.dict(os.environ, {"PROBE_CTL_PG_DSN": "postgresql://localhost/probe"}), \
                patch.object(db.subprocess, "run") as run:
            db.initialize(args, share)
            run.assert_not_called()
            args.yes = True
            run.side_effect = subprocess.CalledProcessError(1, "pg_dump")
            with self.assertRaises(subprocess.CalledProcessError):
                db.initialize(args, share)
            self.assertEqual(run.call_count, 1)
            run.reset_mock(side_effect=True)
            run.return_value.returncode = 0
            for _ in range(2):
                db.initialize(args, share)
            for idx in (0, 4):
                self.assertEqual(run.call_args_list[idx].args[0][0], "pg_dump")
                self.assertIn(b"system.tables", run.call_args_list[idx + 1].kwargs["input"])
                self.assertEqual(run.call_args_list[idx + 2].args[0][-1], "init")
                self.assertIn(b"CREATE DATABASE IF NOT EXISTS", run.call_args_list[idx + 3].kwargs["input"])
            self.assertEqual(len(list(self.root.glob("probe-db-*"))), 3)

    def test_switch_and_restore_rpm_baseline(self):
        artifact = self.root / "upgrade/program/A/revision-x/artifact"
        artifact.parent.mkdir(parents=True)
        artifact.touch(mode=0o700)
        pointer = self.root / "program-current"
        units = {"probe-dp@0.service": "/run/probe/dp0.sock"}
        cli = self.root / "probe-cli"
        process = self.root / "exe"
        with patch.object(hook.subprocess, "run") as host, patch.object(hook, "Path") as path, \
                patch.object(hook, "invocation") as invocation:
            path.side_effect = lambda p: process if p == "/proc/123/exe" else Path(p)
            before = ("before", "123", "active")
            after = ("after", "123", "active")
            invocation.side_effect = [before, before, after, after]
            process.symlink_to(artifact)
            hook.activate(str(artifact), self.root, units, cli)
            self.assertEqual(pointer.readlink(), artifact)
            self.assertEqual(invocation.call_count, 4)
            host.assert_any_call((str(cli), "--socket", "/run/probe/dp0.sock", "status"),
                                 check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 timeout=1)
            host.side_effect = [None, subprocess.CalledProcessError(1, "systemctl restart")]
            invocation.side_effect = [after]
            with self.assertRaises(subprocess.CalledProcessError):
                hook.activate(str(artifact), self.root, units, cli)
            host.side_effect = None
            process.unlink()
            process.symlink_to("/opt/probe/libexec/probe-dp")
            for _ in range(2):
                invocation.side_effect = [before, after, after]
                hook.activate("", self.root, units, cli)
                self.assertFalse(pointer.is_symlink())

    def test_uninstall_does_not_touch_host_if_already_removed(self):
        with patch.object(remove, "run", return_value=SimpleNamespace(stdout="unrelated\n")) as run:
            remove.uninstall(self.root)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(list(self.root.iterdir()), [])

    def test_uninstall_lock_requires_private_directory(self):
        lock = self.root / "lock"
        with patch.object(remove, "LOCK", lock), patch.object(remove, "uninstall") as uninstall:
            def cannot_reenter(backup):
                with self.assertRaises(BlockingIOError):
                    remove.locked_uninstall(backup)

            uninstall.side_effect = cannot_reenter
            remove.locked_uninstall(self.root)
            uninstall.assert_called_once_with(self.root)
            lock.chmod(0o777)
            with self.assertRaises(ValueError):
                remove.locked_uninstall(self.root)
            lock.rmdir()
            lock.symlink_to(self.root)
            with self.assertRaises(OSError):
                remove.locked_uninstall(self.root)
            uninstall.assert_called_once()

    def test_uninstall_restores_services_if_erase_fails(self):
        calls = []

        def run(*args, **kwargs):
            calls.append(args)
            if args[:2] == ("rpm", "-qa"):
                return SimpleNamespace(stdout="probe\nprobe-offline\n")
            if args[:2] == ("systemctl", "list-units"):
                return SimpleNamespace(stdout="probe-dp@0.service loaded active running\n")
            if args[:2] == ("systemctl", "list-unit-files"):
                return SimpleNamespace(stdout="probe-dp@0.service enabled enabled\n")
            if args[0] == "tar":
                Path(args[4]).touch()
            if args == ("rpm", "-e", "probe", "probe-offline"):
                raise subprocess.CalledProcessError(1, args)

        with patch.object(remove, "run", side_effect=run), patch.object(remove.subprocess, "run") as host:
            with self.assertRaises(subprocess.CalledProcessError):
                remove.uninstall(self.root)
            self.assertLess(calls.index(("rpm", "-e", "--test", "probe", "probe-offline")),
                            calls.index(("systemctl", "stop", "probe-dp@0.service")))
            host.assert_any_call(["systemctl", "enable", "probe-dp@0.service"], check=False)
            host.assert_any_call(["systemctl", "start", "probe-dp@0.service"], check=False)
            self.assertEqual(len(list(self.root.glob("probe-uninstall-*/site.tar"))), 1)

    def test_uninstall_disables_inactive_instances_hidden_by_template_listing(self):
        persistent = self.root / "persistent"
        runtime = self.root / "runtime"
        for directory, instance in ((persistent, 0), (runtime, 1)):
            wants = directory / "multi-user.target.wants"
            wants.mkdir(parents=True)
            (wants / f"probe-dp@{instance}.service").symlink_to("/usr/lib/systemd/system/probe-dp@.service")
        def run(*args, **kwargs):
            if args[:2] == ("rpm", "-qa"):
                return SimpleNamespace(stdout="probe\n")
            if args[:2] == ("systemctl", "list-units"):
                return SimpleNamespace(stdout="")
            if args[:2] == ("systemctl", "list-unit-files"):
                return SimpleNamespace(stdout="probe-dp@.service enabled enabled\n")
            if args[0] == "tar":
                Path(args[4]).touch()

        with patch.object(remove, "UNIT_PATHS", (persistent, runtime)), \
                patch.object(remove, "STATE", self.root / "state"), \
                patch.object(remove, "run", side_effect=run) as host:
            remove.uninstall(self.root)
            host.assert_any_call("systemctl", "disable", "probe-dp@0.service")
            host.assert_any_call("systemctl", "disable", "--runtime", "probe-dp@1.service")
            backup = next(self.root.glob("probe-uninstall-*/services.txt"))
            self.assertIn("enabled: probe-dp@0.service\n", backup.read_text())
            self.assertIn("enabled-runtime: probe-dp@1.service\n", backup.read_text())

    def test_uninstall_backs_up_and_restores_custom_target_links(self):
        persistent = self.root / "persistent"
        runtime = self.root / "runtime"
        links = {persistent / "site.target.requires/probe-dp@0.service": "/missing/probe-dp@.service",
                 runtime / "site.target.wants/probe-dp@0.service": "../probe-dp@.service"}
        for link, target in links.items():
            link.parent.mkdir(parents=True)
            link.symlink_to(target)
        original_run = subprocess.run

        def run(*args, **kwargs):
            if args[:2] == ("rpm", "-qa"):
                return SimpleNamespace(stdout="probe\n")
            if args[:2] in (("systemctl", "list-units"), ("systemctl", "list-unit-files")):
                return SimpleNamespace(stdout="")
            if args[0] == "tar":
                return original_run(args, check=True)
            if args[:2] == ("systemctl", "disable"):
                link = next(link for link in links if link.is_relative_to(
                    runtime if "--runtime" in args else persistent))
                link.unlink()
            if args == ("rpm", "-e", "probe"):
                raise subprocess.CalledProcessError(1, args)

        with patch.object(remove, "UNIT_PATHS", (persistent, runtime)), \
                patch.object(remove, "STATE", self.root / "state"), \
                patch.object(remove, "run", side_effect=run), patch.object(remove.subprocess, "run") as host:
            with self.assertRaises(subprocess.CalledProcessError):
                remove.uninstall(self.root)
            host.assert_called_once_with(["systemctl", "daemon-reload"], check=False)
        backup = next(self.root.glob("probe-uninstall-*"))
        with tarfile.open(backup / "site.tar") as archive:
            for link, target in links.items():
                self.assertEqual(str(link.readlink()), target)
                self.assertEqual(archive.getmember(str(link).lstrip("/")).linkname, target)
                self.assertIn(f"link: {link} -> {target}\n", (backup / "services.txt").read_text())


if __name__ == "__main__":
    unittest.main()
