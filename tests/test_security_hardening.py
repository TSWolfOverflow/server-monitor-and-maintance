#!/usr/bin/env python3
"""Negative / malicious / failure-injection tests for SEC-001..008.

Run: python3 -m unittest discover -s tests -v
"""
import hashlib
import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "php_manager", ROOT / "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pm)


def tree_state(root):
    state = {}
    for item in sorted(Path(root).rglob("*")):
        rel = str(item.relative_to(root))
        if item.is_symlink():
            state[rel] = ("link", os.readlink(item))
        elif item.is_file():
            state[rel] = ("file", hashlib.sha256(
                item.read_bytes()).hexdigest())
        elif item.is_dir():
            state[rel] = ("dir",)
    return state


class Fixture:
    def __init__(self, test):
        self.dir = Path(tempfile.mkdtemp(prefix="php-manager-sec-"))
        test.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        root = self.dir
        (root / "etc").mkdir(parents=True)
        (root / "etc/os-release").write_text(
            'ID=ubuntu\nVERSION_ID="24.04"\n')
        site = root / "etc/nginx/sites-available/example.test"
        site.parent.mkdir(parents=True)
        site.write_text("server { server_name example.test; }\n")
        self.root = root
        self.m = pm.Manager(root=str(root), lang="en")

    def make_backup(self):
        backup = pm.Backup(self.m, "manual")
        backup.snapshot(self.root / "etc/nginx/sites-available/example.test")
        return backup.save()

    def manifest(self, backup_id):
        path = self.m.backup_root / backup_id / "manifest.json"
        return path, json.loads(path.read_text())

    def write_manifest(self, path, data):
        path.write_text(json.dumps(data))
        path.chmod(0o600)


class ManifestValidationTest(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture(self)

    def test_backup_id_traversal_rejected(self):
        for bad in ("../../tmp/evil", "..", "x", "20260101T000000-manual-1/../x"):
            with self.assertRaises(pm.ManagerError):
                pm.restore_backup(self.fx.m, bad)

    def test_malicious_manifest_paths_rejected_zero_mutation(self):
        fx = self.fx
        backup_id = fx.make_backup()
        path, data = fx.manifest(backup_id)
        victim = fx.root / "etc/passwd"
        victim.write_text("original\n")
        for evil_path in (str(victim), str(fx.root / "etc/shadow"),
                          str(fx.root / "root/.ssh/authorized_keys"),
                          "/etc/passwd"):
            data["entries"][0]["path"] = evil_path
            fx.write_manifest(path, data)
            before = tree_state(fx.root)
            with self.assertRaises(pm.ManagerError):
                pm.restore_backup(fx.m, backup_id)
            self.assertEqual(tree_state(fx.root), before)
        self.assertEqual(victim.read_text(), "original\n")

    def test_copy_traversal_and_checksum_mismatch_rejected(self):
        fx = self.fx
        backup_id = fx.make_backup()
        path, data = fx.manifest(backup_id)
        site = fx.root / "etc/nginx/sites-available/example.test"
        site.write_text("current\n")
        data["entries"][0]["copy"] = "/etc/shadow"
        fx.write_manifest(path, data)
        with self.assertRaises(pm.ManagerError):
            pm.restore_backup(fx.m, backup_id)
        self.assertEqual(site.read_text(), "current\n")
        data["entries"][0]["copy"] = "files/0"
        data["entries"][0]["sha256"] = "0" * 64
        fx.write_manifest(path, data)
        with self.assertRaises(pm.ManagerError):
            pm.restore_backup(fx.m, backup_id)
        self.assertEqual(site.read_text(), "current\n")

    def test_root_mismatch_and_critical_unit_and_apt_option_rejected(self):
        fx = self.fx
        backup_id = fx.make_backup()
        path, data = fx.manifest(backup_id)
        data["root"] = "/"
        fx.write_manifest(path, data)
        with self.assertRaises(pm.ManagerError):
            pm.restore_backup(fx.m, backup_id)
        data["root"] = str(fx.root)
        data["entries"].append({"kind": "service", "unit": "ssh.service",
                                "active": True, "enabled": True})
        fx.write_manifest(path, data)
        with self.assertRaises(pm.ManagerError):
            pm.restore_backup(fx.m, backup_id)
        data["entries"][-1] = {"kind": "apt_removed", "packages": [
            {"name": "-oProxyCommand=evil", "version": "1"}]}
        fx.write_manifest(path, data)
        with self.assertRaises(pm.ManagerError):
            pm.restore_backup(fx.m, backup_id)

    def test_symlinked_backup_dir_rejected(self):
        fx = self.fx
        backup_id = fx.make_backup()
        real = fx.m.backup_root / backup_id
        moved = fx.root / "moved-backup"
        shutil.move(str(real), str(moved))
        real.symlink_to(moved)
        with self.assertRaises(pm.ManagerError):
            pm.restore_backup(fx.m, backup_id)

    def test_restore_failure_keeps_current_and_reports(self):
        # SEC-003/007/010/017: nginx failure in rollback AND in
        # auto-recovery must not report success or clear the
        # journal; files are back to current, recover retries.
        fx = self.fx
        backup_id = fx.make_backup()
        site = fx.root / "etc/nginx/sites-available/example.test"
        site.write_text("current\n")
        with mock.patch.object(
                fx.m, "nginx_test_and_reload",
                side_effect=pm.ManagerError("nginx broken")):
            with self.assertRaises(pm.ManagerError) as ctx:
                pm.restore_backup(fx.m, backup_id)
        self.assertIn("journal", str(ctx.exception))
        self.assertEqual(site.read_text(), "current\n")
        self.assertTrue(fx.m.journal_path.exists())
        # Operator fixes nginx; recover verifies and clears.
        pm.recover_transaction(fx.m)
        self.assertEqual(site.read_text(), "current\n")
        self.assertFalse(fx.m.journal_path.exists())


class DryRunInvarianceTest(unittest.TestCase):
    def test_dry_run_mutates_nothing(self):
        fx = Fixture(self)
        backup_id = fx.make_backup()
        m = pm.Manager(root=str(fx.root), lang="en", dry_run=True)
        before = tree_state(fx.root)
        pm.restore_backup(m, backup_id)
        backup = pm.Backup(m, "manual")
        backup.snapshot(fx.root / "etc/nginx/sites-available/example.test")
        backup.save()
        m.write_system_file(fx.root / "etc/nginx/new.conf", "x")
        m.remove_system_path(fx.root / "etc/nginx/sites-available/example.test")
        m.service("restart", "nginx.service")
        m.log("test", "x")
        m.acquire_lock()
        self.assertEqual(tree_state(fx.root), before)
        mutating = [c for c in m.commands_run if pm._is_mutating_command(c)]
        self.assertEqual(mutating, [])


class StageSecurityTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="stage-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.stage = self.dir / "stage"
        (self.stage / "bin").mkdir(parents=True)
        (self.stage / "bin/php").write_text("#!/bin/sh\n")
        (self.stage / "bin/php").chmod(0o755)

    def test_secure_copy_clean_tree(self):
        dest = self.dir / "dest"
        pm.secure_copy_tree(self.stage, dest, Path("/opt/php-1.2.3"))
        self.assertTrue((dest / "bin/php").exists())

    def test_escaping_symlink_rejected(self):
        (self.stage / "evil").symlink_to("/etc/passwd")
        self.assertTrue(pm.scan_stage(self.stage, Path("/opt/php-1.2.3")))
        with self.assertRaises(pm.ManagerError):
            pm.secure_copy_tree(self.stage, self.dir / "dest",
                                Path("/opt/php-1.2.3"))

    def test_hardlink_and_setuid_and_special_rejected(self):
        os.link(self.stage / "bin/php", self.stage / "bin/php2")
        self.assertTrue(any("hardlink" in p for p in
                            pm.scan_stage(self.stage, Path("/opt/php-1.2.3"))))
        (self.stage / "bin/php2").unlink()
        (self.stage / "bin/php").chmod(0o4755)
        self.assertTrue(any("setuid" in p for p in
                            pm.scan_stage(self.stage, Path("/opt/php-1.2.3"))))
        (self.stage / "bin/php").chmod(0o755)
        os.mkfifo(self.stage / "fifo")
        self.assertTrue(any("special" in p for p in
                            pm.scan_stage(self.stage, Path("/opt/php-1.2.3"))))
        with self.assertRaises(pm.ManagerError):
            pm.secure_copy_tree(self.stage, self.dir / "dest",
                                Path("/opt/php-1.2.3"))


class AptPinTest(unittest.TestCase):
    def test_target_package_scope(self):
        self.assertTrue(pm._apt_target_package("php8.3-fpm", "8.3"))
        self.assertTrue(pm._apt_target_package("libapache2-mod-php8.3", "8.3"))
        self.assertFalse(pm._apt_target_package("php8.4-fpm", "8.3"))
        self.assertFalse(pm._apt_target_package("php-common", "8.3"))
        self.assertFalse(pm._apt_target_package("nginx", "8.3"))

    def test_simulation_outside_set_blocked(self):
        fx = Fixture(self)
        m = fx.m
        m.sandbox = False
        packages = [{"name": "php8.3-cli", "version": "8.3.6-1"}]
        with mock.patch.object(
                m, "capture",
                return_value="Remv php8.3-cli [8.3.6-1]\nRemv nginx [1.24]\n"):
            with self.assertRaises(pm.ManagerError):
                pm.simulate_apt_remove(m, packages, "8.3")


class DiskSpaceTest(unittest.TestCase):
    def test_require_space_fails_closed(self):
        with mock.patch.object(
                pm.shutil, "disk_usage",
                return_value=mock.Mock(free=1024)):
            with self.assertRaises(pm.ManagerError):
                pm.require_space("/tmp", 10 * 1024 ** 3, "test")


class InputValidationTest(unittest.TestCase):
    def test_version_and_pool_traversal_rejected(self):
        fx = Fixture(self)
        with self.assertRaises(pm.ManagerError):
            fx.m.prefix("../../etc")
        with self.assertRaises(pm.ManagerError):
            fx.m.socket_path("8.5.1", "../x")
        with self.assertRaises(pm.ManagerError):
            pm.create_site(fx.m, "..", "/var/www/x", 8080, "8.5.1")
        with self.assertRaises(pm.ManagerError):
            pm.create_site(fx.m, "ok.test", "/var/www/x;rm", 8080, "8.5.1")
        with self.assertRaises(pm.ManagerError):
            pm.switch_worker(fx.m, "/etc/passwd", "8.5.1")

    def test_planted_marker_not_verified(self):
        fx = Fixture(self)
        prefix = fx.root / "opt/php-9.9.9"
        (prefix / "bin").mkdir(parents=True)
        binary = prefix / "bin/php"
        binary.write_text("#!/bin/sh\necho pwned\n")
        binary.chmod(0o777)
        (prefix / ".php-manager.json").write_text(
            json.dumps({"version": "9.9.9"}))
        rows = [r for r in fx.m.installed() if r["version"] == "9.9.9"]
        self.assertTrue(rows and not rows[0]["verified"])


if __name__ == "__main__":
    unittest.main()
