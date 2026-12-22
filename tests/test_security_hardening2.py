#!/usr/bin/env python3
"""SEC-009..014 tests: metadata, rollback recovery, transaction scope,
PECL supply chain, per-device space, partial writes.

Run: python3 -m unittest discover -s tests -v
"""
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "php_manager", ROOT / "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pm)


class Fixture:
    def __init__(self, test):
        self.dir = Path(tempfile.mkdtemp(prefix="php-manager-sec2-"))
        test.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        root = self.dir
        (root / "etc").mkdir(parents=True)
        (root / "etc/os-release").write_text(
            'ID=ubuntu\nVERSION_ID="24.04"\n')
        self.root = root
        self.m = pm.Manager(root=str(root), lang="en")
        self.site = root / "etc/nginx/sites-available/example.test"
        self.site.parent.mkdir(parents=True)
        self.site.write_text("original\n")

    def backup_site(self):
        backup = pm.Backup(self.m, "manual")
        backup.snapshot(self.site)
        return backup.save()

    def manifest(self, backup_id):
        path = self.m.backup_root / backup_id / "manifest.json"
        return path, json.loads(path.read_text())

    def resign(self, path, data):
        data["integrity"] = pm.manifest_integrity(self.m, data)
        path.write_text(json.dumps(data))
        path.chmod(0o600)


class MetadataTest(unittest.TestCase):
    def test_tree_metadata_round_trip(self):
        fx = Fixture(self)
        tree = fx.root / "var/www/app"
        (tree / "sub").mkdir(parents=True)
        (tree / "sub/file.php").write_text("<?php echo 1;\n")
        (tree / "link").symlink_to("sub/file.php")
        os.chmod(tree, 0o750)
        os.chmod(tree / "sub", 0o711)
        os.chmod(tree / "sub/file.php", 0o640)
        if os.geteuid() == 0:
            os.chown(tree / "sub/file.php", 33, 33)   # www-data
            os.chown(tree / "sub", 34, 34)            # backup
            os.chown(tree, 33, 34)
        stamp = 1700000000_123456789
        os.utime(tree / "sub/file.php", ns=(stamp, stamp))
        try:
            os.setxattr(tree / "sub/file.php", "user.php-manager-test",
                        b"acl-marker")
            xattr_ok = True
        except OSError:
            xattr_ok = False
        backup = pm.Backup(fx.m, "manual")
        backup.snapshot(tree)
        backup_id = backup.save()
        # Mutate everything, then roll back.
        shutil.rmtree(tree)
        tree.mkdir(parents=True)
        (tree / "junk").write_text("junk")
        pm.restore_backup(fx.m, backup_id)
        self.assertFalse((tree / "junk").exists())
        self.assertEqual((tree / "sub/file.php").read_text(),
                         "<?php echo 1;\n")
        self.assertEqual(os.readlink(tree / "link"), "sub/file.php")
        self.assertEqual(oct(tree.stat().st_mode & 0o777), "0o750")
        self.assertEqual(oct((tree / "sub").stat().st_mode & 0o777),
                         "0o711")
        info = (tree / "sub/file.php").stat()
        self.assertEqual(oct(info.st_mode & 0o777), "0o640")
        self.assertEqual(info.st_mtime_ns, stamp)
        if os.geteuid() == 0:
            self.assertEqual((info.st_uid, info.st_gid), (33, 33))
            sub = (tree / "sub").stat()
            self.assertEqual((sub.st_uid, sub.st_gid), (34, 34))
            top = tree.stat()
            self.assertEqual((top.st_uid, top.st_gid), (33, 34))
        if xattr_ok:
            self.assertEqual(
                os.getxattr(tree / "sub/file.php",
                            "user.php-manager-test"), b"acl-marker")


class RollbackRecoveryTest(unittest.TestCase):
    def test_failure_injection_recovers_pre_rollback_state(self):
        for point in ("after_stage", "after_swap"):
            fx = Fixture(self)
            backup_id = fx.backup_site()
            fx.site.write_text("current\n")
            with self.assertRaises(pm.ManagerError):
                pm.restore_backup(fx.m, backup_id,
                                  _inject_failure=point)
            self.assertEqual(fx.site.read_text(), "current\n", point)
            self.assertFalse(fx.m.journal_path.exists(), point)

    def test_kill_journal_recovery(self):
        fx = Fixture(self)
        backup_id = fx.backup_site()          # original
        fx.site.write_text("current\n")
        pre = pm.Backup(fx.m, "pre-rollback")
        pre.snapshot(fx.site)
        pre_id = pre.save()
        # Simulate a process killed after the swap: file already holds
        # the rolled-back content, journal left behind.
        fx.site.write_text("original\n")
        import uuid
        from datetime import datetime, timezone
        fx.m.write_journal({
            "schema": 1, "kind": "rollback-journal",
            "transaction_id": uuid.uuid4().hex,
            "recovery_transaction_id": None,
            "backup_id": backup_id, "pre_rollback_id": pre_id,
            "host_id": pm.host_identity(fx.m), "phase": "swapped",
            "pid": 999999,
            "created_at": datetime.now(timezone.utc).isoformat()})
        with self.assertRaises(pm.ManagerError):
            fx.m.preflight_mutating()
        pm.recover_transaction(fx.m)
        self.assertEqual(fx.site.read_text(), "current\n")
        self.assertFalse(fx.m.journal_path.exists())


class TransactionScopeTest(unittest.TestCase):
    def test_tampered_manifest_integrity_rejected(self):
        fx = Fixture(self)
        backup_id = fx.backup_site()
        path, data = fx.manifest(backup_id)
        data["entries"][0]["mode"] = "0o777"
        path.write_text(json.dumps(data))
        path.chmod(0o600)
        with self.assertRaises(pm.ManagerError):
            pm.restore_backup(fx.m, backup_id)

    def test_host_operation_resource_duplicate_rejected(self):
        fx = Fixture(self)
        backup_id = fx.backup_site()
        path, data = fx.manifest(backup_id)
        for mutate in (
                lambda d: d.update(host_id="0" * 64),
                lambda d: d.update(operation="retire"),
                lambda d: d["entries"][0].update(resource="website"),
                lambda d: d["entries"].append(dict(d["entries"][0]))):
            import copy
            forged = copy.deepcopy(data)
            mutate(forged)
            fx.resign(path, forged)
            with self.assertRaises(pm.ManagerError):
                pm.restore_backup(fx.m, backup_id)

    def test_legacy_schema_needs_opt_in(self):
        fx = Fixture(self)
        backup_id = fx.backup_site()
        path, data = fx.manifest(backup_id)
        data["schema"] = 2
        for key in ("operation", "transaction_id", "host_id",
                    "integrity"):
            data.pop(key, None)
        path.write_text(json.dumps(data))
        path.chmod(0o600)
        fx.site.write_text("current\n")
        with self.assertRaises(pm.ManagerError):
            pm.restore_backup(fx.m, backup_id)
        pm.restore_backup(fx.m, backup_id, allow_legacy=True)
        self.assertEqual(fx.site.read_text(), "original\n")


class SpaceAggregationTest(unittest.TestCase):
    def test_same_device_needs_are_summed(self):
        # Each need fits alone; together they do not (SEC-013).
        free = 360 * 1024 * 1024  # 256 MiB reserve policy
        with mock.patch.object(pm.shutil, "disk_usage",
                               return_value=mock.Mock(free=free)):
            pm.require_space_many([("/tmp", 40 * 1024 * 1024, "a")])
            with self.assertRaises(pm.ManagerError):
                pm.require_space_many([
                    ("/tmp", 40 * 1024 * 1024, "build"),
                    ("/tmp", 40 * 1024 * 1024, "stage"),
                    ("/tmp", 40 * 1024 * 1024, "backup")])


class PartialWriteTest(unittest.TestCase):
    def test_copy_stream_handles_partial_writes(self):
        fx = Fixture(self)
        source = fx.root / "src.bin"
        payload = os.urandom(300000)
        source.write_bytes(payload)
        dest = fx.root / "dst.bin"
        real_write = os.write

        def half_write(fd, data):
            return real_write(fd, bytes(data[:max(1, len(data) // 2)]))

        with mock.patch.object(pm.os, "write", half_write):
            size, digest = pm.copy_stream_verified(source, dest)
        self.assertEqual(size, len(payload))
        self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
        self.assertEqual(dest.read_bytes(), payload)

    def test_copy_stream_checksum_mismatch_removes_dest(self):
        fx = Fixture(self)
        source = fx.root / "src.bin"
        source.write_bytes(b"data")
        dest = fx.root / "dst.bin"
        with self.assertRaises(pm.ManagerError):
            pm.copy_stream_verified(source, dest,
                                    expected_sha256="0" * 64)
        self.assertFalse(dest.exists())


class PeclSupplyChainTest(unittest.TestCase):
    def make_package(self, root, md5_override=None, name="igbinary",
                     version="3.2.16"):
        source = root / f"{name}-{version}"
        source.mkdir(parents=True)
        (source / "igbinary.c").write_text("int main;\n")
        md5 = md5_override or hashlib.md5(
            (source / "igbinary.c").read_bytes()).hexdigest()
        (source / "package.xml").write_text(
            '<?xml version="1.0"?>\n'
            '<package xmlns="http://pear.php.net/dtd/package-2.0">'
            f"<name>{name}</name>"
            f"<version><release>{version}</release></version>"
            "<contents><dir name=\"/\">"
            f'<file name="igbinary.c" role="src" md5sum="{md5}"/>'
            "</dir></contents></package>\n")
        return source

    def test_package_xml_verified(self):
        fx = Fixture(self)
        source = self.make_package(fx.root)
        self.assertEqual(
            pm._verify_pecl_package_xml(source, "igbinary", "3.2.16"), 1)

    def test_package_xml_bad_md5_and_name_rejected(self):
        fx = Fixture(self)
        source = self.make_package(fx.root, md5_override="0" * 32)
        with self.assertRaises(pm.ManagerError):
            pm._verify_pecl_package_xml(source, "igbinary", "3.2.16")
        source2 = self.make_package(fx.root / "b", name="evil")
        with self.assertRaises(pm.ManagerError):
            pm._verify_pecl_package_xml(source2, "igbinary", "3.2.16")

    def test_install_artifact_root_path_verified(self):
        # SEC-015: whole-process sudo == root path; per-command
        # sudo (non-root invoker) is refused.
        fx = Fixture(self)
        source = fx.root / "ext.so"
        source.write_bytes(b"\x7fELF-fake")
        target = fx.root / "lib/ext.so"
        target.parent.mkdir(parents=True)
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        pm.install_artifact(fx.m, source, target, digest)
        self.assertEqual(target.read_bytes(), b"\x7fELF-fake")
        self.assertEqual(oct(target.stat().st_mode & 0o777), "0o755")
        real = pm.Manager(root="/", lang="en")
        with mock.patch.object(pm.os, "geteuid", return_value=1000):
            with self.assertRaises(pm.ManagerError):
                pm.install_artifact(real, source, target, digest)


if __name__ == "__main__":
    unittest.main()
