#!/usr/bin/env python3
"""SEC-015..018 tests: root/sudo unification, journal HMAC,
runtime-verified recovery, exact APT state.

Run: python3 -m unittest discover -s tests -v
"""
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "php_manager", ROOT / "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pm)


class Fixture:
    def __init__(self, test):
        self.dir = Path(tempfile.mkdtemp(prefix="php-manager-sec3-"))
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
        backup.snapshot_service("nginx.service")
        return backup.save()

    def journal(self, backup_id, pre_id, phase="swapped", tx=None,
                transaction_kind=None):
        data = {
            "schema": 1, "kind": "rollback-journal",
            "transaction_id": tx or uuid.uuid4().hex,
            "recovery_transaction_id": None,
            "backup_id": backup_id, "pre_rollback_id": pre_id,
            "host_id": pm.host_identity(self.m), "phase": phase,
            "pid": 999999,
            "created_at": datetime.now(timezone.utc).isoformat()}
        if transaction_kind is not None:
            data["transaction_kind"] = transaction_kind
        return self.m.write_journal(data)


class RootSudoTest(unittest.TestCase):
    def test_nonroot_mutation_refused_everywhere(self):
        real = pm.Manager(root="/", lang="en")
        with mock.patch.object(pm.os, "geteuid", return_value=1000):
            with self.assertRaises(pm.ManagerError):
                real.require_root_for_mutation()
            with self.assertRaises(pm.ManagerError):
                real.preflight_mutating()
            with self.assertRaises(pm.ManagerError):
                real.run(["systemctl", "restart", "nginx"],
                         privileged=True)
            with self.assertRaises(pm.ManagerError):
                pm.Backup(real, "manual").save()
            with self.assertRaises(pm.ManagerError):
                pm.restore_backup(real, "20261222T000000-manual-1")
            with self.assertRaises(pm.ManagerError):
                pm.recover_transaction(real)
        # Dry-run stays available unprivileged.
        dry = pm.Manager(root="/", lang="en", dry_run=True)
        with mock.patch.object(pm.os, "geteuid", return_value=1000):
            dry.require_root_for_mutation()

    def test_no_privileged_cp_a_anywhere(self):
        source = (ROOT / "scripts/ubuntu-nginx/php-manager.py").read_text()
        self.assertNotIn('["cp", "-a"]', source)
        self.assertNotIn('"chown", "-R"', source)

    def test_remove_system_path_allowlist(self):
        fx = Fixture(self)
        sentinel = fx.root / "etc/passwd"
        sentinel.write_text("root:x:0:0\n")
        with self.assertRaises(pm.ManagerError):
            fx.m.remove_system_path(sentinel)
        self.assertTrue(sentinel.exists())
        with self.assertRaises(pm.ManagerError):
            fx.m.remove_system_path(fx.root / "etc/nginx")
        # Managed namespace still removable.
        target = fx.root / "etc/nginx/sites-available/x.test"
        target.write_text("x")
        fx.m.remove_system_path(target)
        self.assertFalse(target.exists())

    def test_stage_write_and_normalize_do_not_follow_symlinks(self):
        fx = Fixture(self)
        stage = fx.root / "stage"
        (stage / "etc").mkdir(parents=True)
        sentinel = fx.root / "sentinel.txt"
        sentinel.write_text("keep\n")
        os.chmod(sentinel, 0o600)
        (stage / "etc/php.ini").symlink_to(sentinel)
        etc_fd = os.open(stage / "etc", os.O_RDONLY | os.O_NOFOLLOW)
        try:
            pm._write_stage_file(etc_fd, "php.ini", b"new\n")
        finally:
            os.close(etc_fd)
        self.assertEqual(sentinel.read_text(), "keep\n")
        self.assertEqual((stage / "etc/php.ini").read_text(), "new\n")
        self.assertFalse((stage / "etc/php.ini").is_symlink())
        outside = fx.root / "outside"
        outside.mkdir()
        os.chmod(outside, 0o700)
        (stage / "linkdir").symlink_to(outside)
        pm.normalize_stage_modes(stage)
        self.assertEqual(oct(outside.stat().st_mode & 0o777), "0o700")
        self.assertEqual(oct(stage.stat().st_mode & 0o777), "0o755")

    def test_chown_tree_rejects_symlink_root(self):
        fx = Fixture(self)
        target = fx.root / "real"
        target.mkdir()
        link = fx.root / "link"
        link.symlink_to(target)
        with self.assertRaises(pm.ManagerError):
            pm.chown_tree_no_follow(link, "root")


class JournalTest(unittest.TestCase):
    def make(self):
        fx = Fixture(self)
        backup_id = fx.backup_site()
        fx.site.write_text("current\n")
        pre = pm.Backup(fx.m, "pre-rollback")
        pre.snapshot(fx.site)
        pre.snapshot_service("nginx.service")
        pre_id = pre.save()
        fx.site.write_text("original\n")
        return fx, backup_id, pre_id

    def test_tamper_every_field_rejected_sentinel_kept(self):
        fx, backup_id, pre_id = self.make()
        sentinel = fx.root / "etc/nginx/sentinel.conf"
        sentinel.write_text("keep\n")
        journal = fx.journal(backup_id, pre_id)
        raw = json.loads(fx.m.journal_path.read_text())
        mutations = [
            lambda d: d.update(phase="committed"),
            lambda d: d.update(backup_id=pre_id),
            lambda d: d.update(pre_rollback_id=backup_id),
            lambda d: d.update(transaction_id=uuid.uuid4().hex),
            lambda d: d.update(pid=1),
            lambda d: d.update(host_id="0" * 64),
            lambda d: d.update(records=[{"stage": str(sentinel)}]),
            lambda d: d.pop("phase"),
            lambda d: d.update(schema=2),
        ]
        for mutate in mutations:
            forged = json.loads(json.dumps(raw))
            mutate(forged)
            fx.m.journal_path.write_text(json.dumps(forged))
            fx.m.journal_path.chmod(0o600)
            with self.assertRaises(pm.ManagerError):
                pm.recover_transaction(fx.m)
            self.assertTrue(sentinel.exists())
            self.assertTrue(fx.m.journal_path.exists())

    def test_legacy_unsigned_and_symlink_journal_rejected(self):
        fx, backup_id, pre_id = self.make()
        fx.m.ensure_state_dirs()
        fx.m.journal_path.write_text(json.dumps({
            "backup_id": backup_id, "pre_rollback_id": pre_id,
            "host_id": pm.host_identity(fx.m), "phase": "swapped",
            "pid": 1, "records": []}))
        fx.m.journal_path.chmod(0o600)
        with self.assertRaises(pm.ManagerError):
            pm.recover_transaction(fx.m)
        fx.m.journal_path.unlink()
        fx.m.journal_path.symlink_to("/nonexistent-journal-target")
        with self.assertRaises(pm.ManagerError):
            fx.m.read_journal()
        with self.assertRaises(pm.ManagerError):
            fx.m.preflight_mutating()

    def test_cleanup_only_exact_derived_artifacts(self):
        fx, backup_id, pre_id = self.make()
        tx = uuid.uuid4().hex
        fx.journal(backup_id, pre_id, tx=tx)
        parent = fx.site.parent
        exact = parent / f".example.test.restore-{tx[:12]}"
        exact.write_text("stage\n")
        trash = parent / f".example.test.pre-rollback-{tx[:12]}"
        trash.write_text("trash\n")
        sibling = parent / ".example.test.restore-000000000000"
        sibling.write_text("keep\n")
        sentinel = parent / "sentinel.conf"
        sentinel.write_text("keep\n")
        pm.recover_transaction(fx.m)
        self.assertEqual(fx.site.read_text(), "current\n")
        self.assertFalse(exact.exists())
        self.assertFalse(trash.exists())
        self.assertTrue(sibling.exists())
        self.assertTrue(sentinel.exists())
        self.assertFalse(fx.m.journal_path.exists())

    def test_committed_journal_only_cleans_up(self):
        fx, backup_id, pre_id = self.make()
        tx = uuid.uuid4().hex
        fx.journal(backup_id, pre_id, phase="committed", tx=tx)
        trash = fx.site.parent / f".example.test.pre-rollback-{tx[:12]}"
        trash.write_text("trash\n")
        pm.recover_transaction(fx.m)
        # Committed rollback content stays; no undo to pre state.
        self.assertEqual(fx.site.read_text(), "original\n")
        self.assertFalse(trash.exists())
        self.assertFalse(fx.m.journal_path.exists())

    def test_committed_apt_journal_clears_without_undo(self):
        # Kill after APT commit, before journal clear: backup_id is
        # the pre-transaction backup, so recovery must only clean
        # up, never verify/restore the pre state.
        fx, backup_id, pre_id = self.make()
        tx = uuid.uuid4().hex
        fx.journal(backup_id, pre_id, phase="committed", tx=tx,
                   transaction_kind="apt")
        fx.site.write_text("post-apt\n")
        pm.recover_transaction(fx.m)
        self.assertEqual(fx.site.read_text(), "post-apt\n")
        self.assertFalse(fx.m.journal_path.exists())

    def test_pool_socket_defaults_follow_pool_user(self):
        fx = Fixture(self)
        pool_dir = fx.root / "opt/php-8.6.1/etc/pool.d"
        pool_dir.mkdir(parents=True)
        (pool_dir / "custom.conf").write_text(
            "[custom]\nuser = pool-a\ngroup = pool-a\n"
            "listen = /run/php/custom.sock\n")
        (pool_dir / "explicit.conf").write_text(
            "[explicit]\nuser = pool-b\ngroup = pool-b\n"
            "listen = /run/php/explicit.sock\n"
            "listen.owner = www-data\nlisten.group = www-data\n")
        pools = {p["socket"]: p for p in pm.fpm_pool_sockets(
            fx.m, "php-src-8.6.1-fpm.service")}
        self.assertEqual(pools["/run/php/custom.sock"]["owner"],
                         "pool-a")
        self.assertEqual(pools["/run/php/custom.sock"]["group"],
                         "pool-a")
        self.assertEqual(pools["/run/php/explicit.sock"]["owner"],
                         "www-data")


class RuntimeVerifyTest(unittest.TestCase):
    def service_entry(self, **kw):
        entry = {"kind": "service", "unit": "php8.3-fpm.service",
                 "active": True, "enabled": True, "masked": False,
                 "load_state": "loaded", "active_state": "active",
                 "sub_state": "running", "unit_file_state": "enabled",
                 "fragment_path": "/usr/lib/systemd/system/x",
                 "need_daemon_reload": False}
        entry.update(kw)
        return entry

    def test_verify_exact_service_states(self):
        fx = Fixture(self)
        fx.m.sandbox = False
        cases = [
            (self.service_entry(), self.service_entry(), []),
            (self.service_entry(unit_file_state="masked", masked=True,
                                active=False, active_state="inactive"),
             self.service_entry(), ["unit_file_state", "active"]),
            (self.service_entry(unit_file_state="static"),
             self.service_entry(unit_file_state="enabled"),
             ["unit_file_state"]),
            (self.service_entry(load_state="not-found",
                                unit_file_state="not-found",
                                active=False, active_state="inactive"),
             self.service_entry(load_state="loaded"), ["load_state"]),
            (self.service_entry(active_state="unknown",
                                unit_file_state="unknown"),
             self.service_entry(), ["unknown"]),
        ]
        for desired, actual, needles in cases:
            with mock.patch.object(fx.m, "systemd_running",
                                   return_value=True), \
                    mock.patch.object(fx.m, "service_state",
                                      return_value=actual):
                failures = pm.verify_service_state(fx.m, desired)
            if needles:
                self.assertTrue(failures, desired)
                for needle in needles:
                    self.assertTrue(
                        any(needle in f for f in failures),
                        (needle, failures))
            else:
                self.assertEqual(failures, [])

    def test_masked_reconcile_stops_then_masks(self):
        fx = Fixture(self)
        fx.m.sandbox = False
        desired = self.service_entry(
            unit_file_state="masked", masked=True, active=False,
            active_state="inactive")
        states = [self.service_entry(),
                  self.service_entry(active=False,
                                     active_state="inactive"),
                  desired]
        actions = []

        def fake_service(action, unit):
            actions.append(action)
            return subprocess.CompletedProcess([], 0, "", "")

        with mock.patch.object(fx.m, "systemd_running",
                               return_value=True), \
                mock.patch.object(fx.m, "service_state",
                                  side_effect=lambda unit: states.pop(0)
                                  if len(states) > 1 else states[0]), \
                mock.patch.object(fx.m, "service",
                                  side_effect=fake_service):
            failures = pm.reconcile_service(fx.m, desired)
        self.assertEqual(actions, ["stop", "mask"])
        self.assertEqual(failures, [])

    def test_fpm_socket_owner_mode_verified(self):
        fx = Fixture(self)
        pool_dir = fx.root / "opt/php-8.6.1/etc/pool.d"
        pool_dir.mkdir(parents=True)
        sock_path = fx.root / "run/fpm.sock"
        sock_path.parent.mkdir(parents=True)
        (pool_dir / "www.conf").write_text(
            f"[www]\nlisten = {sock_path}\nlisten.owner = www-data\n"
            "listen.group = www-data\nlisten.mode = 0660\n")
        fx.m.sandbox = False
        import socket as socket_module
        server = socket_module.socket(socket_module.AF_UNIX)
        server.bind(str(sock_path))
        self.addCleanup(server.close)
        os.chmod(sock_path, 0o660)
        if os.geteuid() == 0:
            os.chown(sock_path, 33, 33)
            self.assertEqual(
                pm.verify_fpm_sockets(fx.m, "php-src-8.6.1-fpm.service"),
                [])
            os.chmod(sock_path, 0o777)
            failures = pm.verify_fpm_sockets(
                fx.m, "php-src-8.6.1-fpm.service")
            self.assertTrue(any("mode" in f for f in failures))


class AptStateTest(unittest.TestCase):
    def pkg(self, name="php8.3-cli", **kw):
        pkg = {"name": name, "arch": "amd64", "version": "1.0",
               "state": "installed", "mark": "auto", "hold": False,
               "conffiles": {}}
        pkg.update(kw)
        return pkg

    def manifest_with_apt(self, fx, packages):
        backup = pm.Backup(fx.m, "manual")
        backup.snapshot(fx.site)
        backup.entries.append({"kind": "apt_state",
                               "packages": packages})
        return backup.save()

    def test_apt_state_validation_libapache_and_duplicates(self):
        fx = Fixture(self)
        ok = self.manifest_with_apt(
            fx, [self.pkg("libapache2-mod-php8.3")])
        pm._validate_backup(fx.m, ok)
        dup = self.manifest_with_apt(
            fx, [self.pkg(), self.pkg()])
        with self.assertRaises(pm.ManagerError):
            pm._validate_backup(fx.m, dup)
        bad = self.manifest_with_apt(
            fx, [self.pkg(state="half-configured")])
        with self.assertRaises(pm.ManagerError):
            pm._validate_backup(fx.m, bad)

    def test_apt_artifact_epoch_filename_validates(self):
        # apt-get download encodes the epoch colon: php-cli_2%3a8.3+...
        fx = Fixture(self)
        backup = pm.Backup(fx.m, "remove")
        backup.snapshot(fx.site)
        backup._ensure()
        apt_dir = backup.dir / "apt"
        apt_dir.mkdir(parents=True, exist_ok=True)
        deb = apt_dir / "php-cli_2%3a8.3+93ubuntu2_all.deb"
        deb.write_bytes(b"fake deb")
        backup.entries.append({
            "kind": "apt_state",
            "packages": [self.pkg("php-cli", arch="all",
                                  version="2:8.3+93ubuntu2")],
            "artifacts": [{"name": "php-cli",
                           "file": f"apt/{deb.name}",
                           "sha256": hashlib.sha256(
                               b"fake deb").hexdigest()}]})
        backup_id = backup.save()
        pm._validate_backup(fx.m, backup_id)

    def fake_manager(self, fx, snapshots):
        fx.m.sandbox = False
        calls = {"run": []}

        def fake_run(cmd, **kw):
            calls["run"].append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        patches = [
            mock.patch.object(pm, "apt_state_snapshot",
                              side_effect=lambda m, names:
                              [dict(p) for p in snapshots.pop(0)]),
            mock.patch.object(fx.m, "run", side_effect=fake_run),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        return calls

    def test_reconcile_absent_purges_only_scope(self):
        fx = Fixture(self)
        desired = [self.pkg(state="not-installed", version=None)]
        current = [self.pkg()]
        after = [self.pkg(state="not-installed", version=None)]
        calls = self.fake_manager(fx, [current, after])
        with mock.patch.object(pm, "_apt_simulate",
                               return_value=({}, {"php8.3-cli"}, set())), \
                mock.patch.object(pm, "_apt_run",
                                  return_value=subprocess.CompletedProcess(
                                      [], 0, "", "")) as apt_run:
            failures = pm.reconcile_apt_state(fx.m, desired)
        self.assertEqual(failures, [])
        apt_args = [call.args[1] for call in apt_run.call_args_list]
        self.assertIn(["remove", "--", "php8.3-cli"], apt_args)
        self.assertIn(["purge", "--", "php8.3-cli"], apt_args)

    def test_reconcile_outside_removal_refused_before_mutation(self):
        fx = Fixture(self)
        desired = [self.pkg(version="2.0")]
        current = [self.pkg()]
        self.fake_manager(fx, [current])
        with mock.patch.object(
                pm, "_apt_simulate",
                return_value=({"php8.3-cli": "2.0"}, {"nginx"}, set())), \
                mock.patch.object(pm, "_apt_run") as apt_run:
            failures = pm.reconcile_apt_state(fx.m, desired)
        self.assertTrue(any("outside" in f for f in failures))
        apt_run.assert_not_called()

    def test_reconcile_mark_hold_mismatch_is_failure(self):
        fx = Fixture(self)
        desired = [self.pkg(mark="manual", hold=True)]
        current = [self.pkg()]
        after = [self.pkg()]  # marks did not take
        self.fake_manager(fx, [current, after])
        failures = pm.reconcile_apt_state(fx.m, desired)
        self.assertTrue(any("mark" in f for f in failures))
        self.assertTrue(any("hold" in f for f in failures))

    def test_partial_apt_failure_reported(self):
        fx = Fixture(self)
        desired = [self.pkg(version="2.0")]
        current = [self.pkg()]
        self.fake_manager(fx, [current])
        with mock.patch.object(
                pm, "_apt_simulate",
                return_value=({"php8.3-cli": "2.0"}, set(), set())), \
                mock.patch.object(
                    pm, "_apt_run",
                    return_value=subprocess.CompletedProcess(
                        [], 100, "", "dpkg error")):
            failures = pm.reconcile_apt_state(fx.m, desired)
        self.assertTrue(any("apt install failed" in f
                            for f in failures))


if __name__ == "__main__":
    unittest.main()


class BranchMetapackageTest(unittest.TestCase):
    def test_metapackage_scope_rules(self):
        f = pm._is_branch_metapackage
        self.assertTrue(f("php-cli", "2:8.3+93ubuntu2", "8.3",
                          ["php8.3-cli"]))
        self.assertTrue(f("php", "2:8.3+93ubuntu2", "8.3",
                          ["php8.3"]))
        # php-common is branch-independent: never in scope.
        self.assertFalse(f("php-common", "2:93ubuntu2", "8.3",
                           ["psmisc"]))
        # Other branch / unrelated dependency / non-php: excluded.
        self.assertFalse(f("php-cli", "2:8.4+1", "8.3",
                           ["php8.3-cli"]))
        self.assertFalse(f("php-cli", "2:8.3+93ubuntu2", "8.3",
                           ["libc6"]))
        self.assertFalse(f("wordpress", "8.3+1", "8.3",
                           ["php8.3-cli"]))
