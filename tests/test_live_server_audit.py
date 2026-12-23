#!/usr/bin/env python3
"""Regression tests: live-server re-audit round (2026-12-22).

First-contact/read-only safety, mutation gates, cutover sequence,
retire/rollback/resource defects found by adversarial audit before
testing on a real web server.
"""
import importlib.util
import io
import json
import os
import pathlib
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "php_manager", ROOT / "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pm)
sys.path.insert(0, str(ROOT / "tests"))
from test_php_manager import Fixture  # noqa: E402


class FirstContactTest(unittest.TestCase):
    def test_root_escape_is_not_sandbox(self):
        self.assertFalse(pm.Manager(root="//").sandbox)
        self.assertFalse(pm.Manager(root="/tmp/../").sandbox)
        self.assertTrue(pm.Manager(root="/tmp/some-root").sandbox)

    def test_saved_lang_garbage_no_crash(self):
        fx = Fixture(self)
        cfg = fx.root / "config/php-manager"
        cfg.mkdir(parents=True)
        (cfg / "config.json").write_text("[]")
        with mock.patch.dict(os.environ,
                             {"XDG_CONFIG_HOME": str(fx.root / "config")}):
            if os.geteuid() == 0:
                self.skipTest("root ignores XDG by design")
            self.assertIsNone(pm.saved_lang())

    def test_discover_does_not_create_state_dirs(self):
        fx = Fixture(self)
        rows = [{"branch": "8.5", "version": "8.5.1",
                 "sha256": "a" * 64, "date": "", "supported": True}]
        m = pm.Manager(root=str(fx.root))
        with mock.patch.object(pm, "fetch_json", return_value={}), \
                mock.patch.object(pm, "parse_active", return_value=rows):
            m.discover()
        self.assertFalse(m.state_dir.exists())
        self.assertFalse(m.backup_root.exists())

    def test_composer_and_marker_garbage_no_crash(self):
        fx = Fixture(self)
        (fx.root / "var/www/example/composer.json").write_text("[]")
        marker = fx.root / "opt/php-8.5.1/.php-manager.json"
        if marker.exists():
            marker.write_text("[]")
        sites = fx.m.parse_sites()
        self.assertTrue(sites)
        rows = fx.m.installed()
        self.assertTrue(any(r["kind"] == "unknown" for r in rows))

    def test_health_unknown_install_not_ok(self):
        fx = Fixture(self)
        report = pm.health(fx.m)
        self.assertFalse(report["ok"])
        self.assertEqual(report["ok"],
                         all(c["ok"] for c in report["checks"]))

    def test_prune_keep_zero_refused(self):
        fx = Fixture(self)
        with self.assertRaises(pm.ManagerError):
            pm.prune_backups(fx.m, keep=0, confirm="PRUNE")
        with self.assertRaises(pm.ManagerError):
            pm.prune_backups(fx.m, keep=-1, confirm="PRUNE")

    def test_backup_dry_run_reports_no_id(self):
        fx = Fixture(self)
        out = io.StringIO()
        with redirect_stdout(out):
            code = pm.main(["--root", str(fx.root), "--dry-run",
                            "backup", "--json"])
        self.assertEqual(code, 0)
        self.assertIsNone(json.loads(out.getvalue())["id"])


class ConsumerBlindSpotTest(unittest.TestCase):
    def test_php_refs_more_shapes(self):
        self.assertIn("8.3", pm.php_refs("/usr/local/bin/php8.3 x"))
        self.assertIn("8.3", pm.php_refs("/usr/bin/php-cgi8.3"))
        self.assertIn("8.3", pm.php_refs("LoadModule libphp8.3.so"))

    def test_variable_inside_socket_unknown(self):
        fx = Fixture(self)
        site = fx.root / "etc/nginx/sites-available/vsock.test"
        site.write_text(
            "server { server_name vsock.test; root /var/www/x;\n"
            " set $v 8.3;\n"
            " location / { fastcgi_pass "
            "unix:/run/php/php$v-fpm.sock; } }\n")
        (fx.root / "etc/nginx/sites-enabled/vsock.test").symlink_to(site)
        consumers = fx.m.consumers_of("8.3.6")
        self.assertTrue(any("vsock" in c for c in consumers),
                        consumers)

    def test_tcp_localhost_consumer(self):
        fx = Fixture(self)
        pool = fx.root / "etc/php/8.3/fpm/pool.d/www.conf"
        pool.write_text(pool.read_text().replace(
            "listen = /run/php/php8.3-fpm.sock", "listen = 9000"))
        site = fx.root / "etc/nginx/sites-available/tcp.test"
        site.write_text(
            "server { server_name tcp.test; root /var/www/x;\n"
            " location / { fastcgi_pass localhost:9000; } }\n")
        (fx.root / "etc/nginx/sites-enabled/tcp.test").symlink_to(site)
        consumers = fx.m.consumers_of("8.3.6")
        self.assertTrue(any("tcp.test" in c for c in consumers),
                        consumers)

    def test_apache_and_wrapper_and_logrotate(self):
        fx = Fixture(self)
        apache = fx.root / "etc/apache2/sites-enabled"
        apache.mkdir(parents=True)
        (apache / "a.conf").write_text(
            "<VirtualHost *:80>\n SetHandler "
            '"proxy:unix:/run/php/php8.3-fpm.sock|fcgi://localhost"\n'
            "</VirtualHost>\n")
        app = fx.root / "opt/app"
        app.mkdir(parents=True, exist_ok=True)
        (app / "run.sh").write_text("#!/bin/sh\nexec php8.3 worker.php\n")
        unit = fx.root / "etc/systemd/system/wrapped.service"
        unit.write_text("[Service]\nExecStart=/opt/app/run.sh\n")
        logrotate = fx.root / "etc/logrotate.d"
        logrotate.mkdir(parents=True, exist_ok=True)
        (logrotate / "app").write_text(
            "/var/log/app.log { postrotate\n php8.3 /x.php\n"
            " endscript }\n")
        consumers = " ".join(fx.m.consumers_of("8.3.6"))
        self.assertIn("apache:", consumers)
        self.assertIn("wrapped.service", consumers)
        self.assertIn("logrotate", consumers)


class JournalGateTest(unittest.TestCase):
    def test_rollback_refuses_over_live_journal(self):
        fx = Fixture(self)
        backup = pm.Backup(fx.m, "manual")
        backup.snapshot(fx.root / "etc/nginx/nginx.conf")
        backup_id = backup.save()
        pre = pm.Backup(fx.m, "pre-rollback")
        pre.snapshot(fx.root / "etc/nginx/nginx.conf")
        pre_id = pre.save()
        fx.m.ensure_state_dirs()
        fx.m.write_journal({
            "schema": 1, "kind": "rollback-journal",
            "transaction_id": "a" * 32,
            "recovery_transaction_id": None,
            "backup_id": backup_id, "pre_rollback_id": pre_id,
            "transaction_kind": "mutation",
            "host_id": pm.host_identity(fx.m),
            "phase": "mutation-pending", "pid": os.getpid(),
            "created_at": "2026-12-22T00:00:00+00:00"})
        with self.assertRaises(pm.ManagerError):
            pm.restore_backup(fx.m, backup_id)
        # Controlled abandon: wrong confirm refused, right works,
        # backup kept.
        with self.assertRaises(pm.ManagerError):
            pm.abandon_journal(fx.m, confirm="ABANDON-nope")
        pm.abandon_journal(fx.m, confirm="ABANDON-" + "a" * 12)
        self.assertFalse(fx.m.journal_path.exists())
        self.assertTrue((fx.m.backup_root / backup_id).is_dir())


class CutoverTest(unittest.TestCase):
    def test_same_branch_managed_socket_not_apt(self):
        fx = Fixture(self)
        # Managed 8.3.38 beside APT 8.3 (fixture pool www).
        prefix = fx.root / "opt/php-8.3.38/etc/pool.d"
        prefix.mkdir(parents=True)
        (prefix / "www.conf").write_text(
            "[www]\nuser = www-data\ngroup = www-data\n"
            "listen = /run/php-src-8.3.38/fpm.sock\n"
            "pm.max_children = 5\n")
        (fx.root / "opt/php-8.3.38/.php-manager.json").write_text(
            json.dumps({"version": "8.3.38"}))
        self.assertEqual(fx.m.socket_path("8.3.38"),
                         "/run/php-src-8.3.38/fpm.sock")
        self.assertEqual(fx.m.pool_entry("8.3.38", "www")["version"],
                         "8.3.38")

    def test_duplicate_blocks_both_switched(self):
        fx = Fixture(self)
        site = fx.root / "etc/nginx/sites-available/dup.test"
        site.write_text(
            "server { listen 80; server_name dup.test;\n"
            " root /var/www/x; location ~ \\.php$ { fastcgi_pass "
            "unix:/run/php/php8.3-fpm.sock; } }\n"
            "server { listen 443 ssl; server_name dup.test;\n"
            " root /var/www/x; location ~ \\.php$ { fastcgi_pass "
            "unix:/run/php/php8.3-fpm.sock; } }\n")
        (fx.root / "etc/nginx/sites-enabled/dup.test").symlink_to(site)
        pm.switch_site(fx.m, "dup.test", "8.5.1", allow_missing=True)
        text = site.read_text()
        self.assertNotIn("php8.3-fpm.sock", text)
        self.assertEqual(text.count("php-src-8.5.1"), 2)

    def test_create_site_docroot_guards(self):
        fx = Fixture(self)
        with self.assertRaises(pm.ManagerError):
            pm.create_site(fx.m, "x.test", "/home/deploy/app",
                           8080, "8.5.1")
        docroot = fx.root / "var/www/live"
        docroot.mkdir(parents=True)
        (docroot / "index.php").write_text("<?php // live app")
        with self.assertRaises(pm.ManagerError):
            pm.create_site(fx.m, "y.test", "/var/www/live",
                           8080, "8.5.1")

    def test_setup_fpm_no_overwrite_and_multi_pool(self):
        fx = Fixture(self)
        # Multi-pool APT source with clear_env=no preserved.
        pool = fx.root / "etc/php/8.3/fpm/pool.d/www.conf"
        pool.write_text(
            "[www]\nuser = alice\ngroup = alice\n"
            "listen = /run/php/php8.3-fpm.sock\npm.max_children = 5\n"
            "clear_env = no\n"
            "[api]\nuser = bob\ngroup = bob\n"
            "listen = /run/php/php8.3-fpm-api.sock\n"
            "pm.max_children = 3\nclear_env = no\n")
        pm.setup_fpm(fx.m, "8.5.1", pools_from="8.3.6", start=False)
        migrated = (fx.root / "opt/php-8.5.1/etc/pool.d/www.conf") \
            .read_text()
        self.assertIn("/run/php-src-8.5.1/fpm.sock", migrated)
        self.assertIn("/run/php-src-8.5.1/api.sock", migrated)
        self.assertIn("clear_env = no", migrated)
        # Second setup must not overwrite admin-tuned target pool.
        target = fx.root / "opt/php-8.5.1/etc/pool.d/www.conf"
        tuned = migrated.replace("pm.max_children = 5",
                                 "pm.max_children = 2")
        target.write_text(tuned)
        pm.setup_fpm(fx.m, "8.5.1", pools_from="8.3.6", start=False)
        self.assertEqual(target.read_text(), tuned)

    def test_switch_worker_fpm_mapping(self):
        fx = Fixture(self)
        unit = fx.root / "etc/systemd/system/fpmw.service"
        unit.write_text(
            "[Service]\nExecStart=/usr/sbin/php-fpm8.3 "
            "--nodaemonize\nEnvironment=SOCK="
            "/run/php/php8.3-fpm.sock\n")
        pm.switch_worker(fx.m, str(unit), "8.5.1",
                         allow_missing=True)
        text = unit.read_text()
        self.assertIn("sbin/php-fpm", text)
        self.assertNotIn("bin/php --nodaemonize", text)
        self.assertIn("/run/php-src-8.5.1/fpm.sock", text)

    def test_tune_counts_every_pool(self):
        fx = Fixture(self)
        pool = fx.root / "etc/php/8.3/fpm/pool.d/www.conf"
        pool.write_text(
            "[www]\nuser = www-data\ngroup = www-data\n"
            "listen = /run/php/php8.3-fpm.sock\npm.max_children = 2\n"
            "[api]\nuser = www-data\ngroup = www-data\n"
            "listen = /run/php/php8.3-fpm-api.sock\n"
            "pm.max_children = 2\n"
            "[third]\nuser = www-data\ngroup = www-data\n"
            "listen = /run/php/php8.3-fpm-third.sock\n"
            "pm.max_children = 2\n")
        captured = {}
        with mock.patch.object(
                pm, "fpm_budget_gate",
                side_effect=lambda m, **kw: captured.update(kw)), \
                mock.patch.object(pm, "restart_fpm"):
            pm.apply_tune(fx.m, "8.3.6", max_children=10)
        self.assertEqual(captured["add_children"], 24)

    def test_write_preserves_ownership(self):
        if os.geteuid() != 0:
            self.skipTest("needs root to chown fixture")
        fx = Fixture(self)
        target = fx.root / "etc/cron.d/app"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("old\n")
        os.chown(target, 1000, 1000)
        fx.m.write_system_file(target, "new\n", 0o600)
        info = target.stat()
        self.assertEqual((info.st_uid, info.st_gid), (1000, 1000))


class ExtensionHonestyTest(unittest.TestCase):
    def test_disable_loaded_without_ini_refused(self):
        fx = Fixture(self)
        with mock.patch.object(fx.m, "extensions",
                               return_value=["redis"]):
            with self.assertRaises(pm.ManagerError):
                pm.set_extension(fx.m, "8.5.1", "redis", False)


if __name__ == "__main__":
    unittest.main()


class ReviewRoundTest(unittest.TestCase):
    def test_running_consumer_excludes_own_fpm(self):
        self.assertFalse(pm.running_consumer_match(
            "php-fpm: master process "
            "(/etc/php/8.3/fpm/php-fpm.conf)", "8.3.6"))
        self.assertFalse(pm.running_consumer_match(
            "php-fpm: pool www", "8.3.6"))
        self.assertFalse(pm.running_consumer_match(
            "tail -f /var/log/php8.3-fpm.log", "8.3.6"))
        self.assertTrue(pm.running_consumer_match(
            "/usr/bin/php8.3 /var/www/artisan queue:work", "8.3.6"))
        self.assertTrue(pm.running_consumer_match(
            "php8.3 worker.php", "8.3.6"))

    def test_switch_site_idempotent_and_bulk_resume(self):
        fx = Fixture(self)
        pm.switch_site(fx.m, "example.test", "8.5.1",
                       allow_missing=True)
        # Second switch is a no-op success, bulk can resume.
        self.assertIsNone(pm.switch_site(
            fx.m, "example.test", "8.5.1", allow_missing=True))

    def test_apache_mod_php_debian_shape(self):
        fx = Fixture(self)
        mods = fx.root / "etc/apache2/mods-enabled"
        mods.mkdir(parents=True)
        (mods / "php8.3.load").write_text(
            "LoadModule php_module "
            "/usr/lib/apache2/modules/libphp8.3.so\n")
        sites = fx.root / "etc/apache2/sites-enabled"
        sites.mkdir(parents=True)
        (sites / "a.conf").write_text(
            "<FilesMatch \\.php$>\n SetHandler "
            "application/x-httpd-php\n</FilesMatch>\n")
        consumers = " ".join(fx.m.consumers_of("8.3.6"))
        self.assertIn("apache:", consumers)

    def test_abandon_corrupt_journal(self):
        fx = Fixture(self)
        # Same module instance as abandon_journal (Fixture loads
        # its own copy of the module).
        m = pm.Manager(root=str(fx.root))
        m.ensure_state_dirs()
        m.journal_path.write_text("{corrupt")
        m.journal_path.chmod(0o600)
        with self.assertRaises(pm.ManagerError):
            pm.abandon_journal(m, confirm="ABANDON-nope")
        pm.abandon_journal(m, confirm="ABANDON-CORRUPT-JOURNAL")
        self.assertFalse(m.journal_path.exists())


class Round3Test(unittest.TestCase):
    def test_sandbox_install_and_pecl_refused(self):
        fx = Fixture(self)
        m = pm.Manager(root=str(fx.root))
        with self.assertRaises(pm.ManagerError):
            pm.install_php(m, {"version": "8.6.1",
                               "sha256": "a" * 64,
                               "supported": True})
        with self.assertRaises(pm.ManagerError):
            pm.build_pecl_tarball(m, "8.5.1", "redis", "6.1.0",
                                  "a" * 64)

    def test_extension_dir_outside_prefix_refused(self):
        fx = Fixture(self)
        m = pm.Manager(root=str(fx.root))
        with mock.patch.object(pm, "_extension_dir_raw",
                               return_value=pathlib.Path("/usr/lib/php")):
            with self.assertRaises(pm.ManagerError):
                pm.extension_dir(m, "8.5.1")

    def test_stale_discovery_cache(self):
        fx = Fixture(self)
        m = pm.Manager(root=str(fx.root))
        m.ensure_state_dirs()
        cache = m.state_dir / "discovery-cache.json"
        rows = [{"branch": "8.3", "version": "8.3.1",
                 "sha256": "a" * 64, "date": "",
                 "supported": True}]
        cache.write_text(json.dumps(
            {"releases": rows,
             "queried_at": "2020-01-01T00:00:00+00:00"}))
        with self.assertRaises(pm.ManagerError):
            m.discover(offline=True)

    def test_orphan_backup_visible_and_prunable(self):
        fx = Fixture(self)
        m = pm.Manager(root=str(fx.root))
        m.ensure_state_dirs()
        orphan = m.backup_root / "20261222T000000-manual-123456789"
        (orphan / "files").mkdir(parents=True)
        (orphan / "files" / "x").write_bytes(b"x" * 1000)
        foreign = m.backup_root / "keepme"
        foreign.mkdir()
        (foreign / "y").write_bytes(b"y" * 10)
        rows = pm.list_backups(m)
        by_id = {row["id"]: row for row in rows}
        self.assertTrue(by_id[orphan.name]["incomplete"])
        self.assertTrue(by_id["keepme"]["foreign"])
        self.assertGreaterEqual(
            pm.backup_usage(m)["total_bytes"], 1000)

    def test_pool_session_outside_private_tmp(self):
        fx = Fixture(self)
        content = pm.pool_content(fx.m, "8.5.1")
        self.assertIn("session.save_path", content)
        self.assertIn("/var/lib/php-manager-runtime/sessions/8.5.1-www",
                      content)
        self.assertIn("catch_workers_output = yes", content)

    def test_ini_diff_warns(self):
        fx = Fixture(self)
        diffs = pm.warn_ini_diff(fx.m, "8.3.6", "8.5.1")
        self.assertIsInstance(diffs, list)

    def test_classifier_fail_closed(self):
        self.assertTrue(pm._is_mutating_command(["frobnicate"]))
        self.assertFalse(pm._is_mutating_command(
            ["systemctl", "show", "nginx"]))

    def test_ensure_pool_dirs_real_chown_path(self):
        # Regression: pwd/grp were not imported; sandbox hid it.
        fx = Fixture(self)
        m = pm.Manager(root=str(fx.root))
        pm.setup_fpm(m, "8.5.1", pools_from="8.3.6", start=False)
        m.sandbox = False  # exercise chown path on fixture tree
        pm.ensure_pool_runtime_dirs(m, "8.5.1")
        sessions = pm.pool_runtime_dir(m, "8.5.1", "www",
                                       "sessions")
        self.assertTrue(sessions.is_dir())


class Round4Test(unittest.TestCase):
    def test_health_apt_fpm_runtime_checked(self):
        fx = Fixture(self)
        m = pm.Manager(root=str(fx.root))
        with mock.patch.object(
                pm.Manager, "systemd_running", return_value=True), \
                mock.patch.object(
                    pm.Manager, "service_state",
                    return_value={"active": False,
                                  "active_state": "inactive",
                                  "unit_file_state": "enabled"}):
            report = pm.health(m)
        names = [c["name"] for c in report["checks"]]
        self.assertTrue(any("FPM runtime" in n for n in names))
        self.assertFalse(report["ok"])

    def test_retire_not_blocked_by_own_unit_logrotate(self):
        fx = Fixture(self)
        pm.setup_fpm(fx.m, "8.5.1", pools_from="8.3.6",
                     start=False)
        consumers = fx.m.consumers_of("8.5.1")
        self.assertFalse(any("php-src-8.5.1" in c
                             for c in consumers), consumers)

    def test_json_deep_nesting_no_crash(self):
        with self.assertRaises(ValueError):
            pm.json_loads_safe("[" * 10000 + "]" * 10000)

    def test_php_refs_long_path_fast(self):
        import time
        text = "/" + "/".join(["a" * 20] * 2000) + " php8.3 x"
        started = time.time()
        refs = pm.php_refs(text)
        self.assertLess(time.time() - started, 2)
        self.assertIn("8.3", refs)

    def test_read_capped_fifo_and_zero(self):
        fx = Fixture(self)
        zero = fx.root / "zero"
        zero.symlink_to("/dev/zero")
        with self.assertRaises(OSError):
            pm.read_capped(zero, 1024)

    def test_server_blocks_quoted_brace(self):
        text = ('server { server_name a.test; '
                'add_header X "v } brace"; '
                'location / { fastcgi_pass '
                'unix:/run/php/php8.3-fpm.sock; } }')
        blocks = pm.server_blocks(text)
        self.assertEqual(len(blocks), 1)
        self.assertIn("fastcgi_pass", blocks[0])

    def test_multi_socket_site_refused(self):
        fx = Fixture(self)
        site = fx.root / "etc/nginx/sites-available/example.test"
        text = site.read_text()
        text = text.replace(
            "}",
            " location /legacy/ { fastcgi_pass "
            "unix:/run/php/php7.4-fpm.sock; } }", 1)
        site.write_text(text)
        with self.assertRaises(pm.ManagerError):
            pm.switch_site(fx.m, "example.test", "8.5.1",
                           allow_missing=True)


class Round5Test(unittest.TestCase):
    def test_restore_allowlist_table(self):
        fx = Fixture(self)
        for denied in ("/etc/passwd", "/etc/shadow", "/etc/sudoers",
                       "/etc/hosts", "/root/.ssh/authorized_keys",
                       "/etc/nginx/../../etc/passwd"):
            self.assertFalse(pm.restore_path_allowed(
                fx.m, fx.root / denied.lstrip("/")), denied)
        for allowed in ("/etc/nginx/nginx.conf",
                        "/etc/logrotate.d/php-src-8.5.1",
                        "/etc/logrotate.d", "/etc/cron.hourly"):
            self.assertTrue(pm.restore_path_allowed(
                fx.m, fx.root / allowed.lstrip("/")), allowed)

    def test_cli_confirm_tokens_required(self):
        fx = Fixture(self)
        backup = pm.Backup(fx.m, "manual")
        backup.snapshot(fx.root / "etc/nginx/nginx.conf")
        backup_id = backup.save()
        self.assertEqual(pm.main(
            ["--root", str(fx.root), "rollback", backup_id,
             "--confirm", "WRONG"]), 3)
        self.assertEqual(pm.main(
            ["--root", str(fx.root), "retire", "8.3.6",
             "--policy", "disable"]), 3)
        self.assertEqual(pm.main(
            ["--root", str(fx.root), "extensions", "disable",
             "8.5.1", "redis"]), 3)

    def test_validate_version_table(self):
        for bad in ("..", "8..3", "8.3", "8.3.6.1", "-8.3.6",
                    "8.3.x", ""):
            with self.assertRaises(pm.ManagerError):
                pm.validate_version(bad)
        self.assertEqual(pm.validate_version("8.3.6"), "8.3.6")

    def test_nested_journal_refused(self):
        fx = Fixture(self)
        m = pm.Manager(root=str(fx.root))
        with pm.journaled_mutation(m, "switch-site"):
            with self.assertRaises(pm.ManagerError):
                with pm.journaled_mutation(m, "switch-site"):
                    pass

    def test_setuid_mode_refused(self):
        fx = Fixture(self)
        with self.assertRaises(pm.ManagerError):
            pm.Manager(root=str(fx.root)).write_system_file(
                fx.root / "etc/nginx/x.conf", "x", 0o4755)

    def test_list_backups_deep_manifest_no_crash(self):
        fx = Fixture(self)
        entry = fx.m.backup_root / "20261223T000000-manual-abc123"
        entry.mkdir(parents=True)
        (entry / "manifest.json").write_text(
            "[" * 20000 + "]" * 20000)
        rows = pm.list_backups(fx.m)
        self.assertTrue(any(r.get("incomplete") for r in rows))


class ExternalReview8Test(unittest.TestCase):
    def test_session_parents_traversable(self):
        fx = Fixture(self)
        pm.setup_fpm(fx.m, "8.5.1", pools_from="8.3.6",
                     start=False)
        path = pm.pool_runtime_dir(fx.m, "8.5.1", "www", "sessions")
        self.assertIn("php-manager-runtime", str(path))
        for parent in (path.parent.parent, path.parent):
            self.assertTrue(parent.stat().st_mode & 0o001,
                            oct(parent.stat().st_mode))

    def test_rollback_unchanged_no_restart_units(self):
        fx = Fixture(self)
        prepared = [({"kind": "service",
                      "unit": "php8.3-fpm.service"}, None, None)]
        units, _n, _s, _t = pm._derived_runtime_units(fx.m, prepared)
        self.assertEqual(units, set())

    def test_cron_sticky_dir_backup_rollback(self):
        fx = Fixture(self)
        spool = fx.root / "var/spool/cron/crontabs"
        spool.mkdir(parents=True)
        (spool / "www-data").write_text("* * * * * true\n")
        spool.chmod(0o1730)
        backup = pm.Backup(fx.m, "manual")
        backup.snapshot(spool)
        backup_id = backup.save()
        spool.chmod(0o755)
        pm.restore_backup(fx.m, backup_id)
        self.assertEqual(oct(spool.stat().st_mode & 0o7777),
                         "0o1730")

    def test_var_run_socket_consumer(self):
        fx = Fixture(self)
        pool = fx.root / "etc/php/8.3/fpm/pool.d/www.conf"
        pool.write_text(pool.read_text().replace(
            "/run/php/php8.3-fpm.sock", "/run/php/custom.sock"))
        site = fx.root / "etc/nginx/sites-available/example.test"
        site.write_text(site.read_text().replace(
            "/run/php/php8.3-fpm.sock",
            "/var/run/php/custom.sock"))
        self.assertIn("site:example.test",
                      fx.m.consumers_of("8.3.6"))
        self.assertIsNotNone(fx.m.pool_for_socket(
            "/var/run/php/custom.sock"))

    def test_conditional_set_unknown(self):
        fx = Fixture(self)
        site = fx.root / "etc/nginx/sites-available/cond.test"
        site.write_text(
            "server { server_name cond.test; root /var/www/x;\n"
            " set $sock unix:/run/php/php8.3-fpm.sock;\n"
            " if ($arg_x) { set $sock "
            "unix:/run/php/php7.4-fpm.sock; }\n"
            " location / { fastcgi_pass $sock; } }\n")
        (fx.root / "etc/nginx/sites-enabled/cond.test"
         ).symlink_to(site)
        consumers = fx.m.consumers_of("8.3.6")
        self.assertTrue(any("cond.test" in c for c in consumers),
                        consumers)

    def test_running_bare_php(self):
        self.assertTrue(pm.running_consumer_match(
            "/usr/bin/php /var/www/app/artisan queue:work",
            "8.3.6", exe="/usr/bin/php8.3"))
        self.assertTrue(pm.running_consumer_match(
            "/usr/bin/php-cgi8.3 -b 127.0.0.1:9000", "8.3.6"))
        self.assertFalse(pm.running_consumer_match(
            "tail -f /var/log/php8.3-fpm.log", "8.3.6"))

    def test_memory_limit_dynamic_override_unparseable(self):
        fx = Fixture(self)
        pool = fx.root / "etc/php/8.3/fpm/pool.d/www.conf"
        pool.write_text(pool.read_text()
                        + "php_value[memory_limit] = 128M\n"
                        + "php_admin_value[memory_limit] = "
                          "${PHP_MEM}\n")
        entry = [p for p in fx.m.parse_pools()
                 if p["name"] == "www"
                 and p["version"] == "8.3"][0]
        self.assertEqual(entry["memory_limit"], "unparseable")
        self.assertIsNone(pm.pool_child_bytes(fx.m, entry))

    def test_rollback_restores_mode_only_change(self):
        fx = Fixture(self)
        target = fx.root / "etc/nginx/nginx.conf"
        target.chmod(0o644)
        backup = pm.Backup(fx.m, "manual")
        backup.snapshot(target)
        backup_id = backup.save()
        target.chmod(0o600)
        pm.restore_backup(fx.m, backup_id)
        self.assertEqual(oct(target.stat().st_mode & 0o777),
                         "0o644")


class Round6Test(unittest.TestCase):
    def test_pool_header_comment_and_case(self):
        fx = Fixture(self)
        pool = fx.root / "etc/php/8.3/fpm/pool.d/www.conf"
        pool.write_text("[www] ; comment\nUSER = www-data\n"
                        "Listen = /run/php/custom.sock\n"
                        "PM.MAX_CHILDREN = 7\n")
        pools = fx.m.parse_pools()
        self.assertEqual(pools[0]["listen"], "/run/php/custom.sock")
        self.assertEqual(pools[0]["max_children"], 7)

    def test_pool_dollar_pool_and_env_unknown(self):
        fx = Fixture(self)
        pool = fx.root / "etc/php/8.3/fpm/pool.d/www.conf"
        pool.write_text("[www]\nuser = www-data\n"
                        "listen = /run/php/$pool.sock\n"
                        "pm.max_children = 5\n")
        self.assertEqual(fx.m.parse_pools()[0]["listen"],
                         "/run/php/www.sock")

    def test_commented_fastcgi_not_consumer(self):
        fx = Fixture(self)
        site = fx.root / "etc/nginx/sites-available/c.test"
        site.write_text(
            "server { server_name c.test; root /var/www/x;\n"
            " location ~ \\.php$ { # fastcgi_pass "
            "unix:/run/php/php7.4-fpm.sock;\n"
            " fastcgi_pass unix:/run/php/php8.3-fpm.sock; } }\n")
        (fx.root / "etc/nginx/sites-enabled/c.test").symlink_to(site)
        self.assertFalse(any("c.test" in c for c in
                             fx.m.consumers_of("7.4.33")))

    def test_setgid_dir_backup_rollback(self):
        fx = Fixture(self)
        uploads = fx.root / "etc/nginx/uploads"
        uploads.mkdir()
        (uploads / "a.txt").write_text("x")
        uploads.chmod(0o2775)
        backup = pm.Backup(fx.m, "manual")
        backup.snapshot(uploads)
        backup_id = backup.save()
        uploads.chmod(0o755)
        pm.restore_backup(fx.m, backup_id)
        self.assertEqual(oct(uploads.stat().st_mode & 0o7777),
                         "0o2775")

    def test_runtime_parent_symlink_refused(self):
        fx = Fixture(self)
        victim = fx.root / "victim"
        victim.mkdir()
        (fx.root / "var/lib").mkdir(parents=True, exist_ok=True)
        (fx.root / "var/lib/php-manager-runtime").symlink_to(victim)
        with self.assertRaises(pm.ManagerError):
            pm.ensure_pool_runtime_dirs(fx.m, "8.3")

    def test_health_not_checked_without_systemd(self):
        fx = Fixture(self)
        report = pm.health(fx.m)
        self.assertFalse(report["ok"])
        self.assertTrue(any("not checked" in c["detail"]
                            for c in report["checks"]))
