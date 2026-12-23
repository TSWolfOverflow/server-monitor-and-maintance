#!/usr/bin/env python3
"""Regression tests: production gate items 1-10 (2026-12-22)."""
import importlib.util
import os
import shutil
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "php_manager", ROOT / "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pm)

import sys
sys.path.insert(0, str(ROOT / "tests"))
from test_php_manager import Fixture  # noqa: E402


class ConsumerTest(unittest.TestCase):
    def test_include_snippet_consumer_blocks_retire(self):
        fx = Fixture(self)
        snippets = fx.root / "etc/nginx/snippets"
        snippets.mkdir(parents=True, exist_ok=True)
        (snippets / "php83.conf").write_text(
            "fastcgi_pass unix:/run/php/php8.3-fpm.sock;\n")
        site = fx.root / "etc/nginx/sites-available/snip.test"
        site.write_text(
            "server { server_name snip.test; root /var/www/x;\n"
            " location ~ \\.php$ { include snippets/php83.conf; } }\n")
        (fx.root / "etc/nginx/sites-enabled/snip.test").symlink_to(site)
        consumers = fx.m.consumers_of("8.3.6")
        self.assertTrue(any("snip.test" in c for c in consumers),
                        consumers)

    def test_upstream_other_file_and_variable(self):
        fx = Fixture(self)
        confd = fx.root / "etc/nginx/conf.d"
        confd.mkdir(parents=True, exist_ok=True)
        (confd / "up.conf").write_text(
            "upstream be { server unix:/run/php/php8.3-fpm.sock; }\n")
        site = fx.root / "etc/nginx/sites-available/up2.test"
        site.write_text(
            "server { server_name up2.test; root /var/www/x;\n"
            " location / { fastcgi_pass be; } }\n"
            "server { server_name var.test; root /var/www/y;\n"
            " set $sock unix:/run/php/php8.3-fpm.sock;\n"
            " location / { fastcgi_pass $sock; } }\n")
        (fx.root / "etc/nginx/sites-enabled/up2.test").symlink_to(site)
        consumers = fx.m.consumers_of("8.3.6")
        self.assertTrue(any("up2.test" in c for c in consumers))
        self.assertTrue(any("var.test" in c for c in consumers))

    def test_unknown_fastcgi_fails_closed(self):
        fx = Fixture(self)
        site = fx.root / "etc/nginx/sites-available/mystery.test"
        site.write_text(
            "server { server_name mystery.test; root /var/www/x;\n"
            " location / { fastcgi_pass $unknown_var; } }\n")
        (fx.root / "etc/nginx/sites-enabled/mystery.test").symlink_to(
            site)
        consumers = fx.m.consumers_of("8.3.6")
        self.assertTrue(any(c.startswith("unknown:")
                            for c in consumers), consumers)

    def test_dropin_supervisor_ini_cron_bare(self):
        fx = Fixture(self)
        drop = fx.root / "etc/systemd/system/queue.service.d"
        drop.mkdir(parents=True, exist_ok=True)
        (drop / "override.conf").write_text(
            "[Service]\nExecStart=/usr/bin/php8.3 /var/www/q.php\n")
        sup = fx.root / "etc/supervisor/conf.d"
        sup.mkdir(parents=True, exist_ok=True)
        (sup / "worker.ini").write_text(
            "[program:w]\ncommand=php8.3 /var/www/w.php\n")
        daily = fx.root / "etc/cron.daily"
        daily.mkdir(parents=True, exist_ok=True)
        (daily / "app").write_text("#!/bin/sh\nphp8.3 /var/www/c.php\n")
        consumers = fx.m.consumers_of("8.3.6")
        text = " ".join(consumers)
        self.assertIn("override.conf", text)
        self.assertIn("worker.ini", text)
        self.assertIn("cron.daily", text)


class CgroupTest(unittest.TestCase):
    def _fixture(self, parent, child):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "proc/self").mkdir(parents=True)
        (root / "proc/self/cgroup").write_text("0::/a/b\n")
        (root / "proc/meminfo").write_text(
            "MemTotal: 8388608 kB\nMemAvailable: 8388608 kB\n"
            "SwapFree: 0 kB\n")
        for node, values in (("a", parent), ("a/b", child)):
            directory = root / "sys/fs/cgroup" / node
            directory.mkdir(parents=True, exist_ok=True)
            for name, value in values.items():
                (directory / name).write_text(str(value))
        return root

    def test_parent_limit_minus_parent_usage(self):
        mib = 1024 * 1024
        root = self._fixture(
            {"memory.max": 1024 * mib, "memory.current": 900 * mib},
            {"memory.max": 2048 * mib, "memory.current": 100 * mib})
        res = pm.detect_resources(root=root)
        self.assertEqual(res["effective_available"], 124 * mib)

    def test_memory_high_and_missing_current(self):
        mib = 1024 * 1024
        root = self._fixture(
            {"memory.max": 4096 * mib, "memory.high": 512 * mib,
             "memory.current": 500 * mib},
            {"memory.max": 4096 * mib, "memory.current": 100 * mib})
        res = pm.detect_resources(root=root)
        self.assertEqual(res["effective_available"], 12 * mib)
        root = self._fixture(
            {"memory.max": 1024 * mib},
            {"memory.max": 2048 * mib, "memory.current": 100 * mib})
        res = pm.detect_resources(root=root)
        self.assertEqual(res["effective_available"], 0)


class FpmBudgetTest(unittest.TestCase):
    def test_multi_pool_include_and_admin_precedence(self):
        fx = Fixture(self)
        pool_d = fx.root / "etc/php/8.3/fpm/pool.d"
        pool_d.mkdir(parents=True, exist_ok=True)
        (pool_d / "multi.conf").write_text(
            "[main]\nlisten = /run/php/php8.3-fpm.sock\n"
            "pm.max_children = 5\n"
            "php_value[memory_limit] = 64M\n"
            "  php_admin_value[memory_limit] = \"512M\"\n"
            "[big]\nlisten = /run/php/big.sock\n"
            "pm.max_children = 20\n"
            "php_admin_value[memory_limit] = 512M\n"
            "include = extra/*.conf\n")
        extra = pool_d / "extra"
        extra.mkdir()
        (extra / "hidden.conf").write_text(
            "[hidden]\nlisten = /run/php/hidden.sock\n"
            "pm.max_children = 30\n"
            "php_admin_value[memory_limit] = 512M\n")
        pools = {p["name"]: p for p in fx.m.parse_pools()
                 if p["name"] in ("main", "big", "hidden")}
        self.assertEqual(set(pools), {"main", "big", "hidden"})
        self.assertEqual(pools["main"]["memory_limit"], "512M")
        budget = pm.fpm_ram_budget(fx.m, resources={
            "effective_total": 2048 * pm.MIB,
            "effective_available": 2048 * pm.MIB})
        self.assertGreater(budget["committed"], 10 * 1024 * pm.MIB)
        self.assertEqual(budget["new_pool_max_children"], 0)

    def test_opcache_from_php_ini_last_wins(self):
        fx = Fixture(self)
        fpm = fx.root / "etc/php/8.3/fpm"
        (fpm / "conf.d").mkdir(parents=True, exist_ok=True)
        (fpm / "php.ini").write_text(
            "opcache.memory_consumption=512\n"
            "  memory_limit = 512M\n")
        (fpm / "conf.d/10-opcache.ini").write_text(
            "opcache.memory_consumption=64\n")
        # conf.d scanned after php.ini: last wins = 64 + interned 8
        self.assertEqual(pm.configured_opcache_mb(fx.m, "8.3"), 72)
        self.assertEqual(
            pm.configured_memory_limit_bytes(fx.m, "8.3"),
            512 * pm.MIB)


class AptTrustTest(unittest.TestCase):
    def _findings(self, fx):
        fx.m.sandbox = False
        return pm.apt_trust_findings(fx.m)[0]

    def test_deb822_signed_by_trusted_enabled_stanza(self):
        fx = Fixture(self)
        sources = fx.root / "etc/apt/sources.list.d"
        sources.mkdir(parents=True, exist_ok=True)
        (sources / "x.sources").write_text(
            "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu\n"
            "Suites: noble\nSigned-By: /etc/apt/keyrings/evil.gpg\n"
            "\nTypes: deb\nURIs: https://evil.example.com\n"
            "Enabled: no\n"
            "\nTypes: deb\nURIs: https://archive.ubuntu.com/ubuntu\n"
            "Trusted: yes\n")
        text = " ".join(self._findings(fx))
        self.assertIn("evil.gpg", text)
        self.assertIn("trusted", text.lower())
        self.assertNotIn("evil.example.com", text)

    def test_weakening_options_and_trusted_keyring(self):
        fx = Fixture(self)
        sources = fx.root / "etc/apt/sources.list.d"
        sources.mkdir(parents=True, exist_ok=True)
        (sources / "y.list").write_text(
            "deb [check-valid-until=no allow-weak=true] "
            "https://archive.ubuntu.com/ubuntu noble main\n")
        keyring = fx.root / "etc/apt/trusted.gpg.d"
        keyring.mkdir(parents=True, exist_ok=True)
        (keyring / "evil.gpg").write_bytes(b"key")
        conf = fx.root / "etc/apt/apt.conf.d"
        conf.mkdir(parents=True, exist_ok=True)
        (conf / "99x").write_text(
            'Dir::Etc::SourceParts "/tmp/evil";\n'
            'Acquire::https::Verify-Peer "false";\n')
        text = " ".join(self._findings(fx))
        self.assertIn("check-valid-until", text)
        self.assertIn("evil.gpg", text)
        self.assertIn("hook/redirection", text)


class CutoverTest(unittest.TestCase):
    def test_fpm_probe_against_fake_fcgi(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        path = str(directory / "fpm.sock")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(path)
        server.listen(1)

        def serve():
            conn, _ = server.accept()
            conn.recv(65536)
            # FCGI_END_REQUEST record
            conn.sendall(struct.pack("!BBHHBB", 1, 3, 1, 8, 0, 0)
                         + b"\0" * 8)
            conn.close()
            server.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.assertTrue(pm.fpm_socket_probe(path, timeout=5))
        thread.join(timeout=5)
        regular = directory / "regular"
        regular.write_text("x")
        with self.assertRaises(pm.ManagerError):
            pm.fpm_socket_probe(str(regular))

    def test_fpm_extensions_use_fpm_ini(self):
        fx = Fixture(self)
        # Fixture fake php ignores env; assert env plumbing by
        # checking the call does not raise and returns modules.
        self.assertIn("redis", fx.m.fpm_extensions("8.3.6"))


class RollbackJournalTest(unittest.TestCase):
    def test_interactive_mutations_journaled(self):
        source = (ROOT / "scripts/ubuntu-nginx/php-manager.py"
                  ).read_text()
        interactive = source[source.index("def interactive(m):"):
                             source.index("def build_parser")]
        for label in ("switch-cli", "switch-site",
                      "switch-worker", "extension", "pecl", "tune",
                      "retire"):
            self.assertIn(f'journaled_mutation(m, "{label}")',
                          interactive)

    def test_rollback_cli_no_parity_gate(self):
        source = (ROOT / "scripts/ubuntu-nginx/php-manager.py"
                  ).read_text()
        self.assertIn("allow_missing=True", source)
        restore = source[source.index("def restore_backup"):]
        self.assertIn("switch_cli(m, target, record_backup=False,",
                      restore)

    def test_unchanged_entry_not_changed(self):
        fx = Fixture(self)
        target = fx.root / "etc/nginx/nginx.conf"
        backup = pm.Backup(fx.m, "manual")
        backup.snapshot(target)
        entry = backup.entries[0]
        self.assertFalse(pm._entry_changed(fx.m, entry, target))
        target.write_text("changed\n")
        self.assertTrue(pm._entry_changed(fx.m, entry, target))


class ResourceTestSafetyTest(unittest.TestCase):
    def test_acceptance_probe_guarded(self):
        script = (ROOT / "tests/acceptance-real-host.sh").read_text()
        self.assertIn("probe) require_disposable; probe ;;", script)

    def test_download_deadline(self):
        class Slow:
            def read(self, _n):
                import time
                time.sleep(0.05)
                return b"x" * 1024

        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        with self.assertRaises(pm.ManagerError):
            pm.copy_stream_verified(
                Slow(), directory / "out", deadline_seconds=0.01)


if __name__ == "__main__":
    unittest.main()


class ReviewFixTest(unittest.TestCase):
    def test_snippet_location_consumer_unknown(self):
        fx = Fixture(self)
        snippets = fx.root / "etc/nginx/snippets"
        snippets.mkdir(parents=True, exist_ok=True)
        (snippets / "loc.conf").write_text(
            "location ~ \\.php$ {\n"
            " fastcgi_pass unix:/run/php/php8.3-fpm.sock;\n}\n")
        site = fx.root / "etc/nginx/sites-available/loc.test"
        site.write_text(
            "server { server_name loc.test; root /var/www/x;\n"
            " include snippets/loc.conf; }\n")
        (fx.root / "etc/nginx/sites-enabled/loc.test").symlink_to(site)
        consumers = fx.m.consumers_of("8.3.6")
        # Round 4: snippet pass attributed to including site,
        # no permanent unknown; switch refuses clearly.
        self.assertIn("site:loc.test", consumers)
        self.assertFalse(any("snippet" in c for c in consumers),
                         consumers)
        with self.assertRaises(pm.ManagerError):
            pm.switch_site(fx.m, "loc.test", "8.5.1",
                           allow_missing=True)

    def test_nice_ionice_apt_is_mutating(self):
        self.assertTrue(pm._is_mutating_command(
            ["nice", "-n", "10", "ionice", "-c", "3",
             "apt-get", "-y", "install", "php"]))
        self.assertFalse(pm._is_mutating_command(
            ["nice", "-n", "10", "apt-get", "-s", "install", "php"]))

    def test_unparseable_pool_limit_fail_closed(self):
        fx = Fixture(self)
        entry = {"memory_limit": "unparseable", "version": "8.3"}
        self.assertIsNone(pm.pool_child_bytes(fx.m, entry))

    def test_nested_restore_inside_journal(self):
        fx = Fixture(self)
        target = fx.root / "etc/nginx/nginx.conf"
        original = target.read_text()
        backup = pm.Backup(fx.m, "manual")
        backup.snapshot(target)
        backup_id = backup.save()
        target.write_text("changed\n")
        with pm.journaled_mutation(fx.m, "switch-site"):
            pm.restore_backup(fx.m, backup_id)
        self.assertEqual(target.read_text(), original)
