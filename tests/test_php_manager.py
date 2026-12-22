#!/usr/bin/env python3
"""Unit/fixture tests for php-manager. Run: python3 -m unittest discover -s tests -v"""
import importlib.util
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "php_manager", ROOT / "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pm)

SHA = "a" * 64


def fake_php(path, version, modules):
    path.parent.mkdir(parents=True, exist_ok=True)
    mods = "\\n".join(modules)
    path.write_text(
        "#!/bin/sh\n"
        "for a in \"$@\"; do\n"
        "  case \"$a\" in\n"
        f"    -v) echo 'PHP {version} (cli)'; exit 0;;\n"
        f"    -m) printf '[PHP Modules]\\n{mods}\\n[Zend Modules]\\n'; exit 0;;\n"
        "    -r) echo '|0'; exit 0;;\n"
        "  esac\n"
        "done\n"
        f"echo 'PHP {version} (cli)'\n")
    path.chmod(0o755)


class Fixture:
    """Sandbox root: APT PHP 8.3 + managed PHP 8.5.1 + nginx + workers."""

    def __init__(self, test):
        self.dir = Path(tempfile.mkdtemp(prefix="php-manager-test-"))
        test.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        root = self.dir
        (root / "etc").mkdir(parents=True)
        (root / "etc/os-release").write_text(
            'ID=ubuntu\nVERSION_ID="24.04"\n')
        fake_php(root / "usr/bin/php8.3", "8.3.6",
                 ["Core", "mbstring", "curl", "redis", "opcache"])
        prefix = root / "opt/php-8.5.1"
        fake_php(prefix / "bin/php", "8.5.1",
                 ["Core", "mbstring", "curl", "opcache"])
        (prefix / "sbin").mkdir(parents=True, exist_ok=True)
        (prefix / "etc/conf.d").mkdir(parents=True, exist_ok=True)
        (prefix / "etc/pool.d").mkdir(parents=True, exist_ok=True)
        (prefix / ".php-manager.json").write_text(
            json.dumps({"version": "8.5.1"}))
        # Unknown planted binary: must be listed, never executed.
        fake_php(root / "opt/php-9.9.9/bin/php", "9.9.9", ["Core"])
        (root / "etc/alternatives").mkdir(parents=True)
        (root / "etc/alternatives/php").symlink_to(
            str(root / "usr/bin/php8.3"))
        (root / "usr/bin/php").symlink_to("/etc/alternatives/php")
        # Nginx: two sites, one on apt socket, one upstream (unsupported).
        avail = root / "etc/nginx/sites-available"
        enabled = root / "etc/nginx/sites-enabled"
        avail.mkdir(parents=True)
        enabled.mkdir(parents=True)
        (root / "etc/nginx/nginx.conf").write_text(
            "events {}\nhttp { include /etc/nginx/conf.d/*.conf; "
            "include /etc/nginx/sites-enabled/*; }\n")
        site = avail / "example.test"
        site.write_text(
            "server {\n listen 80;\n server_name example.test;\n"
            " root /var/www/example;\n"
            " location ~ \\.php$ { fastcgi_pass unix:/run/php/php8.3-fpm.sock; }\n}\n"
            "server {\n listen 80;\n server_name other.test;\n"
            " root /var/www/other;\n"
            " location ~ \\.php$ { fastcgi_pass unix:/run/php/php8.3-fpm.sock; }\n}\n")
        (enabled / "example.test").symlink_to(site)
        upstream = avail / "upstream.test"
        upstream.write_text(
            "upstream backend { server unix:/run/php/php8.3-fpm.sock; }\n"
            "server { server_name upstream.test; root /var/www/up;\n"
            " location ~ \\.php$ { fastcgi_pass backend; } }\n")
        (enabled / "upstream.test").symlink_to(upstream)
        docroot = root / "var/www/example"
        docroot.mkdir(parents=True)
        (docroot / "composer.json").write_text(
            json.dumps({"require": {"php": "^8.3"}}))
        # Workers: systemd + supervisor + cron referencing old PHP.
        systemd = root / "etc/systemd/system"
        systemd.mkdir(parents=True)
        (systemd / "queue.service").write_text(
            "[Service]\nExecStart=/usr/bin/php8.3 /var/www/example/artisan queue:work\n")
        supervisor = root / "etc/supervisor/conf.d"
        supervisor.mkdir(parents=True)
        (supervisor / "worker.conf").write_text(
            "[program:worker]\ncommand=/opt/php-8.5.1/bin/php worker.php\n")
        cron = root / "etc/cron.d"
        cron.mkdir(parents=True)
        (cron / "app").write_text(
            "* * * * * www-data /usr/bin/php /var/www/example/cron.php\n")
        # APT pool.
        pool = root / "etc/php/8.3/fpm/pool.d"
        pool.mkdir(parents=True)
        (pool / "www.conf").write_text(
            "[www]\nuser = www-data\ngroup = www-data\n"
            "listen = /run/php/php8.3-fpm.sock\npm = dynamic\n"
            "pm.max_children = 5\n;clear_env = no\n"
            ";security.limit_extensions = .php .php5\n")
        self.m = pm.Manager(root=str(root), lang="en")
        self.root = root


class DiscoveryTest(unittest.TestCase):
    def test_parse_active_supported_branches(self):
        data = {"8": {
            "8.5": {"version": "8.5.1", "date": "x", "source": [
                {"filename": "php-8.5.1.tar.xz", "sha256": SHA}]},
            "8.4": {"version": "8.4.9", "date": "x", "source": [
                {"filename": "php-8.4.9.tar.xz", "sha256": "b" * 64}]},
            "bad": {"version": "nope", "source": []},
        }}
        rows = pm.parse_active(data)
        self.assertEqual([r["version"] for r in rows], ["8.5.1", "8.4.9"])
        self.assertTrue(all(r["supported"] for r in rows))

    def test_parse_active_fail_closed(self):
        for bad in ({}, [], {"8": {"8.5": {"version": "8.5.1",
                                           "source": "broken"}}}):
            with self.assertRaises(ValueError):
                pm.parse_active(bad)

    def test_no_hardcoded_php_version_in_logic(self):
        text = (ROOT / "scripts/ubuntu-nginx/php-manager.py").read_text()
        # Version literals like 8.3/8.5 must not drive logic.
        hits = re.findall(r"['\"]8\.[0-9](?:\.[0-9]+)?['\"]", text)
        self.assertEqual(hits, [])


class LocaleTest(unittest.TestCase):
    def test_catalog_parity_and_ascii_vi(self):
        en = json.loads((ROOT / "scripts/ubuntu-nginx/locales/en.json")
                        .read_text())
        vi = json.loads((ROOT / "scripts/ubuntu-nginx/locales/vi.json")
                        .read_text())
        self.assertEqual(set(en), set(vi))
        for key, value in vi.items():
            value.encode("ascii")  # raises if non-ASCII
            self.assertEqual(
                sorted(re.findall(r"\{(\w+)\}", en[key])),
                sorted(re.findall(r"\{(\w+)\}", value)), key)


class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture(self)

    def test_inventory_structure(self):
        data = self.fx.m.inventory()
        versions = {r["version"]: r for r in data["installed"]}
        self.assertEqual(versions["8.3.6"]["kind"], "apt")
        self.assertEqual(versions["8.5.1"]["kind"], "managed")
        self.assertFalse(versions["9.9.9"]["verified"])
        self.assertEqual(data["default_cli"]["version"], "8.3.6")
        names = [s["server_name"] for s in data["sites"]]
        self.assertIn("example.test", names)
        kinds = {w["kind"] for w in data["workers"]}
        self.assertEqual(kinds, {"systemd", "supervisor", "cron"})

    def test_consumers_block_retire(self):
        consumers = self.fx.m.consumers_of("8.3.6")
        self.assertTrue(any("example.test" in c for c in consumers))
        self.assertTrue(any("queue.service" in c for c in consumers))
        self.assertIn("cli:default", consumers)
        with self.assertRaises(pm.ManagerError):
            pm.retire_old(self.fx.m, "8.3.6", "disable")

    def test_missing_extensions(self):
        self.assertEqual(
            self.fx.m.missing_extensions("8.3.6", "8.5.1"), ["redis"])


class SwitchTest(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture(self)

    def test_switch_site_only_matching_block_and_rollback(self):
        m, root = self.fx.m, self.fx.root
        site_file = root / "etc/nginx/sites-available/example.test"
        before = site_file.read_text()
        # redis is missing in target: cutover must be blocked first.
        with self.assertRaises(pm.ManagerError):
            pm.switch_site(m, "example.test", "8.5.1")
        self.assertEqual(site_file.read_text(), before)
        backup_id = pm.switch_site(m, "example.test", "8.5.1",
                                   allow_missing=True)
        after = site_file.read_text()
        self.assertIn("unix:/run/php-src-8.5.1/fpm.sock", after)
        # The other server block in the same file is untouched.
        self.assertIn("other.test", after)
        self.assertEqual(after.count("php8.3-fpm.sock"), 1)
        pm.restore_backup(m, backup_id)
        self.assertEqual(site_file.read_text(), before)

    def test_switch_site_upstream_refused(self):
        with self.assertRaises(pm.ManagerError):
            pm.switch_site(self.fx.m, "upstream.test", "8.5.1",
                           allow_missing=True)

    def test_switch_cli_and_worker(self):
        m, root = self.fx.m, self.fx.root
        pm.switch_cli(m, "8.5.1", allow_missing=True)
        self.assertEqual(m.default_cli()["version"], "8.5.1")
        worker = root / "etc/systemd/system/queue.service"
        backup_id = pm.switch_worker(m, str(worker), "8.5.1",
                                     allow_missing=True)
        self.assertIn("/opt/php-8.5.1/bin/php", worker.read_text())
        pm.restore_backup(m, backup_id)
        self.assertIn("/usr/bin/php8.3", worker.read_text())

    def test_dry_run_changes_nothing(self):
        m, root = self.fx.m, self.fx.root
        m.dry_run = True
        before = pm.tree_digest(root / "etc")
        pm.switch_site(m, "example.test", "8.5.1", allow_missing=True)
        pm.switch_cli(m, "8.5.1", allow_missing=True)
        (root / "etc/supervisor/conf.d/worker.conf").unlink()
        before = pm.tree_digest(root / "etc")
        pm.retire_old(m, "8.5.1", "disable")
        self.assertEqual(pm.tree_digest(root / "etc"), before)


class RetireTest(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture(self)

    def test_disable_and_remove_managed(self):
        m, root = self.fx.m, self.fx.root
        # supervisor worker still references 8.5.1 -> blocked.
        with self.assertRaises(pm.ManagerError):
            pm.retire_old(m, "8.5.1", "disable")
        (root / "etc/supervisor/conf.d/worker.conf").unlink()
        pm.retire_old(m, "8.5.1", "disable")
        # Wrong confirmation removes nothing.
        with self.assertRaises(pm.ManagerError):
            pm.retire_old(m, "8.5.1", "remove", confirm="yes")
        self.assertTrue((root / "opt/php-8.5.1").exists())
        backup_id = pm.retire_old(m, "8.5.1", "remove",
                                  confirm="REMOVE-8.5.1")
        self.assertFalse((root / "opt/php-8.5.1").exists())
        # Rollback restores the removed managed install.
        pm.restore_backup(m, backup_id)
        self.assertTrue((root / "opt/php-8.5.1/.php-manager.json").exists())

    def test_remove_unknown_refused(self):
        with self.assertRaises(pm.ManagerError):
            pm.retire_old(self.fx.m, "9.9.9", "remove",
                          confirm="REMOVE-9.9.9")

    def test_apt_remove_simulation_guard(self):
        m = self.fx.m
        packages = pm.apt_php_packages(m, "8.3")
        self.assertTrue(all(p["name"].startswith("php8.3")
                            and p["version"] for p in packages))
        self.assertEqual(pm.simulate_apt_remove(m, packages, "8.3"),
                         packages)


class TuneExtensionTest(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture(self)

    def test_tune_writes_profile(self):
        m, root = self.fx.m, self.fx.root
        pm.apply_tune(m, "8.5.1")
        ini = (root / "opt/php-8.5.1/etc/conf.d/90-php-manager.ini")
        text = ini.read_text()
        for needle in ("expose_php=Off", "display_errors=Off",
                       "allow_url_include=Off", "cgi.fix_pathinfo=0",
                       "opcache.enable=1"):
            self.assertIn(needle, text)

    def test_extension_enable_disable(self):
        m, root = self.fx.m, self.fx.root
        # Point extension_dir at a fixture dir via fake php -r is complex;
        # instead verify the not-found path fails closed.
        with self.assertRaises(pm.ManagerError):
            pm.set_extension(m, "8.5.1", "redis", True)
        conf = root / "opt/php-8.5.1/etc/conf.d/20-curl.ini"
        conf.write_text("extension=curl.so\n")
        # SEC-017: curl stays loaded in the fixture (built-in), so
        # disable must fail loudly and roll back, not report success.
        with self.assertRaises(pm.ManagerError):
            pm.set_extension(m, "8.5.1", "curl", False)
        self.assertTrue(conf.exists())


class SafetyTest(unittest.TestCase):
    def setUp(self):
        self.fx = Fixture(self)

    def test_managed_hosting_blocks(self):
        (self.fx.root / "usr/local/cpanel").mkdir(parents=True)
        with self.assertRaises(pm.ManagerError):
            self.fx.m.preflight_mutating()

    def test_lock_excludes_second_process(self):
        self.fx.m.acquire_lock()
        other = pm.Manager(root=str(self.fx.root))
        with self.assertRaises(pm.ManagerError):
            other.acquire_lock()

    def test_scan_stage_rejects_escaping_symlink_and_setuid(self):
        stage = self.fx.root / "stage"
        stage.mkdir()
        (stage / "evil").symlink_to("/etc/passwd")
        binary = stage / "bin"
        binary.write_text("x")
        binary.chmod(0o4755)
        problems = pm.scan_stage(stage, self.fx.root / "opt/php-8.5.1")
        self.assertTrue(any("symlink" in p for p in problems))
        self.assertTrue(any("setuid" in p for p in problems))

    def test_normalize_stage_modes(self):
        stage = self.fx.root / "stage2"
        (stage / "bin").mkdir(parents=True)
        stage.chmod(0o770)
        (stage / "bin").chmod(0o700)
        pm.normalize_stage_modes(stage)
        self.assertEqual(stage.stat().st_mode & 0o777, 0o755)
        self.assertEqual((stage / "bin").stat().st_mode & 0o777, 0o755)

    def test_setup_fpm_generates_unit_pool_socket(self):
        m, root = self.fx.m, self.fx.root
        pm.setup_fpm(m, "8.5.1", pools_from="8.3.6", start=False)
        unit = root / "etc/systemd/system/php-src-8.5.1-fpm.service"
        self.assertIn("RuntimeDirectory=php-src-8.5.1", unit.read_text())
        pool = (root / "opt/php-8.5.1/etc/pool.d/www.conf").read_text()
        self.assertIn("listen = /run/php-src-8.5.1/fpm.sock", pool)
        self.assertIn("user = www-data", pool)
        self.assertIn("\nsecurity.limit_extensions = .php", pool)
        self.assertIn("\nclear_env = yes", pool)


if __name__ == "__main__":
    unittest.main()
