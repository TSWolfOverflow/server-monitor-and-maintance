import contextlib
import hashlib
import importlib.util
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
  "php_manager", Path(__file__).resolve().parents[1] /
  "scripts/ubuntu-nginx/php-manager.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def release(version):
  return {"version": version, "source": [{
    "filename": f"php-{version}.tar.xz", "sha256": "a" * 64}]}


class ManagerTests(unittest.TestCase):
  def setUp(self):
    self.raw = {"8": {"8.4": release("8.4.29"), "8.6": release("8.6.1")},
                "9": {"9.0": release("9.0.2")}}
    self.rows = m.parse_active(self.raw)

  def test_future_branch_and_latest(self):
    self.assertEqual(m.choice(self.rows, "latest")["version"], "9.0.2")
    self.assertEqual(m.choice(self.rows, "8")["version"], "8.6.1")
    self.assertEqual(m.choice(self.rows, "8.4")["version"], "8.4.29")
    self.assertEqual(m.choice(self.rows, "8.6.1")["version"], "8.6.1")

  def test_unsupported_exact_and_bad_input(self):
    for target in ("8.4.28", "../../etc", "3", "8.6; ls"):
      with self.assertRaises(m.ManagerError):
        m.choice(self.rows, target)

  def test_malformed_release_rejected(self):
    for value in ({}, {"8": {"8.4": release("9.0.1")}},
                  {"8": {"8.4": {"version": "8.4.1", "source": [
                    {"filename": "php-8.4.1.tar.xz", "sha256": "bad"}]}}}):
      with self.assertRaises(ValueError):
        m.parse_active(value)

  def test_redirect_rejects_foreign_origin(self):
    handler = m._https_only_redirect()
    for url in ("http://www.php.net/a", "https://www.php.net.evil.test/a",
                "https://www.php.net@evil.test/a", "https://127.0.0.1/a"):
      with self.assertRaises(m.ManagerError):
        handler.redirect_request(None, None, 302, "", {}, url)

  def test_verify_download(self):
    with tempfile.TemporaryDirectory() as root:
      archive = Path(root) / "php.tar.xz"
      data = b"source"
      m.copy_stream_verified(io.BytesIO(data), archive, hashlib.sha256(data).hexdigest())
      self.assertEqual(archive.read_bytes(), data)

  def test_bad_checksum_deleted(self):
    with tempfile.TemporaryDirectory() as root:
      archive = Path(root) / "php.tar.xz"
      with self.assertRaises(m.ManagerError):
        m.copy_stream_verified(io.BytesIO(b"wrong"), archive, "a" * 64)
      self.assertFalse(archive.exists())

  def test_download_cap_deleted(self):
    with tempfile.TemporaryDirectory() as root:
      archive = Path(root) / "php.tar.xz"
      with self.assertRaises(m.ManagerError):
        m.copy_stream_verified(io.BytesIO(b"too long"), archive, max_size=2)
      self.assertFalse(archive.exists())

  def test_memory_gate(self):
    res = {"effective_available": 512*m.MIB, "effective_total": m.GIB,
           "cpus_effective": 1}
    self.assertFalse(m.resource_budget(res, requested_jobs=1)["ok"])
    res["effective_available"] = 1024*m.MIB
    budget = m.resource_budget(res, requested_jobs=1)
    self.assertTrue(budget["ok"])
    self.assertEqual(budget["jobs"], 1)
    self.assertEqual(budget["cpu_quota_percent"], 50)
    self.assertLessEqual(budget["memory_max"], res["effective_available"] - budget["reserve"])

  def test_scope_must_be_enforced(self):
    with tempfile.TemporaryDirectory() as root:
      proc = Path(root) / "self-cgroup"
      proc.write_text("0::/\n")
      self.assertTrue(m.verify_scope_limits({"unit": "example.scope"}, root, proc))

  def test_scope_memory_limits_aligned_before_request(self):
    for page in (4096, 65536):
      with self.subTest(page=page), patch.object(m.os, "sysconf", return_value=page):
        requested = 928*m.MIB + 123
        argv, expected = m._scope_plan(None, {"memory_max": requested},
                                        "example.scope", 60, None)
        self.assertEqual(expected["memory_max"], requested // page * page)
        self.assertEqual(expected["memory_high"], (expected["memory_max"]*4//5)//page*page)
        self.assertIn(f"MemoryMax={expected['memory_max']}", argv)
        self.assertIn(f"MemoryHigh={expected['memory_high']}", argv)
        self.assertLessEqual(expected["memory_max"], requested)
        if page == 4096:
          self.assertEqual(expected["memory_high"], 778461184)

  def test_whole_block_device_partition_and_whole_disk(self):
    for disk, part in (("sda", "sda2"), ("nvme0n1", "nvme0n1p2")):
      with self.subTest(disk=disk), tempfile.TemporaryDirectory() as root:
        root = Path(root)
        sysfs = root / "dev" / "block"
        sysfs.mkdir(parents=True)
        disk_dir = root / "devices" / disk
        part_dir = disk_dir / part
        part_dir.mkdir(parents=True)
        (disk_dir / "dev").write_text("8:0\n")
        (part_dir / "dev").write_text("8:2\n")
        (part_dir / "partition").write_text("2\n")
        (sysfs / "8:0").symlink_to(disk_dir)
        (sysfs / "8:2").symlink_to(part_dir)
        self.assertEqual(m._whole_block_device("8:2", sysfs), "8:0")
        self.assertEqual(m._whole_block_device("8:0", sysfs), "8:0")
        with self.assertRaises(m.ManagerError):
          m._whole_block_device("8:99", sysfs)

  def test_scope_requests_io_for_whole_disk(self):
    from types import SimpleNamespace
    with patch.object(m.os, "stat", return_value=SimpleNamespace(st_dev=os.makedev(8, 2))), \
         patch.object(m.os.path, "exists", side_effect=lambda p: p in ("/dev/block/8:2", "/dev/block/8:0")), \
         patch.object(m, "_whole_block_device", return_value="8:0") as resolve:
      argv, expected = m._scope_plan(None, {"memory_max": 928*m.MIB}, "example.scope", 60, "/var/lib")
      resolve.assert_called_once_with("8:2")
      self.assertEqual(expected["io_device"], "8:0")
      self.assertIn("IOReadBandwidthMax=/dev/block/8:0 64M", argv)
      self.assertIn("IOWriteBandwidthMax=/dev/block/8:0 64M", argv)
      self.assertNotIn("IOReadBandwidthMax=/dev/block/8:2 64M", argv)

  def test_scope_refuses_missing_parent_device_node(self):
    from types import SimpleNamespace
    with patch.object(m.os, "stat", return_value=SimpleNamespace(st_dev=os.makedev(8, 2))), \
         patch.object(m.os.path, "exists", side_effect=lambda p: p == "/dev/block/8:2"), \
         patch.object(m, "_whole_block_device", return_value="8:0"):
      with self.assertRaises(m.ManagerError):
        m._scope_plan(None, {"memory_max": 928*m.MIB}, "example.scope", 60, "/var/lib")

  def test_scope_verify_reported_values_and_fail_closed(self):
    with tempfile.TemporaryDirectory() as root, patch.object(m.os, "sysconf", return_value=4096):
      root = Path(root)
      scope = root / "system.slice/example.scope"
      scope.mkdir(parents=True)
      proc = root / "self-cgroup"
      proc.write_text("0::/system.slice/example.scope\n")
      _, expected = m._scope_plan(None, {"memory_max": 928*m.MIB, "cpu_quota_percent": 50},
                                  "example.scope", 60, None)
      expected["io_device"] = "8:0"
      values = {
        "memory.max": "973078528", "memory.high": "778461184",
        "memory.swap.max": "0", "pids.max": "256", "cpu.max": "50000 100000",
        "io.max": "8:0 rbps=64000000 wbps=64000000 riops=max wiops=max",
      }
      for name, value in values.items():
        (scope / name).write_text(value + "\n")
      self.assertEqual(m.verify_scope_limits(expected, root, proc), [])
      for name, bad in (
        ("memory.high", "778465280"), ("memory.max", "max"),
        ("memory.swap.max", "max"), ("cpu.max", "max 100000"),
        ("pids.max", "max"),
        ("io.max", "8:2 rbps=64000000 wbps=64000000"),
        ("io.max", "8:0 rbps=max wbps=64000000"),
        ("io.max", "8:0 rbps=999999999 wbps=64000000"),
      ):
        with self.subTest(name=name, bad=bad):
          (scope / name).write_text(bad + "\n")
          self.assertTrue(m.verify_scope_limits(expected, root, proc))
          (scope / name).write_text(values[name] + "\n")
      (scope / "io.max").unlink()
      self.assertTrue(m.verify_scope_limits(expected, root, proc))

  def test_dry_run_no_install_or_mutations(self):
    with patch.object(m, "fetch_json", return_value=self.raw), \
         patch.object(m, "install", side_effect=AssertionError("mutated")), \
         patch.object(m, "exclusive", side_effect=AssertionError("lock created")), \
         contextlib.redirect_stdout(io.StringIO()) as output:
      self.assertEqual(m.main(["install", "8.4", "--dry-run"]), 0)
      self.assertIn("8.4.29", output.getvalue())

  def test_no_confirm_no_install(self):
    with patch.object(m, "fetch_json", return_value=self.raw), \
         patch("builtins.input", return_value="n"), \
         patch.object(m, "install", side_effect=AssertionError("mutated")), \
         contextlib.redirect_stdout(io.StringIO()):
      self.assertEqual(m.main(["install", "8.4"]), 0)

  def test_stage_rejects_escaping_symlink(self):
    with tempfile.TemporaryDirectory() as root:
      stage = Path(root) / "stage"
      stage.mkdir()
      (stage / "escape").symlink_to("/etc/passwd")
      with self.assertRaises(m.ManagerError):
        m.secure_copy_tree(stage, Path(root) / "new", Path("/opt/php-8.4.29"))

  def test_stage_rejects_hardlink(self):
    with tempfile.TemporaryDirectory() as root:
      stage = Path(root) / "stage"
      stage.mkdir()
      (stage / "file").write_text("test")
      os.link(stage / "file", stage / "other")
      with self.assertRaises(m.ManagerError):
        m.secure_copy_tree(stage, Path(root) / "new", Path("/opt/php-8.4.29"))

  def test_stage_copy(self):
    with tempfile.TemporaryDirectory() as root:
      stage = Path(root) / "stage"
      stage.mkdir()
      (stage / "file").write_text("test")
      target = Path(root) / "new"
      m.secure_copy_tree(stage, target, Path("/opt/php-8.4.29"))
      self.assertEqual((target / "file").read_text(), "test")

  def test_install_refuses_existing_prefix(self):
    with tempfile.TemporaryDirectory() as root:
      prefix = Path(root) / "php-8.4.29"
      prefix.mkdir()
      (prefix / "keep").write_text("untouched")
      with patch.object(m, "OPT", Path(root)), patch.object(m, "host_gate") as gate:
        with self.assertRaises(m.ManagerError):
          m.install(m.Runner(), m.choice(self.rows, "8.4"))
        gate.assert_not_called()
      self.assertEqual((prefix / "keep").read_text(), "untouched")


if __name__ == "__main__":
  unittest.main()
