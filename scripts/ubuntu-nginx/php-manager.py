#!/usr/bin/env python3

"""Install supported PHP source releases side by side on Ubuntu."""

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path

VERSION_RE = re.compile(r"\d+\.\d+\.\d+\Z")

BRANCH_RE = re.compile(r"\d+\.\d+\Z")

SHA_RE = re.compile(r"[a-fA-F0-9]{64}\Z")

ACTIVE_URL = "https://www.php.net/releases/active.php?json"

DOWNLOAD_URL = "https://www.php.net/distributions/php-{version}.tar.xz"

BUILD_PACKAGES = [
  "build-essential", "pkg-config", "autoconf", "bison", "re2c",
  "xz-utils", "libxml2-dev", "libssl-dev", "libcurl4-openssl-dev",
  "libonig-dev", "libicu-dev", "libzip-dev", "zlib1g-dev",
  "libsqlite3-dev", "libpng-dev", "libjpeg-dev", "libwebp-dev",
  "libfreetype6-dev", "libreadline-dev", "libsodium-dev",
  "libargon2-dev", "libbz2-dev", "libxslt1-dev",
]
CONFIGURE_FLAGS = [
  ("--enable-fpm", True, None),
  ("--with-fpm-user=www-data", True, None),
  ("--with-fpm-group=www-data", True, None),
  ("--enable-mbstring", True, "mbstring"),
  ("--with-openssl", True, "openssl"),
  ("--with-zlib", True, "zlib"),
  ("--with-curl", False, "curl"), ("--enable-intl", False, "intl"),
  ("--enable-bcmath", False, "bcmath"), ("--enable-pcntl", False, "pcntl"),
  ("--enable-sockets", False, "sockets"), ("--enable-soap", False, "soap"),
  ("--enable-exif", False, "exif"), ("--with-zip", False, "zip"),
  ("--with-mysqli=mysqlnd", False, "mysqli"),
  ("--with-pdo-mysql=mysqlnd", False, "pdo_mysql"),
  ("--with-pdo-sqlite", False, "pdo_sqlite"), ("--with-sqlite3", False, "sqlite3"),
  ("--enable-gd", False, "gd"), ("--with-jpeg", False, None),
  ("--with-freetype", False, None), ("--with-webp", False, None),
  ("--with-readline", False, "readline"), ("--with-sodium", False, "sodium"),
  ("--with-password-argon2", False, None), ("--with-bz2", False, "bz2"),
  ("--with-xsl", False, "xsl"), ("--enable-opcache", False, "opcache"),
  ("--enable-ftp", False, "ftp"), ("--with-iconv", False, "iconv"),
]

PANEL_MARKERS = ["/usr/local/cpanel", "/etc/psa", "/usr/local/directadmin",
                 "/usr/local/hestia", "/www/server/panel", "/usr/local/CyberCP",
                 "/etc/cloudpanel", "/usr/local/ispconfig",
                 "/etc/webmin", "/usr/local/runcloud", "/etc/gridpane"]

SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"

def _which(name):
    """Resolve system tools on the fixed system PATH only, never
    the operator's PATH (which may point at writable dirs)."""
    return shutil.which(name, path=SYSTEM_PATH)

def json_loads_safe(raw):
    """json.loads that cannot crash on deeply nested input."""
    try:
        return json.loads(raw)
    except RecursionError as exc:
        raise ValueError("JSON nested too deeply") from exc

def read_capped(path, limit=4 * 1024 * 1024):
    """Read a config file safely: regular file only (FIFO /
    /dev/zero symlink cannot hang or OOM the root process),
    size capped while reading, not by pre-stat."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)  # FIFO must not block open; fstat rejects non-regular
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(f"not a regular file: {path}")
        chunks, total = [], 0
        while total <= limit:
            chunk = os.read(fd, min(1024 * 1024, limit + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > limit:
            raise OSError(f"file too large (>{limit} bytes): {path}")
        return b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        os.close(fd)

class ManagerError(Exception):
    def __init__(self, message, code=4):
        super().__init__(message)
        self.code = code

def _release(branch, version, item, supported):
    if not isinstance(item, dict):
        return None
    for source in item.get("source") or []:
        if not isinstance(source, dict):
            continue
        if source.get("filename") == f"php-{version}.tar.xz":
            sha = source.get("sha256", "")
            if isinstance(sha, str) and SHA_RE.fullmatch(sha):
                return {"branch": branch, "version": version,
                        "sha256": sha.lower(), "date": item.get("date", ""),
                        "supported": supported}
    return None

def parse_active(data):
    """php.net active.php JSON -> supported branch releases, newest first."""
    if not isinstance(data, dict) or not data:
        raise ValueError("active releases: not an object")
    rows = []
    for branches in data.values():
        if not isinstance(branches, dict):
            continue
        for branch, item in branches.items():
            if not BRANCH_RE.fullmatch(str(branch)):
                continue
            version = item.get("version") if isinstance(item, dict) else None
            if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
                continue
            if not version.startswith(branch + "."):
                continue
            row = _release(branch, version, item, True)
            if row:
                rows.append(row)
    if not rows:
        raise ValueError("active releases: no usable branch records")
    rows.sort(key=lambda r: version_key(r["version"]), reverse=True)
    return rows

class _AllowlistRedirect(urllib.request.HTTPRedirectHandler):
    """SEC-032: refuse a redirect outside the allowlist in
    redirect_request, i.e. before urllib issues the next HTTP
    request. Checking geturl() after urlopen is too late: the
    request to the foreign/internal target has already happened."""

    def __init__(self, prefixes):
        super().__init__()
        self.prefixes = tuple(prefixes)

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith(self.prefixes):
            raise ManagerError(
                f"Refusing redirect outside allowlist: {newurl}", 5)
        return super().redirect_request(
            req, fp, code, msg, headers, newurl)

def _secure_opener(redirect_handler):
    """Opener immune to operator env: no http(s)_proxy routing,
    TLS verified against the system CA bundle only (not
    SSL_CERT_FILE/SSL_CERT_DIR from the environment)."""
    import ssl
    ca = "/etc/ssl/certs/ca-certificates.crt"
    context = ssl.create_default_context(
        cafile=ca if Path(ca).is_file() else None)
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
        redirect_handler)

def _https_only_redirect():
    return _AllowlistRedirect(("https://www.php.net/",))

def fetch_json(url, timeout=20):
    if not url.startswith("https://www.php.net/"):
        raise ManagerError(f"Refusing non-php.net URL: {url}", 5)
    opener = _secure_opener(_https_only_redirect())
    request = urllib.request.Request(url, headers={"User-Agent": "php-manager/1.0"})
    with opener.open(request, timeout=timeout) as response:
        raw = response.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ManagerError("php.net response too large", 5)
    return json_loads_safe(raw.decode("utf-8"))

def version_key(version):
    return tuple(map(int, version.split(".")))

def file_digest(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def tree_size(path):
    total = 0
    root = Path(path)
    if root.is_symlink() or not root.exists():
        return 0
    if root.is_file():
        return root.stat().st_size
    for item in root.rglob("*"):
        info = item.lstat()
        if stat.S_ISREG(info.st_mode):
            total += info.st_size
        elif not (stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)):
            raise ManagerError(f"Special file not allowed: {item}", 4)
    return total

def fsync_dir(path):
    """SEC-014: persist a rename/create in its parent directory."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)

def write_all(fd, data):
    """SEC-014: os.write may write partially; loop until done/EOF error."""
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]

def copy_stream_verified(source, destination, expected_sha256=None,
                         max_size=None, deadline_seconds=None,
                         rate_limit_bps=None):
    """Copy a stream/file with partial-write handling, fsync and a
    post-copy checksum of the destination (SEC-014). Returns
    (size, sha256). ``source`` is a path or a binary file object."""
    digest = hashlib.sha256()
    total = 0
    close_source = False
    if isinstance(source, (str, Path)):
        source = open(source, "rb")
        close_source = True
    destination = Path(destination)
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW, 0o600)
    started = time.monotonic()
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if deadline_seconds is not None and \
                        time.monotonic() - started > deadline_seconds:
                    raise ManagerError(
                        "Download exceeded total deadline "
                        f"({deadline_seconds}s); aborting instead of "
                        "holding the lock indefinitely", 5)
                if rate_limit_bps:
                    expected = total / rate_limit_bps
                    delay = expected - (time.monotonic() - started)
                    if delay > 0:
                        time.sleep(min(delay, 5))
                if max_size is not None and total > max_size:
                    raise ManagerError(
                        f"Download exceeds size cap ({max_size} bytes)", 5)
                digest.update(chunk)
                write_all(out.fileno(), chunk)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    finally:
        if close_source:
            source.close()
    actual = file_digest(destination)
    if actual != digest.hexdigest():
        destination.unlink(missing_ok=True)
        raise ManagerError(
            "Checksum mismatch after secure copy (partial/corrupt write)", 4)
    if expected_sha256 and actual != expected_sha256.lower():
        destination.unlink(missing_ok=True)
        raise ManagerError("Checksum mismatch against expected SHA-256", 4)
    fsync_dir(destination.parent)
    return total, actual

def _space_probe(path):
    probe = Path(path)
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    return probe

def require_space_many(items):
    """SEC-013: aggregate every simultaneous need per filesystem/device
    (build + stage + backup + rollback can coexist on one device), then
    fail closed before mutation. Items: (path, bytes, label)."""
    by_device = {}
    for item in items:
        path, needed, label = item[:3]
        inodes = item[3] if len(item) > 3 else 0
        if not needed and not inodes:
            continue
        probe = _space_probe(path)
        device = probe.stat().st_dev
        slot = by_device.setdefault(
            device, {"probe": probe, "needed": 0, "inodes": 0,
                     "labels": []})
        slot["needed"] += int(needed or 0)
        slot["inodes"] += int(inodes or 0)
        slot["labels"].append(label)
    for slot in by_device.values():
        usage = shutil.disk_usage(slot["probe"])
        free = usage.free
        reserve = max(DISK_RESERVE_MIN, usage.total // 20)
        free_inodes = os.statvfs(slot["probe"]).f_favail
        if slot["inodes"] and free_inodes \
                and free_inodes < slot["inodes"] + 4096:
            raise ManagerError(
                "Insufficient free inodes for "
                + ", ".join(slot["labels"])
                + f": need {slot['inodes'] + 4096}, have "
                f"{free_inodes} on {slot['probe']}", 3)
        if free < slot["needed"] + reserve:
            raise ManagerError(
                "Insufficient disk space for "
                + ", ".join(slot["labels"])
                + f": need {(slot['needed'] + reserve) / 1024 ** 3:.2f} "
                f"GiB free on {slot['probe']}, have "
                f"{free / 1024 ** 3:.2f} GiB", 3)
    return by_device

MIB = 1024 * 1024

BUILD_PEAK_BYTES = 640 * MIB

SERVICE_RESERVE_MIN = 256 * MIB

DISK_RESERVE_MIN = 256 * MIB

def _read_int_file(path):
    try:
        text = Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if text in ("max", ""):
        return None
    try:
        return int(text.split()[0])
    except ValueError:
        return None

def detect_resources(root="/"):
    """CPU/RAM/swap/cgroup/load snapshot. `root` is injectable so
    unit tests can feed fixture /proc + cgroup trees."""
    root = Path(root)
    mem = {}
    try:
        for line in (root / "proc/meminfo").read_text(
                encoding="utf-8").splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                parts = value.split()
                if parts and parts[0].isdigit():
                    mem[key.strip()] = int(parts[0]) * 1024
    except OSError:
        pass
    try:
        affinity = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        affinity = os.cpu_count() or 1
    cgroup = root / "sys/fs/cgroup"
    # SEC-026: limits live on this process's own cgroup and its
    # ancestors, not the hierarchy root. Reading the root made a
    # 256 MiB systemd scope invisible (budget used host RAM).
    own = ""
    try:
        for line in (root / "proc/self/cgroup").read_text(
                encoding="utf-8").splitlines():
            if line.startswith("0::"):
                own = line[3:].strip()
    except OSError:
        pass
    # In a cgroup namespace the path may carry ../ offsets that
    # escape the visible root; clamp them away.
    parts = [part for part in own.split("/")
             if part not in ("", ".", "..")]
    chain = [cgroup.joinpath(*parts[:i])
             for i in range(len(parts), -1, -1)]
    cpu_quota = None
    for node in chain:
        try:
            quota, period = (node / "cpu.max").read_text().split()[:2]
            if quota != "max":
                value = int(quota) / int(period)
                cpu_quota = value if cpu_quota is None else min(
                    cpu_quota, value)
        except (OSError, ValueError):
            pass
    if cpu_quota is None:
        quota = _read_int_file(cgroup / "cpu/cpu.cfs_quota_us")
        period = _read_int_file(cgroup / "cpu/cpu.cfs_period_us")
        if quota and period and quota > 0:
            cpu_quota = quota / period
    mem_limit = None
    mem_current = None
    cgroup_headroom = None
    for node in chain:
        limit = _read_int_file(node / "memory.max")
        high = _read_int_file(node / "memory.high")
        current = _read_int_file(node / "memory.current")
        if mem_current is None and current is not None:
            mem_current = current
        # Headroom is per level: min over the chain of
        # (limit_i - current_i). Taking the parent limit minus
        # the child's usage ignores siblings eating the parent
        # budget and overstates available RAM (item 5).
        for ceiling in (limit, high):
            if ceiling is None:
                continue
            if limit is not None:
                mem_limit = limit if mem_limit is None else min(
                    mem_limit, limit)
            if current is None:
                # Finite ceiling, unknown usage: fail closed
                # for this level instead of assuming empty.
                level_headroom = 0
            else:
                level_headroom = max(0, ceiling - current)
            cgroup_headroom = level_headroom \
                if cgroup_headroom is None else min(
                    cgroup_headroom, level_headroom)
    if mem_limit is None:
        mem_limit = _read_int_file(
            cgroup / "memory/memory.limit_in_bytes")
        mem_current = _read_int_file(
            cgroup / "memory/memory.usage_in_bytes")
        if mem_limit is not None and mem_limit > 1 << 62:
            mem_limit = None
    if mem_limit is None and cpu_quota is None and own \
            and root == Path("/"):
        # Cgroup namespace hides the scope's files (container);
        # ask systemd for this unit's configured limits instead.
        unit = own.rstrip("/").rsplit("/", 1)[-1]
        if unit.endswith((".scope", ".service")):
            try:
                out = subprocess.run(
                    ["systemctl", "show", unit, "-p", "MemoryMax",
                     "-p", "MemoryCurrent",
                     "-p", "CPUQuotaPerSecUSec"],
                    capture_output=True, text=True, timeout=10)
                props = dict(line.split("=", 1) for line in
                             out.stdout.splitlines() if "=" in line)
                value = props.get("MemoryMax", "")
                if value.isdigit() and int(value) < 1 << 62:
                    mem_limit = int(value)
                value = props.get("MemoryCurrent", "")
                if value.isdigit():
                    mem_current = int(value)
                value = props.get("CPUQuotaPerSecUSec", "")
                match = re.fullmatch(r"([0-9.]+)(us|ms|s)", value)
                if match:
                    scale = {"us": 1e-6, "ms": 1e-3, "s": 1.0}
                    cpu_quota = float(match.group(1)) * scale[
                        match.group(2)]
            except (OSError, subprocess.SubprocessError):
                pass
    load = None
    try:
        load = float((root / "proc/loadavg").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    psi = None
    try:
        for line in (root / "proc/pressure/memory").read_text(
                encoding="utf-8").splitlines():
            if line.startswith("some"):
                for field in line.split():
                    if field.startswith("avg10="):
                        psi = float(field[6:])
    except (OSError, ValueError):
        pass
    mem_total = mem.get("MemTotal")
    mem_available = mem.get("MemAvailable", mem_total)
    if cgroup_headroom is None and mem_limit is not None \
            and mem_current is not None:
        # systemd fallback path: only the leaf unit is known.
        cgroup_headroom = max(0, mem_limit - mem_current)
    effective_available = mem_available
    if cgroup_headroom is not None and effective_available is not None:
        effective_available = min(effective_available, cgroup_headroom)
    effective_total = mem_total
    if mem_limit is not None and effective_total is not None:
        effective_total = min(effective_total, mem_limit)
    if effective_available is not None and effective_total is not None:
        effective_available = min(effective_available, effective_total)
    return {
        "cpus_affinity": affinity,
        "cpus_effective": min(affinity, cpu_quota)
        if cpu_quota else float(affinity),
        "mem_total": mem_total,
        "mem_available": mem_available,
        "swap_free": mem.get("SwapFree", 0),
        "cgroup_mem_limit": mem_limit,
        "cgroup_mem_current": mem_current,
        "effective_total": effective_total,
        "effective_available": effective_available,
        "load1": load,
        "psi_mem_avg10": psi,
    }

def resource_budget(resources=None, peak_bytes=BUILD_PEAK_BYTES,
                    requested_jobs=None):
    """Decide build jobs/gate from detected resources.

    Default is always 1 job. Explicit --jobs is capped by effective
    CPUs and by RAM after the service reserve; the cap is reported,
    never silent. Insufficient RAM refuses the build with the
    package alternative instead of risking the OOM killer choosing
    between the compiler and production services."""
    res = resources or detect_resources()
    available = res.get("effective_available")
    total = res.get("effective_total") or available
    if available is None or total is None:
        return {"ok": False, "jobs": 0, "resources": res,
                "reason": "cannot determine available RAM; refusing "
                          "to build blind on a production host"}
    reserve = min(384 * MIB, max(SERVICE_RESERVE_MIN, total // 5))
    usable = available - reserve
    jobs = 1
    capped = None
    if requested_jobs is not None:
        if not 1 <= requested_jobs <= 16:
            raise ManagerError("jobs must be between 1 and 16", 2)
        by_cpu = max(1, int(res["cpus_effective"]))
        by_ram = max(1, usable // peak_bytes) if usable > 0 else 1
        jobs = min(requested_jobs, by_cpu, by_ram)
        if jobs < requested_jobs:
            capped = (f"jobs capped {requested_jobs} -> {jobs} "
                      f"(effective CPUs {res['cpus_effective']:.1f}, "
                      f"usable RAM {usable // MIB} MiB after "
                      f"{reserve // MIB} MiB service reserve)")
    if usable < peak_bytes:
        return {"ok": False, "jobs": 0, "resources": res,
                "reserve": reserve, "usable": usable,
                "reason": (
                    f"insufficient RAM to build safely: "
                    f"{available // MIB} MiB available, "
                    f"{reserve // MIB} MiB reserved for running "
                    f"services, compiler peak estimated "
                    f"{peak_bytes // MIB} MiB. Refusing to build; "
                    "use a trusted APT package update or build on "
                    "another machine and transfer a verified "
                    "artifact. Swap/services will not be touched.")}
    # SEC-026: hard cgroup ceiling sized to the build, not to all
    # usable RAM. One job = one core of CPU quota by default.
    memory_max = min(usable,
                     int(peak_bytes * jobs * 1.25) + 128 * MIB)
    return {"ok": True, "jobs": jobs, "resources": res,
            "reserve": reserve, "usable": usable, "capped": capped,
            "memory_max": memory_max,
            # On <=2 vCPU a 100% quota is the whole machine;
            # cap build CPU so the live website keeps headroom.
            "cpu_quota_percent": min(
                jobs * 100,
                50 if res.get("cpus_effective", 99) <= 2 else 10000),
            "tasks_max": max(256, 128 * jobs)}

def disk_budget(path, needed_bytes, needed_inodes=0):
    """Free bytes + inodes with a production reserve, so a build can
    never fill the filesystem serving websites."""
    probe = _space_probe(path)
    usage = shutil.disk_usage(probe)
    info = os.statvfs(probe)
    reserve = max(DISK_RESERVE_MIN, usage.total // 20)
    return {"probe": str(probe), "free": usage.free,
            "reserve": reserve,
            "free_inodes": info.f_favail,
            "ok": usage.free >= needed_bytes + reserve
            and info.f_favail >= needed_inodes + 10000}

def is_within(path, root):
    try:
        Path(path).resolve(strict=False).relative_to(
            Path(root).resolve(strict=False))
        return True
    except ValueError:
        return False

def missing_packages(m, packages):
    # Some Ubuntu releases rename dev packages; the old name is
    # satisfied by its replacement (apt resolves it on install).
    aliases = {"libfreetype6-dev": "libfreetype-dev"}
    missing = []
    for package in packages:
        candidates = [package, aliases.get(package)]
        satisfied = False
        for candidate in candidates:
            if not candidate:
                continue
            result = m.run(["dpkg-query", "-W", "-f=${Status}", candidate],
                           check=False, capture=True)
            if "install ok installed" in result.stdout:
                satisfied = True
                break
        if not satisfied:
            missing.append(package)
    return missing

def _tree_size_inodes(path):
    size = inodes = 0
    for dirpath, dirnames, filenames in os.walk(path):
        inodes += 1 + len(filenames)
        for name in filenames:
            try:
                size += os.lstat(os.path.join(dirpath, name)).st_size
            except OSError:
                pass
    return size, inodes

def cgroup_enforcement(m):
    """SEC-026: systemd scope properties are not proof of kernel
    enforcement. Controllers must be delegated in this hierarchy;
    otherwise MemoryMax/TasksMax are silently ignored (verified
    in a container with empty cgroup.controllers)."""
    if getattr(m, "_cgroup_checked", None) is not None:
        return m._cgroup_checked
    result = {"enforced": False, "reason": "systemd not running"}
    if _which("systemd-run") and m.systemd_running():
        try:
            controllers = Path(
                "/sys/fs/cgroup/cgroup.controllers").read_text().split()
        except OSError:
            controllers = []
        missing = [c for c in ("memory", "cpu", "pids")
                   if c not in controllers]
        if missing:
            result = {"enforced": False,
                      "reason": "cgroup controllers not delegated "
                                f"({', '.join(missing)} missing); "
                                "scope limits would not be "
                                "enforced by the kernel"}
        else:
            result = {"enforced": True,
                      "io": "io" in controllers,
                      "reason": "controllers delegated: "
                                + " ".join(controllers)}
    m._cgroup_checked = result
    return result

def _whole_block_device(device, sysfs_root="/sys/dev/block"):
    """Resolve a partition to its parent disk using kernel topology."""
    try:
        entry = (Path(sysfs_root) / device).resolve(strict=True)
        if (entry / "partition").exists():
            entry = entry.parent
        result = (entry / "dev").read_text().strip()
    except OSError as exc:
        raise ManagerError(f"Cannot resolve I/O backing device {device}: {exc}") from exc
    if not re.fullmatch(r"[0-9]+:[0-9]+", result):
        raise ManagerError(f"Invalid I/O backing device for {device}: {result!r}")
    return result


def _scope_plan(m, budget, unit, timeout, work_dir):
    """Request page-aligned limits and verify exact kernel values."""
    page = os.sysconf("SC_PAGE_SIZE")
    requested_max = budget.get("memory_max") or BUILD_PEAK_BYTES
    # Align before passing values to systemd, so the request and kernel
    # readback agree without permitting any increase over the budget.
    memory_max = requested_max // page * page
    memory_high = (memory_max * 4 // 5) // page * page
    if memory_high <= 0:
        raise ManagerError("Build memory budget is too small for a cgroup limit.")
    expected = {
        "unit": unit,
        "memory_max": memory_max,
        "memory_high": memory_high,
        "memory_swap_max": 0,
        "cpu_quota_percent": budget.get("cpu_quota_percent", 100),
        "tasks_max": budget.get("tasks_max", 256),
        "io_device": None,
        "io_bps": 64 * MIB,
    }
    props = [
        f"MemoryMax={memory_max}",
        f"MemoryHigh={memory_high}",
        "MemorySwapMax=0",
        f"CPUQuota={budget.get('cpu_quota_percent', 100)}%",
        "CPUWeight=10",
        f"TasksMax={budget.get('tasks_max', 256)}",
        "IOWeight=10",
        f"RuntimeMaxSec={timeout + 60}",
        "KillMode=control-group",
    ]
    # Overlay/tmpfs may have no block device node. Keep the existing
    # conditional bandwidth cap; if a backing block node exists, resolve
    # its whole disk and require that exact disk to be limited in io.max.
    if work_dir:
        dev = os.stat(work_dir).st_dev
        device = f"{os.major(dev)}:{os.minor(dev)}"
        node = f"/dev/block/{device}"
        if os.path.exists(node):
            backing = _whole_block_device(device)
            node = f"/dev/block/{backing}"
            if not os.path.exists(node):
                raise ManagerError(f"I/O backing device node unavailable: {node}")
            props.append(f"IOReadBandwidthMax={node} 64M")
            props.append(f"IOWriteBandwidthMax={node} 64M")
            expected["io_device"] = backing
    argv = ["systemd-run", "--scope", "--collect", "--quiet",
            f"--unit={unit}"]
    for prop in props:
        argv += ["-p", prop]
    return argv + ["--"], expected

def verify_scope_limits(expected, cgroup_root="/sys/fs/cgroup",
                        proc_cgroup="/proc/self/cgroup"):
    """SEC-026: verify, from inside the build scope, that the
    kernel cgroup files carry exactly the requested hard limits.
    Returns a list of problems; empty means verified. Any
    unreadable/missing/mismatched value is a problem (fail
    closed: the build command is never exec'd)."""
    problems = []
    try:
        lines = Path(proc_cgroup).read_text().splitlines()
    except OSError as exc:
        return [f"cannot read {proc_cgroup}: {exc}"]
    rel = None
    for line in lines:
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0":
            rel = parts[2]
    if not rel or rel == "/":
        return ["process is not inside a dedicated cgroup scope"]
    if Path(rel).name != expected.get("unit"):
        problems.append(
            f"cgroup {rel} is not the build scope "
            f"{expected.get('unit')}")
    # Cgroup namespaces may prefix ../ offsets; clamp them like
    # detect_resources does. If the scope is then not visible
    # under cgroup_root, reads fail and verification refuses.
    parts = [part for part in rel.split("/")
             if part not in ("", ".", "..")]
    base = Path(cgroup_root).joinpath(*parts)

    def read(name):
        try:
            return (base / name).read_text().strip()
        except OSError:
            problems.append(f"{name} unreadable in {base}")
            return None

    def check_int(name, want):
        got = read(name)
        if got is not None and got != str(want):
            problems.append(f"{name}={got}, expected {want}")

    check_int("memory.max", expected["memory_max"])
    check_int("memory.high", expected["memory_high"])
    check_int("memory.swap.max", expected["memory_swap_max"])
    check_int("pids.max", expected["tasks_max"])
    cpu_max = read("cpu.max")
    if cpu_max is not None:
        fields = cpu_max.split()
        want_quota = expected["cpu_quota_percent"] * 1000
        # cpu.max is "quota period"; quota/period must equal the
        # requested percent (systemd may scale both fields).
        try:
            quota, period = int(fields[0]), int(fields[1])
            if quota * 100000 != want_quota * period:
                problems.append(
                    f"cpu.max={cpu_max}, expected quota "
                    f"{expected['cpu_quota_percent']}%")
        except (ValueError, IndexError):
            problems.append(f"cpu.max={cpu_max!r} is not a quota")
    if expected.get("io_device"):
        io_max = read("io.max")
        if io_max is not None:
            line = next((ln for ln in io_max.splitlines()
                         if ln.startswith(
                             expected["io_device"] + " ")), None)
            if line is None:
                problems.append(
                    f"io.max has no line for "
                    f"{expected['io_device']}")
            else:
                for key in ("rbps", "wbps"):
                    match = re.search(rf"{key}=(\d+)", line)
                    if not match or not (
                            0 < int(match.group(1))
                            <= expected["io_bps"]):
                        problems.append(
                            f"io.max {key} not capped at "
                            f"{expected['io_bps']}: {line}")
    return problems

def _verify_scope_main(argv):
    """Hidden entry: run inside the build scope, verify its
    cgroup limits, then exec the real build command."""
    try:
        expected = json.loads(argv[0])
        assert argv[1] == "--" and len(argv) > 2
    except (ValueError, IndexError, AssertionError):
        print("SEC-026 scope verification: bad invocation",
              file=sys.stderr)
        return 3
    problems = verify_scope_limits(expected)
    if problems:
        for problem in problems:
            print(f"SEC-026 scope verification failed: {problem}",
                  file=sys.stderr)
        print("Refusing to start build: scope limits are not "
              "proven enforced.", file=sys.stderr)
        return 3
    print(f"[low-resource] scope {expected['unit']} verified "
          f"in-cgroup: memory.max={expected['memory_max'] // MIB}"
          f"MiB memory.swap.max=0 "
          f"cpu_quota={expected['cpu_quota_percent']}% "
          f"pids.max={expected['tasks_max']}"
          + (f" io<={expected['io_bps'] // MIB}MiB/s"
             if expected.get("io_device") else ""))
    cmd = argv[2:]
    os.execvpe(cmd[0], cmd, os.environ)
    return 3

def run_limited(m, argv, cwd=None, env=None, budget=None,
                work_dir=None, quota_bytes=None, quota_inodes=None,
                timeout=21600, label="build", capture=False):
  """One verified cgroup per step; abort on low headroom. No host PID signalling."""
  if not budget or not budget["ok"] or not cgroup_enforcement(m)["enforced"]:
    raise ManagerError("No verified build resource budget")
  unit = f"php-manager-build-{uuid.uuid4().hex[:16]}.scope"
  prefix, expected = _scope_plan(m, budget, unit, timeout, work_dir)
  cmd = prefix + ["nice", "-n", "10", "ionice", "-c", "3",
                  sys.executable, "-I", os.path.abspath(__file__),
                  "_verify-scope", json.dumps(expected), "--"] + list(argv)
  print(f"[build] {label} (one worker, CPU <= {expected['cpu_quota_percent']}%, RAM <= {expected['memory_max']//MIB} MiB)", flush=True)
  started = time.monotonic()
  last_scan = 0
  with tempfile.TemporaryFile(dir=work_dir) as log:
    proc = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=log,
                            stderr=subprocess.STDOUT, start_new_session=True)
    try:
      while proc.poll() is None:
        now = time.monotonic()
        if now - started > timeout:
          raise ManagerError(f"{label} timed out")
        if now - last_scan >= 10:
          last_scan = now
          res = detect_resources()
          if (res.get("effective_available") or 0) < budget["reserve"]:
            raise ManagerError(f"{label}: insufficient available RAM; aborting")
          disk = disk_budget(work_dir, 0)
          if not disk["ok"]:
            raise ManagerError(f"{label}: insufficient free disk/inodes; aborting")
          size, inodes = _tree_size_inodes(work_dir)
          if size + os.fstat(log.fileno()).st_size > quota_bytes or inodes > quota_inodes:
            raise ManagerError(f"{label}: build footprint limit exceeded")
        time.sleep(1)
    except BaseException:
      # Target only the unique scope. Never signal unrelated server PIDs.
      try:
        m.run(["systemctl", "stop", unit], check=False, timeout=30)
      finally:
        if proc.poll() is None:
          proc.terminate()
          try:
            proc.wait(timeout=10)
          except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
      raise
    log.seek(max(0, os.fstat(log.fileno()).st_size - MIB))
    result = log.read(MIB).decode("utf-8", "replace")
  if proc.returncode:
    raise ManagerError(f"{label} failed ({proc.returncode}):\n{result[-4000:]}")
  return subprocess.CompletedProcess(argv, proc.returncode, result if capture else "", "")


ISOLATION_BOOTSTRAP = r"""
import ctypes, json, os, stat, sys
libc = ctypes.CDLL("libc.so.6", use_errno=True)
MS_BIND=4096; MS_REC=16384; MS_PRIVATE=262144; MS_REMOUNT=32
MS_RDONLY=1; MS_NOSUID=2; MS_NODEV=4; MS_NOEXEC=8
def mount(src,tgt,fstype,flags,data=None):
    r=libc.mount(src.encode() if src else None, tgt.encode(),
                 fstype.encode() if fstype else None, flags,
                 data.encode() if data else None)
    if r!=0:
        e=ctypes.get_errno()
        raise OSError(e, "mount %s -> %s: %s" % (src,tgt,os.strerror(e)))
spec=json.loads(sys.argv[1]); cmd=sys.argv[3:]
work=spec["work"]; newroot=spec["rootfs"]
def check_abs(path, what):
    # SEC-031: no traversal, no relative paths in the spec.
    if not path.startswith("/") or ".." in path.split("/"):
        raise OSError(22, "%s path not absolute/clean: %s" % (what,path))
for _p,_w in ((work,"work"),(newroot,"rootfs"),(spec["cwd"],"cwd")):
    check_abs(_p,_w)
for _p in spec.get("ro",[]): check_abs(_p,"ro")
# SEC-031: rootfs must be the private root-owned dir the manager
# created atomically (mkdtemp under /run, mode 0700). Never
# create it here, never chmod it or any parent: mount namespaces
# do not isolate inode permissions, and chmod on a pre-existing
# parent (e.g. /tmp) would change the host (SEC-030).
st=os.lstat(newroot)
if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or (st.st_mode&0o777)!=0o700:
    raise OSError(13, "rootfs is not a private root-owned 0700 dir: "
                  +newroot)
st=os.lstat(work)
if not stat.S_ISDIR(st.st_mode):
    raise OSError(20, "work is not a directory: "+work)
def dirs(path):
    # Create dirs strictly inside newroot (tmpfs by the time this
    # runs). chmod ONLY directories created here; an existing
    # entry is verified (dir, not symlink) and left untouched.
    if path!=newroot and not path.startswith(newroot+"/"):
        raise OSError(22, "dirs outside rootfs: "+path)
    cur=newroot
    for part in [q for q in path[len(newroot):].split("/") if q]:
        cur+="/"+part
        try:
            os.mkdir(cur,0o755)
        except FileExistsError:
            st=os.lstat(cur)
            if not stat.S_ISDIR(st.st_mode):
                raise OSError(20, "rootfs entry not a dir: "+cur)
        else:
            os.chmod(cur,0o755)
def placeholder(path):
    fd=os.open(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW, 0o644)
    os.close(fd)
def mountpoints_under(dst):
    out=[]
    for line in open("/proc/self/mountinfo"):
        f=line.split(" ")
        if len(f)<6: continue
        mp=f[4]
        for esc,ch in (("\\040"," "),("\\011","\t"),("\\012","\n"),
                       ("\\134","\\")):
            mp=mp.replace(esc,ch)
        if mp==dst or mp.startswith(dst+"/"):
            out.append((mp, f[5].split(",")))
    return out
def remount_ro_recursive(dst):
    # SEC-034: MS_BIND|MS_REC copies submounts, but a remount
    # only affects the top mount. Remount every submount RO,
    # then verify from mountinfo that all of them are ro.
    mounts=mountpoints_under(dst)
    if not mounts:
        raise OSError(22, "no mount found at "+dst)
    for mp,_opts in mounts:
        mount(None,mp,None,MS_BIND|MS_REMOUNT|MS_RDONLY|MS_NOSUID|MS_NODEV)
    for mp,opts in mountpoints_under(dst):
        if "ro" not in opts:
            raise OSError(30, "bind mount not read-only: "+mp)
mount(None,"/",None,MS_REC|MS_PRIVATE)
mount("tmpfs",newroot,"tmpfs",MS_NOSUID|MS_NODEV,"mode=755,size=64m")
def bind_ro(src):
    dst=newroot+src
    if os.path.isdir(src): dirs(dst)
    else:
        dirs(os.path.dirname(dst)); placeholder(dst)
    mount(src,dst,None,MS_BIND|MS_REC)
    remount_ro_recursive(dst)
bind_ro("/usr")
for link,target in (("bin","usr/bin"),("lib","usr/lib"),
                    ("lib64","usr/lib64"),("sbin","usr/sbin")):
    os.symlink(target,newroot+"/"+link)
for f in ("/etc/ld.so.cache","/etc/passwd","/etc/group",
          "/etc/nsswitch.conf","/etc/os-release","/etc/localtime"):
    if os.path.exists(f): bind_ro(f)
if os.path.isdir("/etc/alternatives"): bind_ro("/etc/alternatives")
dirs(newroot+"/dev")
mount("tmpfs",newroot+"/dev","tmpfs",MS_NOSUID|MS_NOEXEC,
      "mode=755,size=16m")
for d in ("null","zero","full","random","urandom","tty"):
    p=newroot+"/dev/"+d; placeholder(p)
    # Device nodes stay writable (>/dev/null must work); they
    # are single-device binds, not filesystem trees (SEC-034
    # recursive RO applies to bind_ro trees above).
    mount("/dev/"+d,p,None,MS_BIND)
dirs(newroot+"/dev/pts")
mount("devpts",newroot+"/dev/pts","devpts",MS_NOSUID|MS_NOEXEC,
      "newinstance,ptmxmode=0666,mode=620")
os.symlink("pts/ptmx",newroot+"/dev/ptmx")
dirs(newroot+"/dev/shm")
mount("tmpfs",newroot+"/dev/shm","tmpfs",
      MS_NOSUID|MS_NODEV|MS_NOEXEC,"mode=1777,size=64m")
dirs(newroot+"/proc")
mount("proc",newroot+"/proc","proc",MS_NOSUID|MS_NODEV|MS_NOEXEC,
      "hidepid=2")
dirs(newroot+"/tmp")
mount("tmpfs",newroot+"/tmp","tmpfs",MS_NOSUID|MS_NODEV,
      "mode=1777,size=256m")
for ro in spec.get("ro",[]):
    if os.path.exists(ro): bind_ro(ro)
dirs(newroot+work)
mount(work,newroot+work,None,MS_BIND|MS_REC)
if not mountpoints_under(newroot+work):
    raise OSError(22, "work bind mount missing")
dirs(newroot+"/.old")
import platform
PIVOT_ROOT_NR={"x86_64":155,"i386":217,"i686":217,"aarch64":41,
 "arm64":41,"armv7l":218,"armv6l":218,"riscv64":41,"ppc64le":203,
 "ppc64":203,"s390x":217,"loongarch64":41}
nr=PIVOT_ROOT_NR.get(platform.machine())
if nr is None:
    raise OSError(38,"pivot_root: unsupported architecture "
                  +platform.machine())
if libc.syscall(nr,newroot.encode(),(newroot+"/.old").encode())!=0:
    e=ctypes.get_errno()
    raise OSError(e,"pivot_root: "+os.strerror(e))
os.chdir("/")
# SEC-033: every isolation step is checked; failure is fatal,
# the build command is never exec'd half-isolated.
if libc.umount2(b"/.old",2)!=0:
    e=ctypes.get_errno()
    raise OSError(e,"umount2 /.old: "+os.strerror(e))
os.rmdir("/.old")
if os.path.exists("/.old"):
    raise OSError(5, "old root still present after umount")
os.setgroups([]); os.setgid(spec["gid"]); os.setuid(spec["uid"])
if os.getuid()!=spec["uid"] or os.getgid()!=spec["gid"] or os.getgroups():
    raise OSError(1, "privilege drop did not take effect")
if libc.prctl(38,1,0,0,0)!=0:
    e=ctypes.get_errno()
    raise OSError(e,"prctl NO_NEW_PRIVS: "+os.strerror(e))
if libc.prctl(39,0,0,0,0)!=1:
    raise OSError(1, "no_new_privs not in effect")
os.chdir(spec["cwd"])
os.execvpe(cmd[0],cmd,os.environ)
"""

BUILD_SUPERVISOR = r"""
import os, signal, subprocess, sys, time
manager_pid = int(sys.argv[1]); manager_start = sys.argv[2]
cmd = sys.argv[4:]
proc = subprocess.Popen(cmd, start_new_session=True)
def manager_alive():
    try:
        stat = open("/proc/%d/stat" % manager_pid).read()
        fields = stat[stat.rfind(")") + 2:].split()
        return fields[0] not in ("Z", "X") and \
            fields[19] == manager_start
    except OSError:
        return False
def kill_tree():
    for sig, wait in ((signal.SIGTERM, 3), (signal.SIGKILL, 10)):
        try: os.killpg(proc.pid, sig)
        except OSError: pass
        try:
            proc.wait(timeout=wait); return
        except subprocess.TimeoutExpired:
            continue
def on_term(signum, frame):
    kill_tree(); sys.exit(128 + signum)
signal.signal(signal.SIGTERM, on_term)
signal.signal(signal.SIGINT, on_term)
while proc.poll() is None:
    if not manager_alive():
        kill_tree(); sys.exit(137)
    time.sleep(0.5)
sys.exit(proc.returncode)
"""

def _proc_starttime(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        return stat[stat.rfind(")") + 2:].split()[19]
    except (OSError, IndexError):
        return "0"

PIVOT_ROOT_ARCHES = ("x86_64", "i386", "i686", "aarch64",
                     "arm64", "armv7l", "armv6l", "riscv64",
                     "ppc64le", "ppc64", "s390x", "loongarch64")

def create_rootfs_dir(base="/run"):
    """SEC-031: atomically create the private root-owned rootfs
    mountpoint. mkdtemp is O_EXCL with mode 0700 under root-owned
    /run; a pre-planted symlink/name can never be adopted."""
    rootfs = tempfile.mkdtemp(prefix="php-manager-rootfs-", dir=base)
    info = os.lstat(rootfs)
    if info.st_uid != os.geteuid() or (info.st_mode & 0o777) != 0o700:
        os.rmdir(rootfs)
        raise ManagerError(
            f"Refusing unsafe rootfs dir: {rootfs}", 4)
    return rootfs

def remove_rootfs_dir(rootfs):
    """Remove only the empty private dir we created; a symlink
    or non-empty/foreign dir is left alone and reported."""
    try:
        info = os.lstat(rootfs)
    except OSError:
        return
    import stat as _stat
    if not _stat.S_ISDIR(info.st_mode) \
            or info.st_uid != os.geteuid() \
            or (info.st_mode & 0o777) != 0o700:
        print(f"Warning: leaving unexpected rootfs path {rootfs}",
              file=sys.stderr)
        return
    try:
        os.rmdir(rootfs)
    except OSError as exc:
        print(f"Warning: rootfs cleanup failed {rootfs}: {exc}",
              file=sys.stderr)

def isolated_argv(m, argv, cwd, work_dir, ro_paths=(), rootfs=None):
    """SEC-029: wrap a build command in namespace isolation.
    Fail closed: no unshare, no build."""
    import platform
    if platform.machine() not in PIVOT_ROOT_ARCHES:
        raise ManagerError(
            "Refusing unisolated build (SEC-029): pivot_root "
            f"syscall number unknown for architecture "
            f"{platform.machine()!r}; build isolation cannot be "
            "guaranteed on this CPU.", 3)
    if not _which("unshare"):
        raise ManagerError(
            "Refusing unisolated build (SEC-029): unshare "
            "(util-linux) not available for network/filesystem "
            "isolation.", 3)
    import pwd
    user, _drop = build_user()
    entry = pwd.getpwnam(user)
    # Real builds pass the atomically created private dir;
    # argv-construction callers (tests) get a non-created name
    # under /run, which the bootstrap refuses if not prepared.
    if rootfs is None:
        rootfs = f"/run/php-manager-rootfs-{uuid.uuid4().hex}"
    spec = {"work": str(work_dir), "cwd": str(cwd),
            "uid": entry.pw_uid, "gid": entry.pw_gid,
            "ro": [str(p) for p in ro_paths], "rootfs": rootfs}
    return (["unshare", "--mount", "--net", "--pid", "--fork",
             "--kill-child", "--mount-proc",
             sys.executable, "-I", "-c", ISOLATION_BOOTSTRAP,
             json.dumps(spec), "--"] + argv, rootfs)

def _build_env(work):
    return {"PATH": SYSTEM_PATH,
            "HOME": str(work), "TMPDIR": str(work),
            "LANG": "C.UTF-8",
            "DEBIAN_FRONTEND": "noninteractive"}

def run_as_build_user(m, cmd, cwd, env, budget=None, work_dir=None,
                      quota_bytes=None, quota_inodes=None,
                      label="build", capture=False, ro_paths=()):
    """Every third-party build step (extract/configure/make/test/
    stage, PHP and PECL) runs isolated: no network, allowlist
    filesystem, build uid, no_new_privs (SEC-029), under the
    cgroup scope + polling of run_limited (SEC-026)."""
    argv = [str(c) for c in cmd]
    work = work_dir or cwd
    if os.geteuid() != 0:
        raise ManagerError(
            "Refusing unisolated build (SEC-029): build isolation "
            "needs root to create namespaces, then drops to the "
            "build user.", 3)
    rootfs = create_rootfs_dir()
    try:
        wrapped, rootfs = isolated_argv(m, argv, cwd, work, ro_paths,
                                        rootfs=rootfs)
        wrapped = [sys.executable, "-I", "-c", BUILD_SUPERVISOR,
                   str(os.getpid()), _proc_starttime(os.getpid()),
                   "--"] + wrapped
        return run_limited(m, wrapped, cwd=cwd, env=env,
                           budget=budget, work_dir=work,
                           quota_bytes=quota_bytes,
                           quota_inodes=quota_inodes, label=label,
                           capture=capture)
    finally:
        remove_rootfs_dir(rootfs)

def scan_stage(stage, prefix):
    """SEC-006: reject setuid/setgid, world-writable, hardlinks, special
    files, untrusted owners and escaping symlinks in a staged tree."""
    problems = []
    trusted_uids = {0, os.geteuid()}
    try:
        import pwd
        trusted_uids.add(pwd.getpwnam(build_user()[0]).pw_uid)
    except Exception:
        pass
    for item in [Path(stage)] + sorted(Path(stage).rglob("*")):
        info = item.lstat()
        mode = info.st_mode
        if mode & 0o6000:
            problems.append(f"setuid/setgid: {item}")
        if mode & 0o0002 and not stat.S_ISLNK(mode):
            problems.append(f"world-writable: {item}")
        if info.st_uid not in trusted_uids:
            problems.append(f"untrusted owner {info.st_uid}: {item}")
        if stat.S_ISREG(mode) and info.st_nlink > 1:
            problems.append(f"hardlink: {item}")
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)
                or stat.S_ISLNK(mode)):
            problems.append(f"special file: {item}")
        if stat.S_ISLNK(mode):
            target = os.readlink(item)
            resolved = Path(os.path.normpath(
                target if os.path.isabs(target)
                else str(item.parent / target)))
            if not (is_within(resolved, stage)
                    or is_within(resolved, prefix)):
                problems.append(f"escaping symlink: {item} -> {target}")
    return problems

def secure_copy_tree(source, destination, allowed_prefix):
    """Copy a build-user-owned stage into a privileged destination
    without a TOCTOU window (SEC-006).

    Every entry is opened relative to a directory fd with O_NOFOLLOW,
    validated from fstat at copy time (type, hardlinks, setuid,
    world-writable, ownership), created O_EXCL in the destination and
    given a sanitized mode. Symlinks are recreated only when their
    target stays inside the stage or the final prefix. A build user
    racing the copy can at worst change content bytes of regular
    files it already owned -- never redirect the privileged write.
    """
    source, destination = Path(source), Path(destination)
    trusted_uids = {0, os.geteuid()}
    try:
        import pwd
        trusted_uids.add(pwd.getpwnam(build_user()[0]).pw_uid)
    except Exception:
        pass

    def check(info, name):
        if info.st_mode & 0o6000:
            raise ManagerError(f"Staged setuid/setgid rejected: {name}", 4)
        if info.st_mode & 0o0002 and not stat.S_ISLNK(info.st_mode):
            raise ManagerError(f"Staged world-writable rejected: {name}", 4)
        if info.st_uid not in trusted_uids:
            raise ManagerError(f"Staged untrusted owner rejected: {name}", 4)
        if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
            raise ManagerError(f"Staged hardlink rejected: {name}", 4)
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)
                or stat.S_ISLNK(info.st_mode)):
            raise ManagerError(f"Staged special file rejected: {name}", 4)

    def copy_dir(src_fd, dst_path, rel):
        for name in sorted(os.listdir(src_fd)):
            if name in (".", "..") or "/" in name or "\0" in name:
                raise ManagerError(f"Staged entry rejected: {name!r}", 4)
            info = os.stat(name, dir_fd=src_fd, follow_symlinks=False)
            check(info, rel + name)
            target = dst_path / name
            if stat.S_ISDIR(info.st_mode):
                os.mkdir(target, 0o755)
                child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW,
                                dir_fd=src_fd)
                try:
                    # Re-validate the opened directory itself.
                    check(os.fstat(child), rel + name)
                    copy_dir(child, target, rel + name + "/")
                finally:
                    os.close(child)
                os.chmod(target, 0o755)
            elif stat.S_ISREG(info.st_mode):
                src = os.open(name, os.O_RDONLY | os.O_NOFOLLOW,
                              dir_fd=src_fd)
                try:
                    opened = os.fstat(src)
                    check(opened, rel + name)
                    if (opened.st_dev, opened.st_ino) != \
                            (info.st_dev, info.st_ino):
                        raise ManagerError(
                            f"Staged file swapped during copy: {name}", 4)
                    mode = 0o755 if opened.st_mode & 0o111 else 0o644
                    dst = os.open(target, os.O_WRONLY | os.O_CREAT
                                  | os.O_EXCL | os.O_NOFOLLOW, mode)
                    digest = hashlib.sha256()
                    total = 0
                    try:
                        while True:
                            chunk = os.read(src, 1024 * 1024)
                            if not chunk:
                                break
                            digest.update(chunk)
                            total += len(chunk)
                            # SEC-014: partial writes looped, then fsync.
                            write_all(dst, chunk)
                        os.fsync(dst)
                    finally:
                        os.close(dst)
                    # SEC-014: checksum the artifact after secure copy.
                    if total != opened.st_size \
                            or file_digest(target) != digest.hexdigest():
                        raise ManagerError(
                            "Checksum mismatch after secure copy: "
                            + rel + name, 4)
                    os.chmod(target, mode)
                finally:
                    os.close(src)
            else:  # symlink
                link = os.readlink(name, dir_fd=src_fd)
                resolved = Path(os.path.normpath(
                    link if os.path.isabs(link)
                    else str(source / rel / link)))
                if not (is_within(resolved, source)
                        or is_within(resolved, allowed_prefix)):
                    raise ManagerError(
                        f"Staged escaping symlink rejected: {name} -> {link}",
                        4)
                os.symlink(link, target)

    info = source.lstat()
    check(info, str(source))
    if not stat.S_ISDIR(info.st_mode):
        raise ManagerError(f"Stage is not a directory: {source}", 4)
    os.mkdir(destination, 0o755)
    root_fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        check(os.fstat(root_fd), str(source))
        copy_dir(root_fd, destination, "")
    finally:
        os.close(root_fd)
    os.chmod(destination, 0o755)


# Never build as the operator or a web-server account.
def build_user():
  return "nobody", True


class Runner:

  def run(self, argv, check=True, capture=True, timeout=30, **kwargs):
    env = {"PATH": SYSTEM_PATH, "HOME": "/root", "LANG": "C",
           "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}
    result = subprocess.run([str(arg) for arg in argv], env=env,
                            capture_output=capture, text=True,
                            timeout=timeout, **kwargs)
    if check and result.returncode:
      raise ManagerError(f"{argv[0]} failed: {(result.stderr or '')[-1000:]}")
    return result

  def systemd_running(self):
    return Path("/run/systemd/system").is_dir() and self.run(
      ["systemctl", "show", "-p", "Version", "--value"],
      check=False).returncode == 0


WORK_PARENT = Path("/var/lib/php-source-build")
GIB = 1024 ** 3
OPT = Path("/opt")
LOCK = Path("/run/php-source-manager.lock")


def trusted_dir(path, create=False, mode=0o755):
  if create:
    try:
      path.mkdir(mode=mode)
    except FileExistsError:
      pass
  info = path.lstat()
  if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
    raise ManagerError(f"Unsafe directory: {path}")
  return path


@contextlib.contextmanager
def exclusive():
  trusted_dir(Path("/run"))
  fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
  try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o077:
      raise ManagerError("Unsafe lock")
    try:
      fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
      raise ManagerError("Another PHP source operation is running.")
    yield
  finally:
    os.close(fd)


def write_new(path, content, mode=0o644):
  fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
  try:
    write_all(fd, content.encode("utf-8"))
    os.fsync(fd)
  finally:
    os.close(fd)


def mutation_host_gate():
  if os.geteuid() != 0:
    raise ManagerError("Run the install with sudo.")
  if not re.search(r'^ID=(?:"ubuntu"|ubuntu)$', Path("/etc/os-release").read_text(), re.M):
    raise ManagerError("Only Ubuntu is supported by this installer.")
  for marker in PANEL_MARKERS:
    if Path(marker).exists():
      raise ManagerError(f"Hosting panel detected ({marker}); use its PHP manager.")


def host_gate(runner):
  mutation_host_gate()
  if not runner.systemd_running() or not cgroup_enforcement(runner)["enforced"]:
    raise ManagerError("A systemd host with cgroup v2 CPU, memory and PID limits is required.")
  for tool in ("unshare", "nice", "ionice", "systemd-run", "tar", "runuser"):
    if not _which(tool):
      raise ManagerError(f"Missing system tool: {tool}")
  pwd.getpwnam("www-data")
  # The isolated build does not share identities with active services.
  uid = pwd.getpwnam("nobody").pw_uid
  for proc in Path("/proc").iterdir():
    if proc.name.isdigit():
      try:
        if proc.stat().st_uid == uid:
          raise ManagerError("The nobody account is active; refusing to reuse it for a build.")
      except FileNotFoundError:
        continue
  for parent in (OPT, Path("/var"), Path("/var/lib"), Path("/etc"), Path("/etc/systemd"), Path("/etc/systemd/system")):
    trusted_dir(parent)


def choice(rows, target):
  if target == "latest":
    return rows[0]
  matches = [r for r in rows if target in (r["version"], r["branch"], r["branch"].split(".")[0])]
  if not matches:
    raise ManagerError("No active PHP release matches that target. Use releases to list supported versions.")
  return matches[0]


def prefix_for(version):
  if not VERSION_RE.fullmatch(version):
    raise ManagerError("Expected a PHP version X.Y.Z")
  return OPT / f"php-{version}"


def current_cli():
  path = shutil.which("php", path="/usr/local/bin:/usr/local/sbin:" + SYSTEM_PATH)
  if path:
    return str(Path(path).resolve())
  return None


def check_binary(runner, binary, version):
  # Execute validation as the unprivileged web account, not root.
  if binary.is_symlink() or not binary.is_file():
    raise ManagerError(f"Expected regular binary: {binary}")
  result = runner.run(["runuser", "-u", "www-data", "--", str(binary),
                       "-n", "-r", "echo PHP_VERSION;"])
  if result.stdout.strip() != version:
    raise ManagerError(f"Unexpected PHP version: {result.stdout!r}")


def prepare_config(prefix, final, version):
  etc = trusted_dir(prefix / "etc")
  trusted_dir(etc / "conf.d", create=True)
  ini = etc / "php.ini"
  if ini.is_symlink() or not ini.is_file():
    raise ManagerError("Missing production php.ini")
  write_new(etc / "conf.d/90-source-manager.ini",
            "expose_php=Off\ndisplay_errors=Off\nlog_errors=On\n"
            "cgi.fix_pathinfo=0\nallow_url_include=Off\n"
            "opcache.enable=1\nopcache.memory_consumption=64\nopcache.jit_buffer_size=0\n")
  # PHP versions where OPcache is shared need an explicit zend_extension.
  opcache = list((prefix / "lib").glob("php/extensions/*/opcache.so"))
  if len(opcache) == 1 and opcache[0].is_file() and not opcache[0].is_symlink():
    setting = f"zend_extension={final / opcache[0].relative_to(prefix)}\n"
    write_new(etc / "conf.d/10-opcache.ini", setting)
  # Use a distinct config/socket; never overwrite an existing site's pools.
  conf = etc / "source-manager-fpm.conf"
  write_new(conf, f"""[global]
daemonize = no
error_log = /proc/self/fd/2
[www]
user = www-data
group = www-data
listen = /run/php-src-{version}/fpm.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 1
pm.process_idle_timeout = 10s
pm.max_requests = 500
catch_workers_output = yes
security.limit_extensions = .php
php_admin_value[session.save_path] = /var/lib/php-src-{version}/sessions
""")
  write_new(prefix / ".php-manager-service", f"""[Unit]
Description=PHP {version} FPM (source)
After=network.target
[Service]
Type=simple
ExecStart={final}/sbin/php-fpm --nodaemonize --fpm-config {final}/etc/{conf.name}
RuntimeDirectory=php-src-{version}
RuntimeDirectoryMode=0755
Restart=on-failure
RestartSec=5
MemoryMax=384M
TasksMax=32
PrivateTmp=true
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
""")


def install(runner, release):
  version = release["version"]
  prefix = prefix_for(version)
  if prefix.exists() or prefix.is_symlink():
    raise ManagerError(f"{prefix} already exists; will not overwrite it.")
  host_gate(runner)
  budget = resource_budget(requested_jobs=1)
  if not budget["ok"]:
    raise ManagerError(budget["reason"], 3)
  require_space_many([(WORK_PARENT, 3 * GIB, "build", 400000),
                      (OPT, 2 * GIB, "install", 100000)])
  for location, amount in ((WORK_PARENT, 3 * GIB), (OPT, 2 * GIB)):
    if not disk_budget(location, amount, 100000)["ok"]:
      raise ManagerError(f"Insufficient disk headroom: {location}")
  missing = missing_packages(runner, BUILD_PACKAGES)
  if missing:
    raise ManagerError("Missing dependencies. Review and install from your trusted Ubuntu repositories:\n"
                       "  sudo apt install --no-install-recommends " + " ".join(missing), 3)
  trusted_dir(WORK_PARENT, create=True, mode=0o711)
  # Keep archive root-owned and read-only; pass it into the isolated work tree.
  work = Path(tempfile.mkdtemp(prefix="build-", dir=WORK_PARENT))
  tmp_parent = Path(tempfile.mkdtemp(prefix=".php-source-", dir=OPT))
  stage_final = tmp_parent / "prefix"
  published = False
  try:
    runner._active_tx = uuid.uuid4().hex
    tarball = work / f"php-{version}.tar.xz"
    print(f"Download: {DOWNLOAD_URL.format(version=version)}", flush=True)
    with _secure_opener(_https_only_redirect()).open(
      urllib.request.Request(DOWNLOAD_URL.format(version=version), headers={"User-Agent": "php-source-manager/2"}),
      timeout=30) as response:
      copy_stream_verified(response, tarball, release["sha256"],
                           max_size=128 * MIB, deadline_seconds=900,
                           rate_limit_bps=4 * MIB)
    # Source archive is in a root-owned directory; builder can read but not replace it.
    os.chmod(work, 0o755)
    os.chmod(tarball, 0o444)
    build = work / "work"
    build.mkdir(mode=0o700)
    uid = pwd.getpwnam("nobody")
    os.chown(build, uid.pw_uid, uid.pw_gid)
    source = build / f"php-{version}"
    staging = build / "stage"
    def step(cmd, cwd=build, capture=False):
      # Bind only this private work tree. All build commands have no network.
      return run_as_build_user(runner, cmd, cwd=cwd, env=_build_env(build),
                               budget=budget, work_dir=work,
                               quota_bytes=3 * GIB, quota_inodes=400000,
                               label=cmd[0], capture=capture)
    step(["tar", "--no-same-owner", "--no-same-permissions", "-xJf", str(tarball), "-C", str(build)])
    help_text = step(["./configure", "--help"], source, True).stdout
    flags = []
    for flag, required, _ in CONFIGURE_FLAGS:
      if re.search(r"(?<![\w-])" + re.escape(flag.split("=")[0]) + r"(?![\w-])", help_text):
        flags.append(flag)
      elif required:
        raise ManagerError(f"Required configure flag unavailable: {flag}")
    step(["./configure", f"--prefix={prefix}", f"--with-config-file-path={prefix}/etc",
          f"--with-config-file-scan-dir={prefix}/etc/conf.d", *flags], source)
    step(["make", "-j1"], source)
    step(["make", "-j1", "install", f"INSTALL_ROOT={staging}"], source)
    staged = staging / str(prefix).lstrip("/")
    step(["install", "-D", "-m", "0644", str(source / "php.ini-production"),
          str(staged / "etc/php.ini")], source)
    # Root never writes to a build-controlled path.
    for directory in (staging, staging / "opt", staged):
      if directory.is_symlink() or not directory.is_dir():
        raise ManagerError(f"Unexpected staging directory: {directory}")
    require_space_many([(OPT, tree_size(staged), "staged prefix")])
    secure_copy_tree(staged, stage_final, prefix)
    # A stage may include internal relative links, but reject absolute links
    # into the transient build directory and ensure every config path is real.
    for child in stage_final.rglob("*"):
      if child.is_symlink():
        link = Path(os.readlink(child))
        if link.is_absolute() and not is_within(link, prefix):
          raise ManagerError(f"Non-relocatable link: {child}")
    problems = scan_stage(stage_final, prefix)
    if problems:
      raise ManagerError("Unsafe install stage: " + "; ".join(problems[:5]))
    for binary in ("bin/php", "sbin/php-fpm"):
      candidate = stage_final / binary
      trusted_dir(candidate.parent)
      if candidate.is_symlink() or not candidate.is_file():
        raise ManagerError(f"Missing regular binary: {candidate}")
    prepare_config(stage_final, prefix, version)
    marker = json.dumps({"version": version, "sha256": release["sha256"],
                          "source": DOWNLOAD_URL.format(version=version),
                          "binaries": {p: file_digest(stage_final / p)
                                       for p in ("bin/php", "sbin/php-fpm")}}, indent=2) + "\n"
    if prefix.exists() or prefix.is_symlink():
      raise ManagerError(f"{prefix} appeared during build")
    os.rename(stage_final, prefix)
    published = True
    fsync_dir(OPT)
    check_binary(runner, prefix / "bin/php", version)
    modules = runner.run(["runuser", "-u", "www-data", "--", str(prefix / "bin/php"), "-m"]).stdout
    loaded = {line.strip().lower() for line in modules.splitlines() if line.strip()}
    required = {ext.lower() for flag, mandatory, ext in CONFIGURE_FLAGS if mandatory and ext}
    if not required <= loaded:
      raise ManagerError("Missing required PHP modules: " + ", ".join(sorted(required - loaded)))
    expected = {ext.lower() for flag, _, ext in CONFIGURE_FLAGS if ext and flag in flags}
    if "zend opcache" in loaded:
      loaded.add("opcache")
    skipped = sorted(expected - loaded)
    if skipped:
      print("Optional modules not loaded: " + ", ".join(skipped), file=sys.stderr)
    write_new(prefix / ".php-manager.json", marker)
    print(f"Installed PHP {version}: {prefix}")
  except BaseException:
    if published:
      # No service or CLI has been switched. Keep the exact prefix for diagnosis.
      print(f"Validation failed: {prefix} was not activated.", file=sys.stderr)
    raise
  finally:
    shutil.rmtree(work)
    shutil.rmtree(tmp_parent)
  return prefix


def managed(version):
  trusted_dir(OPT)
  prefix = trusted_dir(prefix_for(version))
  marker = prefix / ".php-manager.json"
  if marker.is_symlink() or not marker.is_file() or marker.stat().st_uid != 0 or marker.stat().st_mode & 0o022:
    raise ManagerError(f"Not a managed installation: {prefix}")
  info = json.loads(read_capped(marker, 65536))
  if info.get("version") != version:
    raise ManagerError("Invalid installation marker")
  for binary in ("bin/php", "sbin/php-fpm"):
    path = prefix / binary
    trusted_dir(path.parent)
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022 or file_digest(path) != info.get("binaries", {}).get(binary):
      raise ManagerError(f"Unexpected binary: {path}")
  return prefix


def start_fpm(runner, version):
  mutation_host_gate()
  prefix = managed(version)
  if not runner.systemd_running() or not cgroup_enforcement(runner)["enforced"]:
    raise ManagerError("systemd with cgroup limits is required")
  for parent in (Path("/var"), Path("/var/lib"), Path("/etc"), Path("/etc/systemd"), Path("/etc/systemd/system")):
    trusted_dir(parent)
  unit_name = f"php-src-{version}-fpm.service"
  unit = Path("/etc/systemd/system") / unit_name
  service = read_capped(prefix / ".php-manager-service", 16384)
  # Never adopt/overwrite a unit belonging to a different installer or administrator.
  if unit.exists() or unit.is_symlink() or runner.run(
    ["systemctl", "show", unit_name, "-p", "LoadState", "--value"], check=False).stdout.strip() not in ("not-found", ""):
    raise ManagerError(f"{unit_name} already exists. Manage it with systemctl.")
  socket_dir = Path(f"/run/php-src-{version}")
  if socket_dir.exists() or socket_dir.is_symlink():
    raise ManagerError(f"Unexpected existing runtime directory: {socket_dir}")
  available = detect_resources().get("effective_available") or 0
  if available < 640 * MIB:
    raise ManagerError("Need at least 640 MiB available to start another FPM safely.")
  runtime = Path(f"/var/lib/php-src-{version}")
  trusted_dir(runtime, create=True, mode=0o755)
  sessions = runtime / "sessions"
  user = pwd.getpwnam("www-data")
  try:
    sessions.mkdir(mode=0o700)
  except FileExistsError:
    st = sessions.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != user.pw_uid or st.st_gid != user.pw_gid or st.st_mode & 0o077:
      raise ManagerError(f"Unexpected session directory: {sessions}")
  else:
    os.chown(sessions, user.pw_uid, user.pw_gid)
  created = False
  try:
    runner.run([str(prefix / "sbin/php-fpm"), "-t", "--fpm-config", str(prefix / "etc/source-manager-fpm.conf")])
    write_new(unit, service)
    created = True
    runner.run(["systemctl", "daemon-reload"])
    runner.run(["systemctl", "enable", "--now", unit_name], timeout=60)
    runner.run(["systemctl", "is-active", "--quiet", unit_name])
    socket = Path(f"/run/php-src-{version}/fpm.sock")
    for _ in range(50):
      if socket.is_socket():
        break
      time.sleep(0.1)
    else:
      raise ManagerError("New FPM socket did not appear.")
  except BaseException:
    if created:
      stopped = runner.run(["systemctl", "disable", "--now", unit_name], check=False)
      if stopped.returncode == 0:
        unit.unlink()
        runner.run(["systemctl", "daemon-reload"], check=False)
      else:
        print(f"Could not stop {unit_name}; retaining its unit for inspection.", file=sys.stderr)
    # Never delete runtime directories or session files on failure.
    raise
  print(f"FPM ready: unix:/run/php-src-{version}/fpm.sock")
  print("Existing nginx configuration and previous PHP services were NOT changed.")


def switch_cli(runner, version):
  """Explicit opt-in. Preserve the prior alternatives target on failure."""
  mutation_host_gate()
  prefix = managed(version)
  target = str(prefix / "bin/php")
  link = Path("/usr/bin/php")
  for directory in (Path("/usr"), Path("/usr/bin"), Path("/etc"), Path("/etc/alternatives")):
    trusted_dir(directory)
  local_php = Path("/usr/local/bin/php")
  if local_php.exists() or local_php.is_symlink():
    raise ManagerError("/usr/local/bin/php may shadow the system CLI. Resolve it manually.")
  previous = runner.run(["update-alternatives", "--query", "php"], check=False)
  props = dict(line.split(": ", 1) for line in previous.stdout.splitlines()
               if ": " in line)
  old = props.get("Value") if previous.returncode == 0 else None
  mode = props.get("Status")
  if link.exists() or link.is_symlink():
    if not link.is_symlink() or os.readlink(link) != "/etc/alternatives/php" or not old:
      raise ManagerError("The existing /usr/bin/php is not managed by alternatives.")
  elif old:
    raise ManagerError("Existing alternatives entry is inconsistent; repair it manually.")
  if old:
    old_path = Path(old)
    resolved = old_path.resolve(strict=True)
    for parent in resolved.parents:
      trusted_dir(parent)
    info = resolved.stat()
    if not old_path.is_absolute() or not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o6022:
      raise ManagerError("Untrusted previous PHP executable; refusing to switch.")
    def modules(binary):
      output = runner.run(["runuser", "-u", "www-data", "--", binary, "-m"]).stdout
      return {line.strip().lower() for line in output.splitlines()
              if line.strip() and not line.startswith("[")}
    missing = modules(old) - modules(target)
    if missing:
      raise ManagerError("New CLI lacks extensions: " + ", ".join(sorted(missing)))
  check_binary(runner, prefix / "bin/php", version)
  registered = f"Alternative: {target}" in previous.stdout.splitlines()
  print(f"Previous system CLI: {old or '(none)'}; new CLI: {target}")
  try:
    if not registered:
      runner.run(["update-alternatives", "--install", str(link), "php", target, "1"])
    runner.run(["update-alternatives", "--set", "php", target])
    if link.resolve() != Path(target):
      raise ManagerError("CLI target verification failed")
  except BaseException:
    if old:
      runner.run(["update-alternatives", "--set", "php", old], check=False)
    if not registered:
      runner.run(["update-alternatives", "--remove", "php", target], check=False)
    if old and mode == "auto":
      runner.run(["update-alternatives", "--auto", "php"], check=False)
    raise
  print(f"System CLI selected: {target}")
  if old:
    print(f"Rollback: sudo update-alternatives --set php {old}")
  else:
    print(f"Rollback: sudo update-alternatives --remove php {target}")


def cli_instructions(version):
  prefix = prefix_for(version)
  cmd = "sudo python3 scripts/ubuntu-nginx/php-manager.py"
  print(f"CLI: {prefix}/bin/php -v")
  print(f"Optional system CLI: {cmd} switch-cli {version}")
  print(f"Optional new FPM: {cmd} start-fpm {version}")
  print(f"Nginx socket after FPM starts: unix:/run/php-src-{version}/fpm.sock")
  print("Existing PHP, FPM and Nginx were not switched or removed. See README for cutover.")


LABELS = {
  "en": ("Current CLI", "Available supported PHP releases (newest first)", "Choose version/branch or latest; Enter cancels: ", "Install side by side? [y/N] "),
  "vi": ("PHP CLI hien tai", "Cac ban PHP dang duoc ho tro (moi nhat truoc)", "Chon phien ban/nhanh hoac latest; Enter de huy: ", "Cai song song? [y/N] "),
}


def main(argv=None):
  os.environ["PATH"] = SYSTEM_PATH
  parser = argparse.ArgumentParser(description="Install/update PHP from php.net, side by side.")
  parser.add_argument("--lang", choices=LABELS, default="en")
  sub = parser.add_subparsers(dest="action")
  sub.add_parser("releases", help="List current supported versions from php.net")
  sub.add_parser("dependencies", help="Check Ubuntu build dependencies; print only")
  for action in ("install", "upgrade"):
    p = sub.add_parser(action, help="Build the latest supported branch or a selected release")
    p.add_argument("target", nargs="?", default="latest" if action == "install" else None)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--yes", action="store_true", help="Confirm only the side-by-side build")
  fpm = sub.add_parser("start-fpm", help="Start only the new PHP-FPM service; never switch nginx")
  fpm.add_argument("version")
  cli = sub.add_parser("switch-cli", help="Select the new system CLI explicitly")
  cli.add_argument("version")
  cli.add_argument("--yes", action="store_true")
  args = parser.parse_args(argv)
  runner = Runner()
  if args.action == "dependencies":
    missing = missing_packages(runner, BUILD_PACKAGES)
    print("  sudo apt install --no-install-recommends " + " ".join(missing) if missing else "All build dependencies present.")
    return 0
  if args.action in ("start-fpm", "switch-cli"):
    if os.geteuid() != 0:
      raise ManagerError("Run with sudo")
    if args.action == "switch-cli" and not args.yes:
      prompt = "Chuyen PHP CLI he thong? [y/N] " if args.lang == "vi" else "Switch system CLI? [y/N] "
      if input(prompt).strip().lower() != "y":
        return 0
    with exclusive():
      if args.action == "start-fpm":
        start_fpm(runner, args.version)
      else:
        switch_cli(runner, args.version)
    return 0
  rows = parse_active(fetch_json(ACTIVE_URL))
  labels = LABELS[args.lang]
  print(f"{labels[0]}: {current_cli() or '-'}")
  if not args.action or args.action == "releases" or (args.action == "upgrade" and args.target is None):
    print(labels[1])
    for row in rows:
      print(f"  {row['branch']} -> {row['version']}")
    if args.action == "releases":
      return 0
    if getattr(args, "dry_run", False) or getattr(args, "yes", False):
      raise ManagerError("Specify a target for non-interactive upgrade, e.g. upgrade latest --dry-run")
    target = input(labels[2]).strip()
    if not target:
      return 0
  else:
    target = args.target
  release = choice(rows, target)
  version = release["version"]
  print(f"PHP {version} | SHA-256 {release['sha256']} | {prefix_for(version)}")
  if getattr(args, "dry_run", False):
    budget = resource_budget(requested_jobs=1)
    print("Ke hoach chi doc. Kiem tra RAM:" if args.lang == "vi" else "Read-only plan. Build permitted by RAM check:", budget["ok"])
    if not budget["ok"]:
      print(budget["reason"])
    cli_instructions(version)
    return 0
  if not getattr(args, "yes", False) and input(labels[3]).strip().lower() != "y":
    return 0
  if os.geteuid() != 0:
    raise ManagerError("Run with sudo")
  with exclusive():
    install(runner, release)
  cli_instructions(version)
  return 0


if __name__ == "__main__":
  if len(sys.argv) > 1 and sys.argv[1] == "_verify-scope":
    sys.exit(_verify_scope_main(sys.argv[2:]))
  try:
    for sig in (signal.SIGTERM, signal.SIGHUP):
      signal.signal(sig, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    sys.exit(main())
  except (ManagerError, OSError, ValueError, subprocess.SubprocessError, EOFError) as exc:
    print(f"ERROR: {exc}", file=sys.stderr)
    sys.exit(getattr(exc, "code", 1))
  except KeyboardInterrupt:
    sys.exit(130)
