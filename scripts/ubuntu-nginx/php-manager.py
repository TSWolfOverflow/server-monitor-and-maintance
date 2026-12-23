#!/usr/bin/env python3
"""PHP Lifecycle Manager V1 for Ubuntu + Nginx.

Side-by-side source installs under /opt/php-<version>, per-version FPM,
Nginx website / CLI / worker switching, backup + rollback, conservative
security/performance profile, English + ASCII Vietnamese console.
Standard library only. No automatic production cutover: every switch is
explicit, checks consumers and extension parity, backs up first and
rolls back on failure.
"""
import argparse
import contextlib
import base64
import fcntl
import grp
import hashlib
import hmac
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERSION_RE = re.compile(r"\d+\.\d+\.\d+\Z")
BRANCH_RE = re.compile(r"\d+\.\d+\Z")
SHA_RE = re.compile(r"[a-fA-F0-9]{64}\Z")
EXT_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]*\Z")
ACTIVE_URL = "https://www.php.net/releases/active.php?json"
INDEX_URL = "https://www.php.net/releases/index.php?json&max=100&version={branch}"
DOWNLOAD_URL = "https://www.php.net/distributions/php-{version}.tar.xz"
BUILD_PACKAGES = [
    "build-essential", "pkg-config", "autoconf", "bison", "re2c", "curl",
    "xz-utils", "libxml2-dev", "libssl-dev", "libcurl4-openssl-dev",
    "libonig-dev", "libicu-dev", "libzip-dev", "zlib1g-dev",
    "libsqlite3-dev", "libpng-dev", "libjpeg-dev", "libwebp-dev",
    "libfreetype6-dev", "libreadline-dev", "libsodium-dev",
    "libargon2-dev", "libbz2-dev", "libgmp-dev", "libxslt1-dev",
    "libldap2-dev", "libsasl2-dev", "libffi-dev", "libtidy-dev",
    "libpq-dev", "libavif-dev",
]
# (configure flag, required, extension). Optional flags a future PHP
# branch removed are skipped with a warning; required ones stop the build.
# Some extensions (sqlite3, pdo_sqlite, iconv, opcache in newer PHP)
# are default-on with --without-* flags, so skipping is correct there.
CONFIGURE_FLAGS = [
    ("--enable-fpm", True, None), ("--with-fpm-user=www-data", True, None),
    ("--with-fpm-group=www-data", True, None),
    ("--enable-mbstring", True, "mbstring"), ("--enable-intl", False, "intl"),
    ("--enable-bcmath", False, "bcmath"), ("--enable-pcntl", False, "pcntl"),
    ("--enable-sockets", False, "sockets"), ("--enable-soap", False, "soap"),
    ("--enable-exif", False, "exif"), ("--enable-calendar", False, "calendar"),
    ("--with-gettext", False, "gettext"), ("--enable-shmop", False, "shmop"),
    ("--enable-sysvmsg", False, "sysvmsg"),
    ("--enable-sysvsem", False, "sysvsem"),
    ("--enable-sysvshm", False, "sysvshm"),
    ("--with-openssl", True, "openssl"), ("--with-curl", False, "curl"),
    ("--with-zlib", True, "zlib"), ("--with-zip", False, "zip"),
    ("--with-mysqli=mysqlnd", False, "mysqli"),
    ("--with-pdo-mysql=mysqlnd", False, "pdo_mysql"),
    ("--with-pdo-pgsql", False, "pdo_pgsql"),
    ("--with-pgsql", False, "pgsql"),
    ("--with-pdo-sqlite", False, "pdo_sqlite"),
    ("--with-sqlite3", False, "sqlite3"), ("--enable-gd", False, "gd"),
    ("--with-jpeg", False, None), ("--with-webp", False, None),
    ("--with-freetype", False, None), ("--with-avif", False, None),
    ("--with-readline", False, "readline"),
    ("--with-sodium", False, "sodium"),
    ("--with-password-argon2", False, None), ("--with-bz2", False, "bz2"),
    ("--with-gmp", False, "gmp"), ("--with-xsl", False, "xsl"),
    ("--with-ldap", False, "ldap"),
    ("--with-ldap-sasl", False, None), ("--with-ffi", False, "ffi"),
    ("--with-tidy", False, "tidy"), ("--enable-opcache", False, "opcache"),
    ("--enable-ftp", False, "ftp"), ("--with-iconv", False, "iconv"),
]
PANEL_MARKERS = ["/usr/local/cpanel", "/etc/psa", "/usr/local/directadmin",
                 "/usr/local/hestia", "/www/server/panel", "/usr/local/CyberCP",
                 "/etc/cloudpanel", "/usr/local/ispconfig",
                 "/etc/webmin", "/usr/local/runcloud", "/etc/gridpane"]
SERVICE_COMMANDS = {"systemctl", "nginx", "apt-get", "update-alternatives",
                    "supervisorctl", "dpkg-query", "dpkg", "apt-cache"}
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


def _which(name):
    """Resolve system tools on the fixed system PATH only, never
    the operator's PATH (which may point at writable dirs)."""
    return shutil.which(name, path=SYSTEM_PATH)
BACKUP_ID_RE = re.compile(r"\d{8}T\d{6}-[a-z][a-z-]*-\d+\Z")
UNIT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]*\.(?:service|socket|timer|target)\Z")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9+.-]*\Z")
PACKAGE_VERSION_RE = re.compile(r"[0-9][0-9A-Za-z.+:~-]*\Z")
SITE_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?\Z")
POOL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")


def normalize_socket_path(value):
    """Ubuntu /var/run is a symlink to /run: the same socket
    spelled either way must match."""
    text = str(value).strip()
    if text.startswith("/var/run/"):
        return "/run/" + text[len("/var/run/"):]
    return text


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


def load_catalogs():
    catalogs = {}
    for name in ("en", "vi"):
        try:
            catalogs[name] = json.loads(
                (HERE / "locales" / f"{name}.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            catalogs[name] = {}
    return catalogs


def user_config_path():
    # Root never follows XDG_CONFIG_HOME (a poisoned env must not
    # redirect a root write); relative XDG is invalid per spec.
    base = None
    if os.geteuid() != 0:
        xdg = os.environ.get("XDG_CONFIG_HOME")
        if xdg and Path(xdg).is_absolute():
            base = xdg
    if base is None:
        # Root: never Path.home() ($HOME is env-controlled).
        base = "/root/.config" if os.geteuid() == 0 else \
            str(Path.home() / ".config")
    return Path(base) / "php-manager" / "config.json"


def saved_lang():
    try:
        data = json_loads_safe(user_config_path().read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("lang") in ("en", "vi"):
            return data["lang"]
    except Exception:
        pass
    return None


def save_lang(lang):
    """Best-effort preference write: atomic, O_NOFOLLOW, 0600,
    never raises into a command (live-server first contact)."""
    try:
        path = user_config_path()
        if path.parent.is_symlink():
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                        prefix=".config-")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps({"lang": lang}) + "\n")
            if path.is_symlink():
                Path(tmp_name).unlink(missing_ok=True)
                return
            os.replace(tmp_name, path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
    except Exception:
        pass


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


def parse_index(data, branch):
    out = {}
    if not isinstance(data, dict):
        return out
    for version, item in data.items():
        if VERSION_RE.fullmatch(str(version)) and version.startswith(branch + "."):
            row = _release(branch, version, item, False)
            if row:
                out[version] = row
    return out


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


# Backwards-compatible name for the php.net opener.
_HttpsOnlyRedirect = _https_only_redirect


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


def branch_of(version):
    return ".".join(version.split(".")[:2])


def version_key(version):
    return tuple(map(int, version.split(".")))


def file_digest(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def tree_digest(path):
    digest = hashlib.sha256()
    root = Path(path)
    for item in sorted(root.rglob("*")):
        info = item.lstat()
        digest.update(str(item.relative_to(root)).encode() + b"\0")
        digest.update(oct(stat.S_IMODE(info.st_mode)).encode() + b"\0")
        if stat.S_ISLNK(info.st_mode):
            digest.update(b"link\0" + os.readlink(item).encode())
        elif stat.S_ISREG(info.st_mode):
            digest.update(b"file\0" + file_digest(item).encode())
        elif stat.S_ISDIR(info.st_mode):
            digest.update(b"dir\0")
        else:
            raise ManagerError(f"Special file not allowed: {item}", 4)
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


def require_space(path, needed, label):
    """SEC-008: fail before mutation when a filesystem cannot hold work."""
    probe = Path(path)
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    free = shutil.disk_usage(probe).free
    # Keep a small reserve so a full disk cannot strand services/logs.
    reserve = 64 * 1024 * 1024
    if free < needed + reserve:
        raise ManagerError(
            f"Insufficient disk space for {label}: need "
            f"{(needed + reserve) / 1024 ** 3:.2f} GiB free on {probe}, "
            f"have {free / 1024 ** 3:.2f} GiB", 3)
    return free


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
    reserve = DISK_RESERVE_MIN
    for slot in by_device.values():
        free = shutil.disk_usage(slot["probe"]).free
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

# -- Low-resource budget (default mode, not an opt-in) ----------------
# Production safety order: server safety > service stability > PHP
# update > update speed. Builds therefore default to one job, run at
# low CPU/IO priority inside a monitored process group, and are
# refused up front when the machine cannot build without endangering
# running services. We never create swap, tune the kernel, or stop
# websites/databases to make room.
MIB = 1024 * 1024
BUILD_PEAK_BYTES = 640 * MIB       # conservative cc1 peak, PHP -O2
PECL_PEAK_BYTES = 512 * MIB
SERVICE_RESERVE_MIN = 256 * MIB    # keep for OS + running services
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


def capture_metadata(path):
    """SEC-009: UID/GID, mode, mtime and xattrs (incl. POSIX ACLs,
    stored as system.posix_acl_* xattrs) for one node."""
    info = Path(path).lstat()
    xattrs = {}
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except OSError:
        names = []
    for name in names:
        try:
            value = os.getxattr(path, name, follow_symlinks=False)
        except OSError:
            continue
        xattrs[name] = base64.b64encode(value).decode("ascii")
    return {"mode": oct(stat.S_IMODE(info.st_mode)), "uid": info.st_uid,
            "gid": info.st_gid, "mtime_ns": info.st_mtime_ns,
            "xattrs": xattrs}


def _check_utf8_names(root):
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            try:
                name.encode("utf-8")
            except UnicodeEncodeError:
                raise ManagerError(
                    f"Refusing backup of non-UTF8 filename "
                    f"under {root}: rename it first", 3)


def capture_tree_metadata(root):
    """SEC-009: metadata for every node of a tree, keyed by relative
    path ('.' is the root)."""
    root = Path(root)
    nodes = {}

    def record(path, rel):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            kind = "symlink"
        elif stat.S_ISDIR(info.st_mode):
            kind = "dir"
        elif stat.S_ISREG(info.st_mode):
            kind = "file"
        else:
            raise ManagerError(f"Special file not allowed: {path}", 4)
        node = {"type": kind, **capture_metadata(path)}
        if kind == "symlink":
            node["target"] = os.readlink(path)
        nodes[rel] = node
        if kind == "dir":
            for child in sorted(path.iterdir()):
                record(child, child.name if rel == "."
                       else f"{rel}/{child.name}")

    record(root, ".")
    return nodes


def apply_metadata(path, meta, manager=None):
    """SEC-009: restore ownership, xattrs/ACLs, mode and mtime.
    Ownership is applied first (chown clears setuid bits; setuid modes
    are rejected earlier), xattrs before mode (ACL mask interacts with
    group mode bits), mtime last."""
    path = Path(path)
    is_link = path.is_symlink()
    if os.geteuid() == 0 or (manager is not None and manager.sandbox
                             and os.geteuid() == 0):
        os.chown(path, meta["uid"], meta["gid"], follow_symlinks=False)
    elif meta["uid"] != os.geteuid():
        raise ManagerError(
            f"Cannot restore ownership {meta['uid']}:{meta['gid']} "
            f"for {path} without root; refusing to lose metadata", 4)
    elif not is_link:
        try:
            os.chown(path, -1, meta["gid"])
        except OSError:
            pass
    for name, encoded in sorted((meta.get("xattrs") or {}).items()):
        try:
            os.setxattr(path, name, base64.b64decode(encoded),
                        follow_symlinks=False)
        except OSError as exc:
            raise ManagerError(
                f"Cannot restore xattr {name} on {path}: {exc}", 4)
    if not is_link:
        os.chmod(path, int(meta["mode"], 8))
    os.utime(path, ns=(meta["mtime_ns"], meta["mtime_ns"]),
             follow_symlinks=False)


def apply_tree_metadata(root, nodes, manager=None):
    """Apply captured tree metadata children-first so directory mtimes
    are not disturbed by later child changes."""
    root = Path(root)
    for rel in sorted(nodes, key=lambda r: r.count("/"), reverse=True):
        target = root if rel == "." else root / rel
        apply_metadata(target, nodes[rel], manager)


def host_identity(manager):
    """SEC-011: stable per-host identity for manifest binding. The
    machine-id itself never leaves the host; only its hash is stored."""
    for candidate in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            value = manager.p(candidate).read_text().strip()
        except OSError:
            continue
        if value:
            return hashlib.sha256(
                ("php-manager:" + value).encode()).hexdigest()
    return hashlib.sha256(
        ("php-manager-root:" + str(manager.root)).encode()).hexdigest()


def _manifest_key(manager, create=False):
    """SEC-011: HMAC key for manifest integrity, root-only state."""
    key_path = manager.state_dir / ".manifest-key"
    if key_path.is_symlink():
        raise ManagerError("Refusing symlinked manifest key", 4)
    if key_path.exists():
        info = key_path.lstat()
        if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o077:
            raise ManagerError("Manifest key has unsafe owner/mode", 4)
        try:
            return bytes.fromhex(key_path.read_text().strip())
        except ValueError as exc:
            raise ManagerError(
                "Manifest key is corrupt (not hex); backups and "
                "journal cannot be verified. Restore "
                f"{key_path} from your server snapshot backup; "
                "do not delete it (deleting loses every backup).",
                4) from exc
    if not create:
        return None
    manager.ensure_state_dirs()
    key = secrets.token_bytes(32)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(key.hex() + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    fsync_dir(manager.state_dir)
    return key


def manifest_integrity(manager, manifest, create_key=False):
    key = _manifest_key(manager, create=create_key)
    if key is None:
        return None
    body = {k: v for k, v in manifest.items() if k != "integrity"}
    canonical = json.dumps(body, sort_keys=True,
                           separators=(",", ":")).encode()
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def journal_integrity(manager, journal, create_key=False):
    """SEC-016: HMAC for the rollback journal, domain-separated
    from backup manifests so tags cannot be transplanted."""
    key = _manifest_key(manager, create=create_key)
    if key is None:
        return None
    body = {k: v for k, v in journal.items() if k != "integrity"}
    canonical = json.dumps(body, sort_keys=True,
                           separators=(",", ":")).encode()
    return hmac.new(key, b"php-manager:rollback-journal:v1\0"
                    + canonical, hashlib.sha256).hexdigest()


def resource_of(manager, path):
    """SEC-011: classify a managed path into its resource scope."""
    rel = str(path)
    if manager.sandbox:
        rel = "/" + str(Path(path).resolve(strict=False).relative_to(
            Path(manager.root).resolve(strict=False)))
    for prefix, resource in (
            ("/etc/nginx", "nginx"), ("/etc/php", "php-config"),
            ("/etc/supervisor", "supervisor"), ("/etc/cron.d", "cron"),
            ("/etc/systemd/system", "systemd"), ("/var/www", "website"),
            ("/opt/php-", "php-prefix")):
        if rel == prefix or rel.startswith(prefix + "/") \
                or rel.startswith(prefix):
            return resource
    if rel in ("/etc/crontab",):
        return "cron"
    if rel == "/usr/local/bin/php":
        return "cli"
    return None


def is_within(path, root):
    try:
        Path(path).resolve(strict=False).relative_to(
            Path(root).resolve(strict=False))
        return True
    except ValueError:
        return False


def restore_path_allowed(manager, path):
    """SEC-001/016: the exact path scope a rollback may touch."""
    root = Path(manager.root).resolve(strict=False)
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts \
            or not is_within(path, root) \
            or path.resolve(strict=False) == root:
        return False
    rel = "/" + str(path.resolve(strict=False).relative_to(root)) \
        if manager.sandbox else str(path)
    allowed = ("/etc/nginx/", "/etc/php/", "/etc/supervisor/",
               "/etc/logrotate.d/",
               "/etc/cron.d/", "/etc/cron.hourly/",
               "/etc/cron.daily/", "/etc/cron.weekly/",
               "/etc/cron.monthly/", "/var/www/", "/srv/",
               "/opt/php-",
               "/var/spool/cron/crontabs/",
               "/var/lib/php-manager-runtime/",
               "/etc/systemd/system/")
    if not (rel.startswith(allowed)
            or rel in ("/etc/crontab", "/usr/local/bin/php",
                       "/etc/nginx", "/etc/php",
                       "/etc/systemd/system", "/etc/supervisor",
                       "/etc/cron.d", "/etc/cron.hourly",
                       "/etc/cron.daily", "/etc/cron.weekly",
                       "/etc/cron.monthly", "/etc/logrotate.d",
                       "/var/lib/php-manager-runtime",
                       "/var/spool/cron/crontabs")
            or re.fullmatch(
                r"/var/log/php-src-\d+\.\d+\.\d+-fpm\.log", rel)
            or re.fullmatch(r"/run/php-src-\d+\.\d+\.\d+", rel)
            or re.fullmatch(
                r"/etc/systemd/system/[A-Za-z0-9_.@-]+\.service", rel)):
        return False
    if rel in ("/etc/passwd", "/etc/shadow", "/etc/sudoers") \
            or "/.ssh/" in rel:
        return False
    return True


def _rel_path(manager, path):
    root = Path(manager.root).resolve(strict=False)
    if manager.sandbox:
        return "/" + str(Path(path).resolve(strict=False).relative_to(root))
    return str(path)


def validate_version(version, branch_ok=False):
    text = str(version)
    if VERSION_RE.fullmatch(text) or (branch_ok and BRANCH_RE.fullmatch(text)):
        return text
    raise ManagerError(f"Invalid PHP version: {version!r}", 2)


class Backup:
    """One transaction snapshot: files, symlinks, services, alternatives.

    Snapshots are verified (type, mode, owner, SHA-256) before any
    restore mutation. Dry-run snapshots touch nothing (SEC-005).
    """

    def __init__(self, manager, operation):
        if not re.fullmatch(r"[a-z][a-z-]*", operation):
            raise ManagerError(f"Invalid backup operation: {operation}", 2)
        self.m = manager
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        # Random suffix: two backups in the same second/process
        # must never collide on disk.
        self.id = (f"{stamp}-{operation}-{os.getpid()}"
                   f"{secrets.randbelow(1000000):06d}")
        self.operation = operation
        self.dir = manager.backup_root / self.id
        self.entries = []
        self._seen = set()
        self._space_items = []  # SEC-013 aggregate per device

    def _ensure(self):
        if self.m.dry_run:
            return
        self.m.require_root_for_mutation()
        self.m.ensure_state_dirs()
        if self.dir.exists() and not getattr(self, "_ensured", False):
            raise ManagerError(
                f"Backup dir already exists (ID collision?): "
                f"{self.dir}; refusing to share it", 4)
        self._ensured = True
        for directory in (self.dir, self.dir / "files"):
            if directory.is_symlink():
                raise ManagerError(f"Refusing symlinked backup dir: {directory}", 4)
            directory.mkdir(parents=True, exist_ok=True)
            chmod_dir_no_follow(directory, 0o700)

    def snapshot(self, path):
        path = Path(path)
        if str(path) in self._seen:
            return
        self._seen.add(str(path))
        entry = {"kind": "path", "path": str(path),
                 "resource": resource_of(self.m, path)}
        if path.is_symlink():
            entry.update(type="symlink", target=os.readlink(path),
                         **capture_metadata(path))
        elif path.is_dir():
            _check_utf8_names(path)
            # SEC-009: full tree metadata before copying.
            nodes = capture_tree_metadata(path)
            entry.update(type="dir", nodes=nodes, **capture_metadata(path))
            if not self.m.dry_run:
                size = tree_size(path)
                require_space_many(self._space_items + [
                    (self.m.backup_root, size, f"backup of {path}")])
                self._ensure()
                copy = self.dir / "files" / str(len(self.entries))
                source_digest = tree_digest(path)
                shutil.copytree(path, copy, symlinks=True)
                # SEC-014: verify the copied tree byte-for-byte.
                if tree_digest(copy) != source_digest:
                    shutil.rmtree(copy, ignore_errors=True)
                    raise ManagerError(
                        f"Backup copy checksum mismatch for {path}", 4)
                self._space_items.append(
                    (self.m.backup_root, size, f"backup of {path}"))
                entry.update(copy=str(copy.relative_to(self.dir)),
                             sha256=source_digest)
        elif path.exists():
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise ManagerError(f"Refusing to snapshot special file: {path}", 4)
            entry.update(type="file", **capture_metadata(path))
            if not self.m.dry_run:
                require_space_many(self._space_items + [
                    (self.m.backup_root, info.st_size,
                     f"backup of {path}")])
                self._ensure()
                copy = self.dir / "files" / str(len(self.entries))
                # SEC-014/015: verified copy only. Mutating work runs
                # as root (see require_root_for_mutation), so there is
                # no privileged cp -a fallback from a path another
                # user could race or replace.
                copy_stream_verified(path, copy,
                                     expected_sha256=file_digest(path))
                copy.chmod(0o600)
                self._space_items.append(
                    (self.m.backup_root, info.st_size,
                     f"backup of {path}"))
                entry.update(copy=str(copy.relative_to(self.dir)),
                             sha256=file_digest(copy))
        else:
            entry.update(type="missing")
        self.entries.append(entry)

    def snapshot_service(self, unit):
        if not UNIT_RE.fullmatch(unit):
            raise ManagerError(f"Invalid systemd unit: {unit!r}", 2)
        if any(e.get("kind") == "service" and e.get("unit") == unit
               for e in self.entries):
            return
        if not self.m.sandbox and not self.m.dry_run \
                and not self.m.systemd_running():
            raise ManagerError(
                "systemd is not running; cannot snapshot exact "
                f"runtime state for {unit} (SEC-017)", 3)
        state = self.m.service_state(unit)
        deadline = time.time() + 5
        while state.get("active_state") in (
                "activating", "deactivating", "reloading") \
                and time.time() < deadline:
            time.sleep(0.2)
            state = self.m.service_state(unit)
        if state.get("active_state") in (
                "activating", "deactivating", "reloading"):
            raise ManagerError(
                f"{unit} is {state['active_state']}; refusing to "
                "snapshot a transient runtime state", 3)
        self.entries.append({"kind": "service", "unit": unit, **state})

    def snapshot_alternatives(self):
        if not any(e.get("kind") == "alternatives" for e in self.entries):
            self.entries.append({"kind": "alternatives",
                                 **self.m.alternatives_state()})

    def snapshot_supervisor(self, program):
        if not re.fullmatch(r"[A-Za-z0-9_.:-]+", program):
            raise ManagerError(f"Invalid supervisor program: {program!r}", 2)
        if not any(e.get("kind") == "supervisor"
                   and e.get("program") == program for e in self.entries):
            self.entries.append({"kind": "supervisor", "program": program,
                                 "state": supervisor_state(self.m, program)})

    def record_apt_removed(self, packages):
        # packages: [{"name": ..., "version": ...}] exact pins (SEC-004).
        self.entries.append({"kind": "apt_removed", "packages": packages})

    def snapshot_apt_state(self, names, artifacts=None):
        """SEC-018: exact desired APT state for a package scope."""
        entry = {"kind": "apt_state",
                 "packages": apt_state_snapshot(self.m, names)}
        if artifacts:
            entry["artifacts"] = artifacts
        # One apt_state entry per backup; merge scopes if called twice.
        for existing in self.entries:
            if existing.get("kind") == "apt_state":
                by_name = {pkg["name"]: pkg
                           for pkg in existing["packages"]}
                for pkg in entry["packages"]:
                    by_name[pkg["name"]] = pkg
                existing["packages"] = [by_name[name]
                                        for name in sorted(by_name)]
                if artifacts:
                    existing["artifacts"] = artifacts
                return existing
        self.entries.append(entry)
        return entry

    def save(self):
        if self.m.dry_run:
            return self.id
        self._ensure()
        # SEC-011: schema 3 binds the manifest to this host, this
        # transaction/operation and an HMAC integrity tag.
        manifest = {"id": self.id, "schema": 3,
                    "operation": self.operation,
                    "transaction_id": uuid.uuid4().hex,
                    "host_id": host_identity(self.m),
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "root": str(self.m.root), "entries": self.entries}
        manifest["integrity"] = manifest_integrity(
            self.m, manifest, create_key=True)
        tmp = self.dir / f".manifest.json.tmp-{secrets.token_hex(6)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | os.O_NOFOLLOW, 0o600)
        os.fchmod(fd, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                write_all(handle.fileno(),
                          (json.dumps(manifest, indent=2) + "\n").encode())
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.dir / "manifest.json")
            fsync_dir(self.dir)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        return self.id

def _unwrap_priority(cmd):
    """Strip nice/ionice wrappers for classification/stubbing."""
    argv = [str(c) for c in cmd]
    while argv and Path(argv[0]).name in ("nice", "ionice"):
        argv = argv[1:]
        while argv and (argv[0].startswith("-")
                        or argv[0].isdigit()):
            argv = argv[1:]
    return argv


def _is_mutating_command(cmd):
    """Commands that must never execute under --dry-run (SEC-005/022).
    Read-only allowlist; anything unrecognized that is a known system
    mutator counts as mutating."""
    cmd = _unwrap_priority(cmd)
    if not cmd:
        return False
    name = Path(cmd[0]).name
    args = [str(a) for a in cmd[1:]]
    if name == "systemctl":
        return bool(args) and args[0] not in (
            "is-active", "is-enabled", "is-system-running", "show",
            "status", "cat")
    if name == "apt-get":
        return "-s" not in args and "--simulate" not in args and any(
            a in ("install", "remove", "purge", "update", "upgrade",
                  "dist-upgrade", "autoremove", "download", "source",
                  "build-dep", "clean", "autoclean") for a in args)
    if name == "apt-mark":
        return bool(args) and args[0] not in (
            "showmanual", "showauto", "showhold")
    if name == "dpkg":
        return not any(a in ("-S", "--search", "--print-architecture",
                             "--audit", "-l", "--list", "-s",
                             "--status") for a in args)
    if name == "update-alternatives":
        return any(a in ("--install", "--set", "--remove", "--auto")
                   for a in args)
    if name == "supervisorctl":
        return bool(args) and args[0] not in ("status", "version")
    if name == "tar":
        return any(a.startswith("-") and "x" in a for a in args)
    if name in ("rm", "cp", "mv", "ln", "install", "chown", "chmod",
                "mkdir", "rmdir", "touch", "tee", "make", "runuser",
                "useradd", "userdel", "usermod", "groupadd",
                "setfacl", "setfattr", "ldconfig"):
        return True
    if name == "nginx":
        return "-t" not in args and "-T" not in args
    if name in ("php", "php-fpm") or name.startswith("php"):
        if any(a in ("-v", "-m", "-i", "--version", "-tt", "-t")
               for a in args):
            return False
        # Only the tool's own fixed read-only -r snippets.
        return not any(
            a.startswith("echo ini_get(")
            or a.startswith("echo PHP_VERSION")
            for a in args)
    if name == "gpg":
        return "--verify" not in args
    if name == "curl":
        return not ("--max-time" in args and "--proto" in args)
    if name in ("dpkg-query", "apt-cache", "id", "uname", "df",
                "free", "nproc", "getconf", "ls", "cat", "grep",
                "sha256sum", "md5sum", "stat",
                "readlink", "getent", "ss", "ps"):
        return False
    # Fail closed: an unrecognized command never runs under
    # --dry-run on the assumption it is harmless.
    return True



def chmod_dir_no_follow(path, mode):
    """SEC-030 class: chmod a directory through an O_NOFOLLOW fd.
    Path.chmod follows symlinks, so a swapped symlink could
    retarget the chmod at a host directory (e.g. /tmp 1777)."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchmod(fd, mode)
    finally:
        os.close(fd)

class Manager:
    def __init__(self, root="/", lang="en", dry_run=False):
        # Resolve first: --root // or /tmp/../ or a symlink to /
        # must not masquerade as a sandbox while writing the
        # real system (live-server audit).
        self.root = Path(root).resolve(strict=False)
        self.sandbox = str(self.root) != "/"
        self.lang = lang
        self.catalogs = load_catalogs()
        self.dry_run = dry_run
        self._lock_handle = None
        self.commands_run = []  # for tests / audit, argv only, no secrets
        # SEC-026..029 operator confirmations (explicit flags only).
        self.allow_unconfined_build = False
        self.apt_trust_token = None  # explicit flag/typed only
        self.interactive = False
        self._apt_trust_ok = False
        self._apt_trust_digest = None
        self._active_tx = None
        self._cgroup_checked = None

    # -- i18n / paths -------------------------------------------------
    def t(self, key, **kw):
        text = (self.catalogs.get(self.lang, {}).get(key)
                or self.catalogs.get("en", {}).get(key) or key)
        try:
            return text.format(**kw) if kw else text
        except (KeyError, IndexError):
            return text

    def p(self, absolute):
        """Map an absolute system path under the (sandbox) root."""
        return self.root / str(absolute).lstrip("/")

    @property
    def state_dir(self):
        return self.p("/var/lib/php-manager")

    @property
    def backup_root(self):
        return self.p("/var/backups/php-manager")

    def prefix(self, version):
        return self.p(f"/opt/php-{validate_version(version)}")

    def socket_path(self, version, pool="www"):
        validate_version(version, branch_ok=True)
        if not POOL_RE.fullmatch(str(pool)):
            raise ManagerError(f"Invalid pool name: {pool!r}", 2)
        # SEC-021: a named pool resolves through its real pool
        # config (managed or APT); never silently fall back to the
        # www pool, which would break per-site isolation.
        pools = self.parse_pools()
        # Exact version first: managed 8.3.38 must never resolve
        # to the APT 8.3 pool/socket of the same branch.
        for entry in pools:
            if entry["name"] == pool and entry["listen"] \
                    and entry["version"] == version:
                return entry["listen"]
        if not self.is_managed(version):
            for entry in pools:
                if entry["name"] == pool and entry["listen"] \
                        and entry["version"] == branch_of(version):
                    return entry["listen"]
        if self.is_managed(version):
            if pool == "www":
                return f"/run/php-src-{version}/fpm.sock"
            return f"/run/php-src-{version}/{pool}.sock"
        if pool == "www":
            return f"/run/php/php{branch_of(version)}-fpm.sock"
        return f"/run/php/php{branch_of(version)}-fpm-{pool}.sock"

    def pool_for_socket(self, socket):
        """Pool config entry serving a socket, or None."""
        wanted = normalize_socket_path(socket)
        for entry in self.parse_pools():
            if entry["listen"] and normalize_socket_path(
                    entry["listen"]) == wanted:
                return entry
        return None

    def pool_entry(self, version, pool):
        pools = self.parse_pools()
        for entry in pools:
            if entry["name"] == pool and entry["version"] == version:
                return entry
        if not self.is_managed(version):
            for entry in pools:
                if entry["name"] == pool and entry["version"] == \
                        branch_of(version):
                    return entry
        return None

    def unit_name(self, version):
        validate_version(version, branch_ok=True)
        if self.is_managed(version):
            return f"php-src-{version}-fpm.service"
        return f"php{branch_of(version)}-fpm.service"

    # -- command execution --------------------------------------------
    def run(self, cmd, privileged=False, check=True, capture=False,
            cwd=None, env=None, timeout=None, input_text=None):
        cmd = [str(c) for c in cmd]
        self.commands_run.append(cmd)
        if self.dry_run and _is_mutating_command(cmd):
            print(f"  [dry-run] {' '.join(cmd)}")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if self.sandbox and Path(
                _unwrap_priority(cmd)[0]).name in SERVICE_COMMANDS:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        argv = cmd
        if privileged and not self.sandbox and os.geteuid() != 0:
            # SEC-015: per-command sudo is disabled. The supported
            # sudo mode is elevating the whole process
            # (`sudo php-manager ...`, euid 0, build still runs as
            # SUDO_USER), which is exactly the root code path.
            raise ManagerError(
                "Privileged operation requires running php-manager as "
                "root (use: sudo php-manager ...); per-command sudo "
                "mode is disabled for safety", 3)
        if env is None:
            # SEC-025: allowlist, never blacklist. A poisoned operator
            # shell (LD_PRELOAD/LD_AUDIT/PYTHONPATH/PHPRC/...) must
            # not reach root subprocesses or verified PHP binaries.
            env = {"PATH": SYSTEM_PATH,
                   "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
                   "HOME": "/root" if os.geteuid() == 0 else "/nonexistent",
                   "DEBIAN_FRONTEND": "noninteractive"}
        if capture:
            # Stream to temp files: output size never becomes
            # manager RAM (item 8); keep only the tail.
            import tempfile as _tf
            tmp_dir = self.state_dir if self.state_dir.is_dir() \
                else None
            with _tf.TemporaryFile(dir=tmp_dir) as out_f, \
                    _tf.TemporaryFile(dir=tmp_dir) as err_f:
                proc = subprocess.run(
                    argv, cwd=cwd, env=env,
                    timeout=timeout if timeout is not None else 3600,
                    input=input_text.encode()
                    if input_text else None,
                    stdout=out_f, stderr=err_f)
                def _tail(handle):
                    handle.seek(0, 2)
                    size = handle.tell()
                    handle.seek(max(0, size - 1024 * 1024))
                    return handle.read().decode(
                        "utf-8", errors="replace")
                result = subprocess.CompletedProcess(
                    argv, proc.returncode, _tail(out_f),
                    _tail(err_f))
        else:
            result = subprocess.run(
                argv, cwd=cwd, env=env,
                timeout=timeout if timeout is not None else 3600,
                input=input_text, text=True)
        if check and result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()[-2000:] \
                if capture else ""
            raise ManagerError(
                f"Command failed ({result.returncode}): {' '.join(cmd)}"
                + (f"\n{detail}" if detail else ""))
        return result

    def capture(self, cmd, **kw):
        return self.run(cmd, capture=True, **kw).stdout or ""

    def write_system_file(self, path, content, mode=0o644):
        self._clear_parse_cache()
        path = Path(path)
        if mode & 0o7000:
            raise ManagerError(f"Refusing setuid/setgid mode for {path}", 4)
        if self.dry_run:
            print(f"  [dry-run] write {path}")
            return
        self.require_root_for_mutation()
        # Ancestor symlink in config trees: snapshot captures the
        # link, not the target content, so rollback could not undo
        # the write. Refuse there; docroot trees may legitimately
        # be symlinked (/var/www -> /mnt/data).
        rel = _rel_path(self, path) if is_within(path, self.root) \
            else str(path)
        if rel.startswith(("/etc/", "/opt/php-",
                           "/var/spool/cron/")):
            cursor = self.root
            for part in Path(rel).parts[1:-1]:
                cursor = cursor / part
                if cursor.is_symlink():
                    raise ManagerError(
                        "Refusing write through symlinked config "
                        f"dir: {cursor}", 4)
        # Create missing parents with explicit mode (umask must
        # not decide: 0777 or untraversable 0700 both break live
        # sites); chmod only dirs created here.
        missing = []
        cursor = path.parent
        while not cursor.exists():
            missing.append(cursor)
            cursor = cursor.parent
        for directory in reversed(missing):
            directory.mkdir()
            chmod_dir_no_follow(directory, 0o755)
        if path.parent.is_symlink() and not self.sandbox:
            raise ManagerError(
                f"Refusing write through symlinked dir: {path.parent}", 4)
        fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                        prefix=".php-manager-")
        try:
            data = content.encode("utf-8")
            write_all(fd, data)
            os.fsync(fd)
            # fd-based chmod/chown/verify: name-based calls
            # follow symlinks if the tmp name is swapped in a
            # user-writable parent dir.
            os.fchmod(fd, mode)
            try:
                info = path.lstat()
                if not stat.S_ISLNK(info.st_mode):
                    os.fchown(fd, info.st_uid, info.st_gid)
            except OSError:
                pass
            os.lseek(fd, 0, os.SEEK_SET)
            read_back = b""
            while len(read_back) < len(data):
                chunk = os.read(fd, len(data) - len(read_back))
                if not chunk:
                    break
                read_back += chunk
            os.close(fd)
            fd = None
            if read_back != data:
                raise ManagerError(
                    f"Partial write detected for {path}", 4)
            os.replace(tmp_name, path)  # atomic; never follows symlink
            fsync_dir(path.parent)
        except BaseException:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            Path(tmp_name).unlink(missing_ok=True)
            raise

    def _verify_privileged_file(self, path, expected_sha256):
        """Checksum a root-owned file after a sudo install (SEC-012/014).
        Reads it directly when possible, else via privileged sha256sum
        with a fixed argv and strict output parsing."""
        try:
            actual = file_digest(path)
        except OSError:
            out = self.capture(["sha256sum", "--", str(path)],
                               privileged=True)
            match = re.match(r"([a-f0-9]{64})\s", out)
            actual = match.group(1) if match else None
        if actual != expected_sha256:
            raise ManagerError(
                f"Checksum mismatch after privileged install: {path}", 4)

    def remove_system_path(self, path):
        self._clear_parse_cache()
        """SEC-015/016: deletion only inside the managed namespace,
        never a generic rm -rf authorization."""
        path = Path(path)
        rel = _rel_path(self, path) if is_within(path, self.root) \
            else ""
        allowed = (restore_path_allowed(self, path) and rel not in (
            "/etc/nginx", "/etc/php", "/etc/systemd/system",
            "/etc/supervisor", "/etc/cron.d", "/var/www")) or bool(
            re.fullmatch(r"/opt/\.php-\d+\.\d+\.\d+\.tmp-(?:\d+|[a-f0-9]{12})", rel)
            or re.fullmatch(
                r"/etc/systemd/system/\..+\.(?:restore|pre-rollback)"
                r"-[a-f0-9]{12}", rel)
            or re.fullmatch(
                r"/usr/local/bin/\..+\.(?:restore|pre-rollback)"
                r"-[a-f0-9]{12}", rel)
            or (re.fullmatch(
                    r"\..+\.(?:restore|pre-rollback)-[a-f0-9]{12}",
                    path.name)
                and len(Path(rel).parts) >= 3))
        if not allowed:
            raise ManagerError(f"Refusing to remove unsafe path: {path}", 4)
        if self.dry_run:
            print(f"  [dry-run] remove {path}")
            return
        self.require_root_for_mutation()
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)

    def ensure_state_dirs(self):
        if self.dry_run:
            return
        for directory in (self.state_dir, self.backup_root):
            if directory.is_symlink():
                raise ManagerError(
                    f"Refusing symlinked state dir: {directory}", 4)
            if directory.exists():
                info = directory.lstat()
                if info.st_uid not in (0, os.geteuid()):
                    raise ManagerError(
                        f"State dir owned by untrusted uid "
                        f"{info.st_uid}: {directory}", 4)
                if info.st_mode & 0o002 or (
                info.st_mode & 0o020 and not self.sandbox):
                    raise ManagerError(
                        f"State dir is group/world-writable: {directory}", 4)
                if (info.st_mode & 0o777) != 0o700:
                    # Repair permission drift (e.g. chmod 0755 by
                    # hand) instead of silently leaking metadata.
                    chmod_dir_no_follow(directory, 0o700)
                continue
            self.require_root_for_mutation()
            directory.mkdir(parents=True, exist_ok=True)
            chmod_dir_no_follow(directory, 0o700)

    def acquire_lock(self):
        if self.dry_run:
            return
        self.ensure_state_dirs()
        try:
            fd = os.open(self.state_dir / "lock",
                         os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            os.fchmod(fd, 0o600)
        except OSError as exc:
            raise ManagerError(
                f"Cannot open lock file in {self.state_dir}: "
                f"{exc} (symlink or permission problem; inspect "
                "the state dir, do not delete state files "
                "blindly)", 4) from exc
        handle = os.fdopen(fd, "a+")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as flock_exc:
            import errno as _errno
            if flock_exc.errno not in (_errno.EWOULDBLOCK,
                                       _errno.EACCES):
                handle.close()
                raise ManagerError(
                    f"Cannot lock state dir {self.state_dir}: "
                    f"{flock_exc}. The state dir must be on a "
                    "local filesystem supporting flock (not NFS).",
                    4) from flock_exc
            holder = ""
            try:
                handle.seek(0)
                holder = handle.read(500).strip()
            except OSError:
                pass
            handle.close()
            raise ManagerError(
                self.t("err_lock")
                + (f" Holder: {holder}" if holder else ""), 3)
        try:
            if not self.sandbox:
                handle.seek(0)
                handle.truncate()
                handle.write(
                    f"pid={os.getpid()} started="
                    f"{datetime.now(timezone.utc).isoformat()} "
                    f"argv={' '.join(sys.argv[1:])[:200]}\n")
                handle.flush()
        except OSError:
            pass
        self._lock_handle = handle

    def log(self, event, detail=""):
        if self.dry_run:
            return
        try:
            self.ensure_state_dirs()
            clean = re.sub(r"[\r\n]+", " ", f"{event} {detail}")
            line = f"{datetime.now(timezone.utc).isoformat()} {clean}\n"
            log_path = self.state_dir / "manager.log"
            if log_path.is_symlink():
                return
            try:
                if log_path.exists() and \
                        log_path.stat().st_size > 5 * 1024 * 1024:
                    for index in (2, 1):
                        older = self.state_dir / f"manager.log.{index}"
                        newer = self.state_dir / \
                            f"manager.log.{index + 1}"
                        if older.exists() and not older.is_symlink():
                            os.replace(older, newer)
                    os.replace(log_path,
                               self.state_dir / "manager.log.1")
            except OSError:
                pass
            fd = os.open(log_path, os.O_WRONLY | os.O_CREAT
                         | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(line)
        except Exception:
            pass  # logging must never fail a finished operation

    # -- transaction journal (SEC-010 kill recovery) -------------------
    @property
    def journal_path(self):
        return self.state_dir / "rollback-journal.json"

    def _validate_journal(self, data, verify_integrity=True):
        """SEC-016: strict, HMAC-authenticated journal schema.

        The journal never stores stage/trash paths. Recovery derives
        the only deletable names from the validated backup manifest
        paths plus the transaction IDs below, so a forged journal
        cannot authorize deleting arbitrary paths. Legacy unsigned
        journals are rejected, never trusted.
        """
        def bad(reason):
            raise ManagerError(f"Rollback journal invalid: {reason}; "
                               "manual recovery required", 4)
        if not isinstance(data, dict):
            bad("not an object")
        expected_keys = {"schema", "kind", "transaction_id",
                         "recovery_transaction_id", "backup_id",
                         "pre_rollback_id", "host_id", "phase", "pid",
                         "created_at", "integrity"}
        # transaction_kind distinguishes a rollback (backup_id is
        # the committed desired state) from an APT transaction
        # (backup_id is the pre-transaction rollback backup, so a
        # committed APT journal must not be verified against it).
        # Journals written before the field existed are rollbacks.
        allowed = [expected_keys,
                   expected_keys | {"transaction_kind"},
                   expected_keys | {"apt_trust_digest"},
                   expected_keys | {"transaction_kind",
                                    "apt_trust_digest"}]
        if set(data) not in allowed:
            bad(f"keys {sorted(set(data) ^ expected_keys)}")
        digest = data.get("apt_trust_digest")
        if digest is not None and not (
                isinstance(digest, str) and SHA_RE.fullmatch(digest)):
            bad("apt_trust_digest")
        if data.get("transaction_kind", "rollback") not in (
                "rollback", "apt", "install", "mutation"):
            bad("transaction_kind")
        if data["schema"] != 1 or isinstance(data["schema"], bool) \
                or data["kind"] != "rollback-journal":
            bad("schema/kind")
        for field in ("transaction_id", "recovery_transaction_id"):
            value = data[field]
            if value is not None and (not isinstance(value, str)
                    or not re.fullmatch(r"[a-f0-9]{32}", value)):
                bad(field)
        if data["transaction_id"] is None:
            bad("transaction_id")
        if data["recovery_transaction_id"] == data["transaction_id"]:
            bad("recovery transaction equals transaction")
        for field in ("backup_id", "pre_rollback_id"):
            if not isinstance(data[field], str) \
                    or not BACKUP_ID_RE.fullmatch(data[field]):
                bad(field)
        if "-pre-rollback-" not in data["pre_rollback_id"]:
            bad("pre_rollback_id is not a pre-rollback backup")
        if data["backup_id"] == data["pre_rollback_id"]:
            bad("backup_id equals pre_rollback_id")
        if data["host_id"] != host_identity(self):
            bad("host_id")
        if data["phase"] not in ("prepared", "staged", "swapped",
                                 "apt-pending", "recovering",
                                 "recovery-failed", "committed",
                                 "recovered", "install-prepared",
                                 "install-building", "install-staged",
                                 "install-swapped",
                                 "install-configuring",
                                 "mutation-pending"):
            bad("phase")
        if not isinstance(data["pid"], int) \
                or isinstance(data["pid"], bool) \
                or not 1 <= data["pid"] <= 4194304:
            bad("pid")
        try:
            datetime.fromisoformat(str(data["created_at"]))
        except ValueError:
            bad("created_at")
        if verify_integrity:
            integrity = data["integrity"]
            if not isinstance(integrity, str) \
                    or not SHA_RE.fullmatch(integrity):
                bad("integrity")
            expected = journal_integrity(self, data)
            if expected is None or not hmac.compare_digest(
                    integrity.lower(), expected):
                bad("integrity check failed")
        return data

    def write_journal(self, data):
        if self.dry_run:
            return data
        self.require_root_for_mutation()
        self.ensure_state_dirs()
        signed = dict(data)
        # SEC-028: bind operator APT consent into the journal so
        # recovery auto-consents only to the identical finding set.
        if getattr(self, "_apt_trust_digest", None) and \
                "apt_trust_digest" not in signed:
            signed["apt_trust_digest"] = self._apt_trust_digest
        signed["integrity"] = "0" * 64
        self._validate_journal(signed, verify_integrity=False)
        signed["integrity"] = journal_integrity(
            self, signed, create_key=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.state_dir), prefix=".rollback-journal-")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as handle:
                write_all(handle.fileno(),
                          (json.dumps(signed, indent=2) + "\n").encode())
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.journal_path)
            fsync_dir(self.state_dir)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
        return signed

    def read_journal(self):
        if self.journal_path.is_symlink():
            raise ManagerError(
                "Rollback journal is a symlink; manual recovery "
                "required", 4)
        if not self.journal_path.exists():
            return None
        fd = os.open(self.journal_path,
                     os.O_RDONLY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) \
                    or info.st_uid not in (0, os.geteuid()) \
                    or info.st_mode & 0o077 \
                    or info.st_size > 64 * 1024:
                raise ManagerError("Rollback journal has unsafe "
                                   "owner/mode/type/size", 4)
            raw = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                raw += chunk
                if len(raw) > 64 * 1024:
                    raise ManagerError("Rollback journal too large", 4)
        finally:
            os.close(fd)
        try:
            data = json_loads_safe(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ManagerError(f"Corrupt rollback journal: {exc}", 4)
        return self._validate_journal(data)

    def clear_journal(self):
        if self.dry_run:
            return
        self.journal_path.unlink(missing_ok=True)
        fsync_dir(self.state_dir)

    def require_root_for_mutation(self):
        """SEC-015: one privileged code path for root and sudo.

        Mutating operations require euid 0 on a real host. `sudo
        php-manager ...` satisfies this (the build still runs as
        SUDO_USER); a non-root invoker escalating per command does
        not, because state/backup/staging ownership then differs
        from the root path and privileged copies would read
        build-user-mutable trees. That mode is disabled rather
        than approximated. Dry-run and sandbox are exempt;
        read-only commands stay available unprivileged.
        """
        if self.dry_run or self.sandbox or os.geteuid() == 0:
            return
        raise ManagerError(
            "Mutating operations require root: run "
            "'sudo php-manager ...' (whole-process elevation) or as "
            "root. Per-command sudo mode is disabled for safety "
            "(SEC-015); --dry-run and read-only commands work "
            "unprivileged.", 3)

    # -- preflight ------------------------------------------------------
    def os_release(self):
        data = {}
        try:
            for line in self.p("/etc/os-release").read_text(
                    encoding="utf-8", errors="replace").splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    data[key] = value.strip().strip('"')
        except OSError:
            pass
        return data

    def check_ubuntu(self):
        info = self.os_release()
        if info.get("ID") != "ubuntu":
            raise ManagerError(self.t("err_ubuntu"), 3)
        if info.get("VERSION_ID") not in ("24.04",):
            print(self.t("warn_untested_ubuntu",
                          version=info.get("VERSION_ID", "?")))
        return info

    def check_no_panel(self):
        for marker in PANEL_MARKERS:
            if self.p(marker).exists() or self.p(marker).is_symlink():
                raise ManagerError(
                    self.t("err_managed_hosting", marker=marker), 3)

    def systemd_running(self):
        if self.sandbox:
            return False
        result = self.run(["systemctl", "is-system-running"],
                          check=False, capture=True, timeout=10)
        return result.stdout.strip() in ("running", "degraded")

    def preflight_mutating(self, need_nginx=False, need_systemd=False):
        self.require_root_for_mutation()
        if not self.sandbox and not self.dry_run and not getattr(
                self, "_priority_lowered", False):
            # Item 8: backup/checksum/copy/restore phases run in
            # this process; lower our own CPU/IO priority so
            # production services always win.
            self._priority_lowered = True
            try:
                os.nice(10)
            except OSError:
                pass
            try:
                import ctypes
                libc = ctypes.CDLL("libc.so.6", use_errno=True)
                # ioprio_set(IOPRIO_WHO_PROCESS=1, 0,
                #   IOPRIO_CLASS_IDLE=3 << 13), arch-mapped
                import platform as _platform
                _nr = {"x86_64": 251, "aarch64": 30,
                       "armv7l": 314, "riscv64": 30}.get(
                           _platform.machine())
                if _nr is not None:
                    libc.syscall(_nr, 1, 0, 3 << 13)
            except Exception:
                pass
        self.check_ubuntu()
        self.check_no_panel()
        # SEC-010: an unfinished rollback transaction must be recovered
        # before any new mutation, never silently layered over.
        if not self.dry_run and (self.journal_path.exists()
                                 or self.journal_path.is_symlink()) \
                and not getattr(self, "_recovering", False) \
                and not getattr(self, "_journal_active", False):
            raise ManagerError(
                "Unfinished rollback transaction found; run "
                "'php-manager recover' before mutating anything", 3)
        if need_nginx and not self.nginx_present():
            raise ManagerError(self.t("err_nginx_missing"), 3)
        if not self.sandbox and not self.dry_run \
                and not self.systemd_running():
            if need_systemd or need_nginx:
                raise ManagerError(
                    "systemd is not running; runtime-affecting "
                    "mutation is disabled rather than unverifiable "
                    "(SEC-017)", 3)
            print(self.t("warn_no_systemd"))

    def nginx_present(self):
        return (self.p("/etc/nginx/nginx.conf").exists()
                or _which("nginx") is not None and not self.sandbox)

    # -- discovery ------------------------------------------------------
    def discover(self, offline=False):
        cache = self.state_dir / "discovery-cache.json"
        if offline:
            try:
                if cache.is_symlink():
                    raise ValueError("cache is a symlink")
                data = json_loads_safe(read_capped(cache, 1024 * 1024))
                rows = []
                for row in data["releases"]:
                    version, branch = row["version"], row["branch"]
                    if not VERSION_RE.fullmatch(version) \
                            or not BRANCH_RE.fullmatch(branch) \
                            or not version.startswith(branch + ".") \
                            or not SHA_RE.fullmatch(row["sha256"]):
                        raise ValueError("cache release record invalid")
                    rows.append({"branch": branch, "version": version,
                                 "sha256": row["sha256"].lower(),
                                 "date": str(row.get("date", "")),
                                 "supported": bool(row.get("supported"))})
                if not rows:
                    raise ValueError("cache empty")
                queried = str(data["queried_at"])
                try:
                    age_days = (datetime.now(timezone.utc)
                                - datetime.fromisoformat(
                                    queried.replace("Z", "+00:00"))
                                ).days
                except ValueError:
                    age_days = 9999
                if age_days < 0:
                    age_days = 9999  # future timestamp: untrusted
                if age_days > 30:
                    raise ValueError(
                        f"discovery cache is {age_days} days old "
                        "(>30); refusing stale releases offline")
                if age_days > 7:
                    # Stale cache must not claim a branch is
                    # still supported.
                    for row in rows:
                        row["supported"] = False
                    print(f"Warning: discovery cache is {age_days} "
                          "days old; treating all branches as "
                          "unsupported (use --allow-unsupported "
                          "to proceed)", file=sys.stderr)
                return rows, queried + " (cache)"
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise ManagerError(
                    self.t("err_discovery",
                           error=f"discovery cache invalid, old "
                                 f"or missing ({exc}); delete "
                                 f"{cache} and re-run discover "
                                 f"online"), 5)
        try:
            rows = parse_active(fetch_json(ACTIVE_URL))
        except Exception as exc:
            # Network failure: fall back to the validated discovery
            # cache (tarball SHA-256 is still verified at download).
            # No cache -> fail closed.
            try:
                rows, queried = self.discover(offline=True)
                print(f"Warning: php.net unreachable ({exc}); using "
                      f"discovery cache from {queried}",
                      file=sys.stderr)
                return rows, queried
            except ManagerError:
                raise ManagerError(
                    self.t("err_discovery", error=str(exc)), 5)
        queried = datetime.now(timezone.utc).isoformat()
        # Read-only command: never create state/backup dirs on a
        # live server just to cache discovery. Cache only into an
        # existing, safe state dir, best-effort.
        if not self.dry_run and self.state_dir.is_dir() \
                and not self.state_dir.is_symlink():
            try:
                if not cache.is_symlink():
                    fd, tmp_name = tempfile.mkstemp(
                        dir=str(cache.parent), prefix=".discovery-")
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        handle.write(json.dumps(
                            {"queried_at": queried, "releases": rows},
                            indent=2))
                    os.replace(tmp_name, cache)
            except (OSError, ManagerError):
                pass
        return rows, queried

    def find_release(self, version=None, branch=None, offline=False):
        rows, queried = self.discover(offline=offline)
        if branch:
            for row in rows:
                if row["branch"] == branch:
                    return row, queried
            raise ManagerError(
                self.t("err_discovery",
                       error=f"branch {branch} not supported upstream"), 5)
        if version:
            for row in rows:
                if row["version"] == version:
                    return row, queried
            # Exact older/EOL version: look it up, mark unsupported.
            try:
                index = parse_index(
                    fetch_json(INDEX_URL.format(branch=branch_of(version))),
                    branch_of(version))
            except Exception as exc:
                raise ManagerError(self.t("err_discovery", error=str(exc)), 5)
            if version in index:
                return index[version], queried
            raise ManagerError(
                self.t("err_discovery",
                       error=f"PHP {version} not found on php.net"), 5)
        return rows[0], queried

    # -- inventory --------------------------------------------------------
    def is_managed(self, version):
        return (self.prefix(version) / ".php-manager.json").exists()

    def _php_version_of(self, binary):
        try:
            out = self.capture([str(binary), "-n", "-v"], check=False,
                               timeout=30)
        except OSError:
            return None
        match = re.search(r"PHP (\d+\.\d+\.\d+)", out)
        return match.group(1) if match else None

    def _dpkg_owned(self, path):
        if self.sandbox:
            return True  # fixture binaries
        result = self.run(["dpkg", "-S", str(path)], check=False,
                          capture=True)
        return result.returncode == 0

    def _dpkg_owner_package(self, path):
        if self.sandbox:
            return None
        result = self.run(["dpkg", "-S", str(path)], check=False,
                          capture=True)
        if result.returncode != 0:
            return None
        first = (result.stdout or "").splitlines()
        if not first or ":" not in first[0]:
            return None
        return first[0].split(":", 1)[0].strip()

    def _trusted_path(self, path, directory=False):
        """SEC-019: provenance gate before executing any PHP binary.
        Real hosts: root-owned, not group/other-writable, never a
        symlink, no setuid/setgid. Sandbox fixtures may be owned by
        the test invoker."""
        path = Path(path)
        try:
            info = path.lstat()
        except OSError:
            return False
        if stat.S_ISLNK(info.st_mode):
            return False
        if directory and not stat.S_ISDIR(info.st_mode):
            return False
        if not directory and not stat.S_ISREG(info.st_mode):
            return False
        owners = (0, os.geteuid()) if self.sandbox else (0,)
        if info.st_uid not in owners:
            return False
        if info.st_mode & 0o002 or (
                info.st_mode & 0o020 and not self.sandbox):
            return False
        if not directory and info.st_mode & 0o6000:
            return False
        return True

    def installed(self):
        """Managed + APT installs. Unknown /opt binaries are listed but
        never executed (planted-binary protection)."""
        rows = []
        opt = self.p("/opt")
        if opt.is_dir():
            for prefix in sorted(opt.glob("php-*")):
                marker = prefix / ".php-manager.json"
                binary = prefix / "bin" / "php"
                if marker.exists() and binary.exists() \
                        and not prefix.is_symlink() \
                        and not marker.is_symlink() \
                        and not binary.is_symlink():
                    try:
                        meta = json_loads_safe(read_capped(marker, 1024 * 1024))
                        version = meta["version"]
                        # SEC-019: marker agrees with the directory,
                        # the whole exec-relevant tree is root-owned
                        # and not writable by group/other (no planted
                        # binary, ini or .so), and recorded binary
                        # hashes match when present.
                        if not VERSION_RE.fullmatch(str(version)) \
                                or prefix.name != f"php-{version}" \
                                or not self._trusted_path(prefix, True) \
                                or not self._trusted_path(marker) \
                                or not self._trusted_path(binary):
                            raise ValueError("untrusted marker")
                        for sub in ("bin", "sbin", "etc", "etc/conf.d",
                                    "etc/pool.d"):
                            sub_path = prefix / sub
                            if sub_path.exists() and not \
                                    self._trusted_path(sub_path, True):
                                raise ValueError(f"untrusted {sub}")
                        for rel in ("sbin/php-fpm", "bin/phpize",
                                    "bin/php-config"):
                            tool = prefix / rel
                            if tool.exists() and not \
                                    self._trusted_path(tool):
                                raise ValueError(f"untrusted {rel}")
                        hashes = meta.get("binary_hashes") or {}
                        if not isinstance(hashes, dict):
                            raise ValueError("binary_hashes invalid")
                        for rel, digest in hashes.items():
                            if rel not in ("bin/php", "sbin/php-fpm",
                                           "bin/phpize",
                                           "bin/php-config") \
                                    or not SHA_RE.fullmatch(str(digest)) \
                                    or file_digest(prefix / rel) \
                                    != str(digest).lower():
                                raise ValueError(
                                    f"binary hash mismatch {rel}")
                    except (OSError, ValueError, KeyError, TypeError,
                            AttributeError):
                        rows.append({"version": prefix.name[4:],
                                     "kind": "unknown",
                                     "binary": str(binary),
                                     "prefix": str(prefix),
                                     "verified": False})
                        continue
                    rows.append({"version": version, "kind": "managed",
                                 "binary": str(binary),
                                 "prefix": str(prefix), "verified": True})
                elif binary.exists():
                    rows.append({"version": prefix.name[4:], "kind": "unknown",
                                 "binary": str(binary),
                                 "prefix": str(prefix), "verified": False})
        usr_bin = self.p("/usr/bin")
        if usr_bin.is_dir():
            for binary in sorted(usr_bin.glob("php[0-9]*.[0-9]*")):
                if not re.fullmatch(r"php\d+\.\d+", binary.name):
                    continue
                # SEC-019: dpkg ownership alone is not provenance:
                # the file itself must be a root-owned regular file
                # (not a symlink to a planted binary), owned by the
                # exact php<branch>-cli package, and report a
                # version inside that branch before it is executed
                # again anywhere.
                if not self._trusted_path(binary):
                    continue
                branch = binary.name[3:]
                if not self.sandbox and \
                        self._dpkg_owner_package(binary) \
                        != f"php{branch}-cli":
                    continue
                version = self._php_version_of(binary)
                if version and branch_of(version) == branch:
                    rows.append({"version": version, "kind": "apt",
                                 "binary": str(binary), "prefix": None,
                                 "verified": True})
        rows.sort(key=lambda r: version_key(r["version"])
                  if VERSION_RE.fullmatch(r["version"]) else (0,),
                  reverse=True)
        return rows

    def find_installed(self, version):
        for row in self.installed():
            if row["version"] == version and row["verified"]:
                return row
            if row["kind"] == "apt" and branch_of(row["version"]) == version:
                return row
        return None

    def alternatives_target(self):
        if self.sandbox:
            link = self.p("/etc/alternatives/php")
            return os.readlink(link) if link.is_symlink() else None
        result = self.run(["update-alternatives", "--query", "php"],
                          check=False, capture=True, timeout=10)
        for line in result.stdout.splitlines():
            if line.startswith("Value:"):
                return line.split(":", 1)[1].strip()
        return None

    def alternatives_state(self):
        """SEC-017: target + auto/manual mode + priority."""
        if self.sandbox:
            return {"target": self.alternatives_target(),
                    "mode": "manual", "priority": 100}
        result = self.run(["update-alternatives", "--query", "php"],
                          check=False, capture=True, timeout=10)
        target = mode = None
        priority = None
        current_alt = None
        for line in result.stdout.splitlines():
            if line.startswith("Status:"):
                mode = line.split(":", 1)[1].strip()
            elif line.startswith("Value:"):
                target = line.split(":", 1)[1].strip()
            elif line.startswith("Alternative:"):
                current_alt = line.split(":", 1)[1].strip()
            elif line.startswith("Priority:") and current_alt == target:
                try:
                    priority = int(line.split(":", 1)[1].strip())
                except ValueError:
                    priority = None
        return {"target": target, "mode": mode, "priority": priority}

    def default_cli(self):
        """SEC-019: never execute an alternatives target that is not
        a verified install. Unknown targets report version=None and
        unverified=True; callers needing parity fail closed."""
        target = self.alternatives_target()
        binary = target or (str(self.p("/usr/bin/php"))
                            if self.p("/usr/bin/php").exists() else None)
        version = None
        if binary:
            # Ubuntu php.default resolves to the APT binary.
            resolved = binary
            if Path(binary).name == "php.default":
                for row in self.installed():
                    if row["kind"] == "apt" and row["verified"]:
                        resolved = row["binary"]
                        break
            for row in self.installed():
                if not row["verified"]:
                    continue
                if row["binary"] in (binary, resolved) or (
                        row["kind"] == "managed"
                        and is_within(Path(binary),
                                      Path(row["prefix"]))):
                    version = row["version"]
                    break
        return {"binary": binary, "version": version,
                "mode": self.alternatives_state().get("mode"),
                "unverified": bool(binary) and version is None}

    def extensions(self, version):
        row = self.find_installed(version)
        if not row:
            raise ManagerError(self.t("err_not_installed", version=version), 3)
        # List with the version's own ini scan dir so enabled shared
        # extensions (PECL) are visible; -n would hide them and make
        # enable-verification always fail. Env is pinned to the
        # managed/APT config tree, never inherited PHPRC.
        env = {"PATH": SYSTEM_PATH}
        if row["kind"] == "managed":
            env["PHPRC"] = str(self.prefix(version) / "etc")
            env["PHP_INI_SCAN_DIR"] = str(
                self.prefix(version) / "etc" / "conf.d")
        else:
            env["PHP_INI_SCAN_DIR"] = str(
                self.p(f"/etc/php/{branch_of(version)}/cli/conf.d"))
        result = self.run([row["binary"], "-m"], check=False,
                          capture=True, timeout=30, env=env)
        if result.returncode != 0 or not result.stdout.strip():
            raise ManagerError(
                f"Cannot list extensions for PHP {version}", 4)
        out = result.stdout
        mods = []
        for line in out.splitlines():
            line = line.strip()
            if line and not line.startswith("["):
                name = line.lower().replace(" ", "_")
                mods.append("opcache" if name == "zend_opcache" else name)
        return sorted(set(mods))

    def fpm_extensions(self, version):
        """Extensions as the FPM SAPI loads them (item 9): same
        binary, FPM php.ini + FPM conf.d scan dir, not CLI's.
        Pool php_admin_value cannot load extensions (PHP_INI_SYSTEM
        only in php.ini), so ini-driven list is the FPM list."""
        row = self.find_installed(version)
        if not row:
            raise ManagerError(
                self.t("err_not_installed", version=version), 3)
        env = {"PATH": SYSTEM_PATH}
        if row["kind"] == "managed":
            env["PHPRC"] = str(self.prefix(version) / "etc")
            env["PHP_INI_SCAN_DIR"] = str(
                self.prefix(version) / "etc" / "conf.d")
        else:
            fpm_dir = self.p(f"/etc/php/{branch_of(version)}/fpm")
            env["PHPRC"] = str(fpm_dir)
            env["PHP_INI_SCAN_DIR"] = str(fpm_dir / "conf.d")
        result = self.run([row["binary"], "-m"], check=False,
                          capture=True, timeout=30, env=env)
        if result.returncode != 0 or not result.stdout.strip():
            raise ManagerError(
                f"Cannot list FPM extensions for PHP {version}", 4)
        mods = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if line and not line.startswith("["):
                name = line.lower().replace(" ", "_")
                mods.append("opcache" if name == "zend_opcache"
                            else name)
        return sorted(set(mods))

    def missing_fpm_extensions(self, from_version, to_version):
        if not from_version or from_version == to_version:
            return []
        before = set(self.fpm_extensions(from_version))
        after = set(self.fpm_extensions(to_version))
        return sorted((before - after) - {"mysqlnd", "pdo"})

    def missing_extensions(self, from_version, to_version):
        if not from_version or from_version == to_version:
            return []
        before = set(self.extensions(from_version))
        after = set(self.extensions(to_version))
        ignore = {"core", "standard", "spl", "reflection", "pcre", "date",
                  "libxml", "random", "hash", "json", "filter", "ctype",
                  "fileinfo", "tokenizer", "xml", "dom", "simplexml",
                  "xmlreader", "xmlwriter", "phar", "posix", "session",
                  "sockets", "zlib", "openssl", "mbstring", "intl"}
        # Parity matters for app-facing extensions; core always-present
        # modules are excluded only when present in both anyway. Keep the
        # full diff except modules PHP itself renamed/removed upstream.
        return sorted((before - after) - {"mysqlnd", "pdo"})

    def parse_pools(self):
        return self._cached_parse("parse_pools", self._parse_pools_uncached)

    def _parse_pools_uncached(self):
        """Every pool of every known master, following include=.

        Item 6: multiple pools per file, include chains and
        per-pool php_admin_value precedence must all count;
        anything unparseable is marked unknown so budget gates
        fail closed instead of silently undercounting."""
        pools = []
        roots = []  # (config file, version)
        etc_php = self.p("/etc/php")
        if etc_php.is_dir():
            for conf in sorted(etc_php.glob("*/fpm/php-fpm.conf")):
                match = re.search(r"/etc/php/(\d+\.\d+)/", str(conf))
                roots.append((conf, match.group(1) if match else None))
            for conf in sorted(etc_php.glob("*/fpm/pool.d/*.conf")):
                match = re.search(r"/etc/php/(\d+\.\d+)/", str(conf))
                roots.append((conf, match.group(1) if match else None))
        opt = self.p("/opt")
        if opt.is_dir():
            for conf in sorted(opt.glob("php-*/etc/php-fpm.conf")):
                match = re.search(r"/opt/php-(\d+\.\d+\.\d+)/",
                                  str(conf))
                roots.append((conf, match.group(1) if match else None))
            for conf in sorted(opt.glob("php-*/etc/pool.d/*.conf")):
                match = re.search(r"/opt/php-(\d+\.\d+\.\d+)/",
                                  str(conf))
                roots.append((conf, match.group(1) if match else None))
        seen_files = set()
        seen_pools = set()

        def visit(conf, version, depth):
            real = str(conf)
            if real in seen_files or depth > 8:
                return
            seen_files.add(real)
            try:
                text = read_capped(conf, 16 * MIB)
            except OSError:
                pools.append({"file": real, "name": conf.stem,
                              "listen": None, "user": None,
                              "group": None, "max_children": None,
                              "memory_limit": None,
                              "version": version, "unknown": True})
                return
            # Follow include= (glob, relative to the config dir).
            for pattern in re.findall(
                    r"(?mi)^\s*include\s*=\s*(\S+)", text):
                pattern = pattern.strip("\"'")
                if not pattern.startswith("/"):
                    pattern = str(conf.parent / pattern)
                if self.sandbox:
                    rel = pattern
                    root_text = str(self.root).rstrip("/")
                    if rel.startswith(root_text + "/"):
                        rel = rel[len(root_text) + 1:]
                    matched = sorted(self.root.glob(rel.lstrip("/")))
                else:
                    matched = sorted(Path("/").glob(
                        pattern.lstrip("/")))
                if not matched:
                    pools.append({"file": real, "name": "include",
                                  "listen": None, "user": None,
                                  "group": None,
                                  "max_children": None,
                                  "memory_limit": None,
                                  "version": version,
                                  "unknown": True})
                for inc in matched:
                    visit(inc, version, depth + 1)
            # One entry per [section]; [global] is not a pool.
            sections = re.split(
                r"(?m)^\s*\[([^\]]+)\]\s*(?:[;#].*)?$", text)
            pools_before = len(pools)
            for index in range(1, len(sections) - 1, 2):
                name = sections[index].strip()
                body = sections[index + 1]
                if name.lower() == "global":
                    continue
                key = (real, name)
                if key in seen_pools:
                    continue
                seen_pools.add(key)

                def field(field_name):
                    found = re.findall(
                        r"(?mi)^\s*" + re.escape(field_name)
                        + r"\s*=\s*([^\s;#]+)", body)
                    return found[-1].strip("\"'") if found else None

                children_raw = field("pm.max_children")
                children = int(children_raw) if children_raw \
                    and re.fullmatch(r"[0-9]{1,9}", children_raw) \
                    else None
                # FPM precedence: php_admin_value beats php_value
                # regardless of order; last of each kind wins.
                mem_limit = None
                for kind in ("php_value", "php_admin_value"):
                    found = re.findall(
                        r"(?mi)^\s*" + kind
                        + r"\[memory_limit\]\s*=\s*([^\s;#]+)",
                        body)
                    if found:
                        token = found[-1].strip("\"'")
                        # Full-token validation: ${VAR}, 1.5G,
                        # 128MB must not partial-match to a
                        # small number. The winning override
                        # being unparseable fails closed even
                        # when an earlier value parsed.
                        mem_limit = token if parse_php_size(
                            token) is not None else "unparseable"
                listen = field("listen")
                pool_unknown = False
                if listen:
                    listen = listen.replace("$pool", name)
                    if "${" in listen:
                        pool_unknown = True
                entry = {
                    "file": real, "name": name,
                    "listen": listen,
                    "user": field("user"),
                    "group": field("group"),
                    "max_children": children,
                    "memory_limit": mem_limit,
                    "version": version}
                if pool_unknown:
                    entry["unknown"] = True
                pools.append(entry)
            if "pool.d" in real and len(pools) == pools_before \
                    and re.search(r"(?m)^\s*\[", text):
                pools.append({"file": real, "name": conf.stem,
                              "listen": None, "user": None,
                              "group": None, "max_children": None,
                              "memory_limit": None,
                              "version": version, "unknown": True})

        for conf, version in roots:
            visit(conf, version, 0)
        return pools

    def _nginx_config_files(self):
        """All files Nginx actually loads, following include from
        nginx.conf (item 1). Returns (files, unknowns): any
        include that cannot be resolved/read is an unknown that
        must fail closed for retire, never silently skipped."""
        prefix = self.p("/etc/nginx")
        files, unknowns, seen = [], [], set()

        def visit(path, depth):
            real = Path(os.path.realpath(path))
            if str(real) in seen or depth > 16:
                return
            seen.add(str(real))
            try:
                text = read_capped(real, 16 * MIB)
            except OSError:
                unknowns.append(f"unreadable nginx config {path}")
                return
            files.append((real, text))
            clean = strip_nginx_comments(text)
            for pattern in re.findall(r"\binclude\s+([^;]+);",
                                      clean):
                pattern = pattern.strip().strip("\"'")
                if "$" in pattern:
                    unknowns.append(
                        f"variable nginx include {pattern} in {real}")
                    continue
                if not pattern.startswith("/"):
                    pattern = str(prefix / pattern)
                if self.sandbox:
                    rel = pattern
                    root_str = str(self.root)
                    if rel.startswith(root_str + "/"):
                        rel = rel[len(root_str) + 1:]
                    matched = sorted(self.root.glob(rel.lstrip("/")))
                else:
                    matched = sorted(Path("/").glob(
                        pattern.lstrip("/")))
                # mime.types etc. have no fastcgi; still record.
                if not matched:
                    if any(ch in pattern for ch in "*?["):
                        continue  # empty glob is valid nginx
                    unknowns.append(
                        f"missing nginx include {pattern} in {real}")
                for inc in matched:
                    if inc.is_file() or inc.is_symlink():
                        visit(inc, depth + 1)

        main = prefix / "nginx.conf"
        if main.exists() or main.is_symlink():
            visit(main, 0)
        else:
            # No nginx.conf: fall back to the conventional dirs.
            # Unknown (fail closed) only when Nginx is actually
            # present; a CLI-only/Apache-only host must not be
            # blocked forever by a missing nginx.conf.
            if prefix.is_dir() or (not self.sandbox
                                   and _which("nginx")):
                unknowns.append("nginx.conf not found")
            for base in (prefix / "sites-enabled",
                         prefix / "conf.d"):
                if base.is_dir():
                    for entry in sorted(base.iterdir()):
                        if entry.is_file() or entry.is_symlink():
                            visit(entry, 0)
        return files, unknowns

    def _cached_parse(self, name, builder):
        # Opt-in only (inventory/plan batch): a stale parse
        # across mutations would be a safety bug, so default
        # is always fresh; writes clear the cache regardless.
        if not getattr(self, "_parse_cache_enabled", False):
            return builder()
        cache = getattr(self, "_parse_cache", None)
        if cache is None:
            cache = self._parse_cache = {}
        if name not in cache:
            cache[name] = builder()
        return cache[name]

    def _clear_parse_cache(self):
        self._parse_cache = {}

    def parse_sites(self):
        return self._cached_parse("sites", self._parse_sites_uncached)

    def _parse_sites_uncached(self):
        files, unknowns = self._nginx_config_files()
        # Upstreams across the whole include tree.
        upstreams = {}
        for _real, text in files:
            clean = strip_nginx_comments(text)
            for match in re.finditer(
                    r"\bupstream\s+(\S+)\s*\{([^{}]*)\}", clean):
                servers = re.findall(r"\bserver\s+([^;\s]+)",
                                     match.group(2))
                upstreams.setdefault(match.group(1), []).extend(
                    servers)
        sites = []
        file_map = {str(path): text for path, text in files}
        pending_snippet = []
        attributed = set()
        for real, text in files:
            clean = strip_nginx_comments(text)
            # fastcgi_pass outside any server block (included
            # snippet with location{}) cannot be attributed to a
            # site here: mark unknown so retire fails closed.
            spans = server_block_spans(clean)
            remainder_parts, cursor = [], 0
            for start, end in spans:
                remainder_parts.append(clean[cursor:start])
                cursor = end
            remainder_parts.append(clean[cursor:])
            remainder = "".join(remainder_parts)
            snippet_targets = []
            for target in re.findall(
                    r"fastcgi_pass\s+([^;]+);", remainder):
                snippet_targets.append(target.strip())
            # Simple set $var value; resolution (same file).
            variables = dict(re.findall(
                r"\bset\s+(\$\w+)\s+([^;]+);", clean))
            all_sets = {}
            for var_name, var_value in re.findall(
                    r"\bset\s+(\$\w+)\s+([^;]+);", clean):
                all_sets.setdefault(var_name, set()).add(
                    var_value.strip())
            for block in server_blocks(clean):
                names = re.findall(r"server_name\s+([^;]+);", block)
                name = " ".join(names) if names else None
                root = None
                depth = 0
                for token in re.finditer(
                        r"\{|\}|(?<![\w-])root\s+([^;]+);", block):
                    if token.group(0) == "{":
                        depth += 1
                    elif token.group(0) == "}":
                        depth -= 1
                    elif depth == 1 and root is None:
                        root = token.group(1).strip()
                block_vars = dict(variables)
                block_vars.update(dict(re.findall(
                    r"\bset\s+(\$\w+)\s+([^;]+);", block)))
                block_sets = {}
                for var_name, var_value in re.findall(
                        r"\bset\s+(\$\w+)\s+([^;]+);", block):
                    block_sets.setdefault(var_name, set()).add(
                        var_value.strip())
                passes, site_unknown, raw_passes = [], [], []
                snippet_files = []
                for inc in re.findall(r"\binclude\s+([^;]+);",
                                      block):
                    inc = inc.strip().strip("\"'")
                    if "$" in inc:
                        continue
                    inc_path = inc if inc.startswith("/") else \
                        str(self.p("/etc/nginx") / inc)
                    if self.sandbox and not inc_path.startswith(
                            str(self.root)):
                        inc_path = str(self.root) + inc_path
                    inc_text = file_map.get(
                        str(Path(os.path.realpath(inc_path))))
                    if inc_text is None:
                        continue
                    for target in re.findall(
                            r"fastcgi_pass\s+([^;]+);",
                            strip_nginx_comments(inc_text)):
                        target = target.strip()
                        if target.startswith("unix:") or \
                                re.fullmatch(
                                    r"[\w.-]+:\d+|"
                                    r"\[[0-9a-fA-F:]+\]:\d+",
                                    target):
                            passes.append(target)
                            snippet_files.append(
                                (inc_path, target))
                            attributed.add(target)
                for target in re.findall(
                        r"fastcgi_pass\s+([^;]+);", block):
                    target = target.strip()
                    raw_passes.append(target)
                    if target.startswith("$"):
                        # Conditional/multiple set: the serving
                        # version is data-dependent. Resolving
                        # to the last set is fail-open for
                        # retire; mark unknown instead.
                        values = block_sets.get(target) or \
                            all_sets.get(target) or set()
                        if len(values) > 1:
                            site_unknown.append(
                                f"fastcgi_pass {target} "
                                "(conditional/multiple set)")
                            continue
                        resolved = block_vars.get(target)
                        if resolved is None:
                            site_unknown.append(
                                f"fastcgi_pass {target}")
                            continue
                        target = resolved.strip().strip("\"'")
                    if "$" in target:
                        # e.g. unix:/run/php/php$v-fpm.sock: the
                        # version is data-dependent; fail closed.
                        site_unknown.append(
                            f"fastcgi_pass {target}")
                        continue
                    if target.startswith("unix:") or re.fullmatch(
                            r"[\w.-]+:\d+|\[[0-9a-fA-F:]+\]:\d+",
                            target):
                        passes.append(target)
                    elif target in upstreams:
                        for server in upstreams[target]:
                            passes.append(
                                server if server.startswith("unix:")
                                or ":" in server
                                else "unix:" + server)
                    else:
                        site_unknown.append(
                            f"fastcgi_pass {target}")
                server_name = name.strip() if name else real.name
                docroot = root
                composer_php = None
                if docroot and re.fullmatch(
                        r"/[A-Za-z0-9_./-]+", docroot) \
                        and ".." not in Path(docroot).parts:
                    for composer in (
                            self.p(docroot) / "composer.json",
                            self.p(docroot).parent
                            / "composer.json"):
                        try:
                            data = json_loads_safe(read_capped(
                                composer, 1024 * 1024))
                        except (OSError, ValueError, TypeError):
                            continue
                        if isinstance(data, dict) and isinstance(
                                data.get("require"), dict):
                            composer_php = data["require"].get("php")
                        break
                sites.append({"file": str(real),
                              "real_file": str(real),
                              "server_name": server_name,
                              "root": docroot,
                              "fastcgi_pass": passes,
                              "raw_fastcgi_pass": raw_passes,
                              "unknown": site_unknown,
                              "snippet_passes": snippet_files,
                              "composer_php": composer_php})
            for target in snippet_targets:
                pending_snippet.append((target, real))
        for target, real in pending_snippet:
            if target not in attributed:
                unknowns.append(
                    f"fastcgi_pass {target} in included "
                    f"snippet {real}")
        self._nginx_unknowns = unknowns
        return sites

    def parse_workers(self):
        return self._cached_parse("parse_workers", self._parse_workers_uncached)

    def _parse_workers_uncached(self):
        workers = []
        locations = []
        for systemd_dir in (self.p("/etc/systemd/system"),
                            self.p("/run/systemd/system"),
                            self.p("/lib/systemd/system"),
                            self.p("/usr/lib/systemd/system")):
            if not systemd_dir.is_dir():
                continue
            locations += [(f, "systemd") for f in sorted(
                systemd_dir.glob("*.service"))
                if not re.match(r"php(-src)?-?[\d.]*-fpm\.service",
                                f.name)
                and f.name != "nginx.service"]
            locations += [(f, "systemd") for f in sorted(
                systemd_dir.glob("*.service.d/*.conf"))]
            for pattern in ("*.timer", "*.socket", "*.path",
                            "*.timer.d/*.conf", "*.socket.d/*.conf"):
                locations += [(f, "systemd") for f in sorted(
                    systemd_dir.glob(pattern))]
        for user_dir in (self.p("/etc/systemd/user"),
                         self.p("/usr/lib/systemd/user")):
            if user_dir.is_dir():
                locations += [(f, "systemd-user") for f in sorted(
                    user_dir.glob("*.service"))]
                locations += [(f, "systemd-user") for f in sorted(
                    user_dir.glob("*.service.d/*.conf"))]
        # Per-user units under home dirs (bounded scan).
        home = self.p("/home")
        if home.is_dir():
            try:
                homes = sorted(home.iterdir())[:200]
            except OSError:
                homes = []
            for user_home in homes:
                unit_dir = user_home / ".config/systemd/user"
                if unit_dir.is_dir():
                    try:
                        locations += [
                            (f, "systemd-user") for f in sorted(
                                unit_dir.glob("*.service"))]
                    except OSError:
                        locations.append((unit_dir, "systemd-user"))
        for extra_dir, kind in (
                ("/etc/logrotate.d", "logrotate"),
                ("/etc/letsencrypt/renewal-hooks", "certbot-hook"),
                ("/var/spool/cron/atjobs", "at"),
                ("/usr/local/bin", "local-bin"),
                ("/usr/local/sbin", "local-bin")):
            directory = self.p(extra_dir)
            if not directory.is_dir():
                continue
            try:
                found = sorted(directory.rglob("*")) \
                    if kind == "certbot-hook" else sorted(
                        directory.iterdir())
            except OSError:
                locations.append((directory, kind))
                continue
            locations += [(f, kind) for f in found if f.is_file()]
        supervisor = self.p("/etc/supervisor")
        if supervisor.is_dir():
            locations += [(f, "supervisor") for f in sorted(
                supervisor.rglob("*.conf"))]
            locations += [(f, "supervisor") for f in sorted(
                supervisor.rglob("*.ini"))]
            # [include] files= may point anywhere.
            for conf in (supervisor / "supervisord.conf",
                         supervisor / "supervisor.conf"):
                try:
                    text = conf.read_text(encoding="utf-8",
                                          errors="replace")
                except OSError:
                    continue
                for pattern in re.findall(
                        r"(?m)^\s*files\s*=\s*(\S+)", text):
                    if not pattern.startswith("/"):
                        pattern = str(supervisor / pattern)
                    matched = sorted(self.root.glob(
                        pattern.lstrip("/"))) if self.sandbox \
                        else sorted(Path("/").glob(
                            pattern.lstrip("/")))
                    locations += [(f, "supervisor")
                                  for f in matched if f.is_file()]
        for cron_dir in ("cron.d", "cron.hourly", "cron.daily",
                         "cron.weekly", "cron.monthly"):
            directory = self.p(f"/etc/{cron_dir}")
            if directory.is_dir():
                try:
                    locations += [(f, "cron") for f in sorted(
                        directory.iterdir()) if f.is_file()]
                except OSError:
                    locations.append((directory, "cron"))
        for extra in (self.p("/etc/crontab"),
                      self.p("/etc/anacrontab")):
            if extra.exists():
                locations.append((extra, "cron"))
        spool = self.p("/var/spool/cron/crontabs")
        if spool.is_dir():
            try:
                locations += [(f, "cron") for f in sorted(
                    spool.iterdir()) if f.is_file()]
            except OSError:
                # Ubuntu spool is 1730 root:crontab: non-root
                # inventory must report unknown, not crash.
                locations.append((spool, "cron"))
        seen = set()
        for path, kind in locations:
            if str(path) in seen:
                continue
            seen.add(str(path))
            try:
                text = read_capped(path)
            except OSError:
                workers.append({"file": str(path), "kind": kind,
                                "refs": [], "unknown": True})
                continue
            refs = php_refs(text)
            # Follow one level of wrapper script referenced by
            # absolute path (ExecStart=/opt/app/run.sh etc.).
            for script in re.findall(
                    r"(?<![\w.-])(/[A-Za-z0-9_./-]+\."
                    r"(?:sh|bash|py|pl|rb))\b"
                    r"|^\s*ExecStart=(/[A-Za-z0-9_./-]+)",
                    text, re.M):
                script = script[0] or script[1]
                if not script:
                    continue
                base = Path(script).name
                if re.fullmatch(
                        r"php(?:-cgi|-fpm)?[0-9.]*", base) or \
                        re.match(r"/opt/php-[0-9.]+/(?:bin|sbin)/",
                                 script):
                    continue  # the PHP binary itself
                script_path = self.p(script) if self.sandbox \
                    else Path(script)
                script_like = bool(re.search(
                    r"\.(?:sh|bash|py|pl|rb)$", script))
                try:
                    if not script_like:
                        # Extensionless: follow only real scripts
                        # (shebang), never ELF binaries (a 5 MiB
                        # dockerd must not block retire).
                        with open(script_path, "rb") as handle:
                            head = handle.read(2)
                        if head != b"#!":
                            continue
                    refs = sorted(set(refs) | set(php_refs(
                        read_capped(script_path))))
                except OSError:
                    if script_like:
                        workers.append(
                            {"file": str(script_path),
                             "kind": kind, "refs": [],
                             "unknown": True})
            if refs:
                workers.append({"file": str(path), "kind": kind,
                                "refs": refs})
        return workers

    def consumers_of(self, version):
        """Everything still pointing at this PHP version, plus
        unknowns that cannot be proven unrelated (item 1:
        unresolvable dependency => refuse disable/remove)."""
        consumers = []
        branch = branch_of(version)
        sockets = {normalize_socket_path(self.socket_path(version))}
        for pool in self.parse_pools():
            if pool["listen"] and (
                    pool.get("version") in (version, branch)
                    or f"php{branch}" in pool["listen"]
                    or f"php-src-{version}" in pool["listen"]):
                sockets.add(normalize_socket_path(pool["listen"]))
        # TCP pools: listen=9000 / 127.0.0.1:9000 / localhost:9000
        # / [::1]:9000 are the same endpoint.
        def tcp_port(value):
            text = str(value).strip()
            if re.fullmatch(r"\d{2,5}", text):
                return text
            match = re.fullmatch(
                r"(?:\*|[\w.-]+|\[[0-9a-fA-F:]+\]):(\d{2,5})",
                text)
            return match.group(1) if match else None
        tcp_ports = {tcp_port(pool["listen"])
                     for pool in self.parse_pools()
                     if pool["listen"] and pool.get("version") in
                     (version, branch)}
        tcp_ports.discard(None)
        for site in self.parse_sites():
            for target in site["fastcgi_pass"]:
                clean = normalize_socket_path(
                    target.replace("unix:", ""))
                if clean in sockets or f"php{branch}-fpm" in clean \
                        or f"php-src-{version}" in clean \
                        or (tcp_port(clean) is not None
                            and tcp_port(clean) in tcp_ports):
                    consumers.append(f"site:{site['server_name']}")
            for unknown in site.get("unknown", []):
                consumers.append(
                    f"unknown:site:{site['server_name']}:{unknown}")
        for unknown in getattr(self, "_nginx_unknowns", []):
            consumers.append(f"unknown:nginx:{unknown}")
        for worker in self.parse_workers():
            if (worker["kind"] == "logrotate"
                    and Path(worker["file"]).name
                    == f"php-src-{version}") or (
                    worker["kind"] == "systemd"
                    and Path(worker["file"]).name
                    == f"php-src-{version}-fpm.service"):
                continue  # own unit/logrotate, not a consumer
            if worker.get("unknown"):
                consumers.append(
                    f"unknown:{worker['kind']}:{worker['file']}")
                continue
            for ref in worker["refs"]:
                if ref == version or ref == branch or (
                        ref == "default"
                        and self.default_cli()["version"] == version):
                    consumers.append(
                        f"{worker['kind']}:{worker['file']}")
                    break
        if self.default_cli()["version"] == version:
            consumers.append("cli:default")
        consumers.extend(self.apache_consumers(version))
        consumers.extend(self.running_consumers(version))
        return sorted(set(consumers))

    def apache_consumers(self, version):
        """Apache is not managed by this tool, but it can serve
        PHP via mod_php or proxy to FPM: retire must see it."""
        branch = branch_of(version)
        base = self.p("/etc/apache2")
        if not base.is_dir():
            return []
        found = []
        try:
            files = [f for f in sorted(base.rglob("*"))
                     if f.is_file()]
        except OSError:
            return ["unknown:apache:/etc/apache2 unreadable"]
        if len(files) > 500:
            found.append("unknown:apache:too many config files")
            files = files[:500]
        for conf in files:
            try:
                text = read_capped(conf)
            except OSError:
                found.append(f"unknown:apache:{conf}")
                continue
            refs = php_refs(text)
            if branch in refs or version in refs or \
                    f"php{branch}-fpm" in text or \
                    f"php-src-{version}" in text:
                found.append(f"apache:{conf}")
            elif re.search(r"mod_php|libphp|php_module"
                           r"|application/x-httpd-php"
                           r"|SetHandler\s+proxy:unix:"
                           r"|ProxyPassMatch.*unix:", text):
                # PHP handler present but version unprovable.
                found.append(f"unknown:apache:{conf}")
        return found

    def apache_present(self):
        return self.p("/etc/apache2").is_dir()

    def running_consumers(self, version):
        """Live processes executing this PHP (queue workers started
        by hand/screen/tmux leave no config file). Read-only /proc
        scan; own process excluded."""
        if self.sandbox:
            return []
        found = []
        try:
            entries = list(Path("/proc").iterdir())
        except OSError:
            return []
        for entry in entries:
            if not entry.name.isdigit() \
                    or int(entry.name) == os.getpid():
                continue
            try:
                cmdline = (entry / "cmdline").read_bytes()[:8192] \
                    .replace(b"\0", b" ").decode(
                        "utf-8", errors="replace")
            except OSError:
                continue
            try:
                exe = os.readlink(entry / "exe")
            except OSError:
                exe = None
            if running_consumer_match(
                    cmdline, version, exe=exe,
                    default_version=self.default_cli()["version"]):
                found.append(f"process:{entry.name}")
                if len(found) >= 20:
                    break
        return found

    def inventory(self):
        self._parse_cache_enabled = True
        self._clear_parse_cache()
        try:
            return self._inventory_uncached()
        finally:
            self._parse_cache_enabled = False
            self._clear_parse_cache()

    def _inventory_uncached(self):
        installed = []
        for row in self.installed():
            entry = dict(row)
            if row["verified"]:
                try:
                    entry["extensions"] = self.extensions(row["version"])
                except ManagerError:
                    entry["extensions"] = None
                entry["unit"] = self.unit_name(row["version"])
                entry["socket"] = self.socket_path(row["version"])
                entry["consumers"] = self.consumers_of(row["version"])
            installed.append(entry)
        return {"os": self.os_release(), "default_cli": self.default_cli(),
                "installed": installed, "pools": self.parse_pools(),
                "sites": self.parse_sites(), "workers": self.parse_workers(),
                "nginx": self.nginx_present(),
                "apache_present_not_managed": self.apache_present()}

    def service_state(self, unit):
        """SEC-017: exact systemd state, not lossy booleans.

        Boolean fields are kept for older callers/manifests; the
        exact fields (load/active/unit-file state) are what
        rollback/recovery reconcile and verify against.
        """
        unknown = {"active": None, "enabled": None, "masked": False,
                   "load_state": "unknown", "active_state": "unknown",
                   "sub_state": "unknown", "unit_file_state": "unknown",
                   "fragment_path": "", "need_daemon_reload": None}
        if self.sandbox or not self.systemd_running():
            return unknown
        result = self.run(
            ["systemctl", "show", unit, "--no-pager",
             "-p", "LoadState", "-p", "ActiveState", "-p", "SubState",
             "-p", "UnitFileState", "-p", "FragmentPath",
             "-p", "NeedDaemonReload"], check=False, capture=True,
            timeout=10)
        if result.returncode != 0:
            return unknown
        props = {}
        for line in result.stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                props[key] = value.strip()
        load = props.get("LoadState", "unknown")
        active_state = props.get("ActiveState", "unknown")
        unit_file = props.get("UnitFileState", "") or (
            "not-found" if load == "not-found" else "unknown")
        return {
            "active": active_state == "active",
            "enabled": unit_file in ("enabled",
                                     "enabled-runtime"),
            "masked": unit_file in ("masked", "masked-runtime"),
            "load_state": load,
            "active_state": active_state,
            "sub_state": props.get("SubState", "unknown"),
            "unit_file_state": unit_file,
            "fragment_path": props.get("FragmentPath", ""),
            "need_daemon_reload": props.get(
                "NeedDaemonReload", "").lower() == "yes",
        }

    def service(self, action, unit):
        if action not in ("start", "stop", "restart", "reload", "enable",
                          "disable", "mask", "unmask"):
            raise ManagerError(f"Invalid service action: {action!r}", 2)
        if not UNIT_RE.fullmatch(unit):
            raise ManagerError(f"Invalid systemd unit: {unit!r}", 2)
        if self.dry_run:
            print(f"  [dry-run] systemctl {action} {unit}")
            return subprocess.CompletedProcess(
                ["systemctl", action, unit], 0, "", "")
        if self.sandbox or not self.systemd_running():
            print(f"  [skip] systemctl {action} {unit}")
            return subprocess.CompletedProcess(
                ["systemctl", action, unit], 0, "", "")
        return self.run(["systemctl", action, unit], privileged=True,
                        check=False, capture=True)

    def nginx_test_and_reload(self, expected_active=None):
        """SEC-017: test config, then reload only a running Nginx
        and verify it is still active. An intentionally stopped
        Nginx (expected_active=False) is tested, not started."""
        if self.dry_run:
            print("  [dry-run] nginx -t / reload")
            return
        if self.sandbox:
            print("  [skip] nginx -t / reload (sandbox)")
            return
        result = self.run(["nginx", "-t"], privileged=True, check=False,
                          capture=True)
        if result.returncode != 0:
            raise ManagerError(self.t("err_nginx_test") + "\n"
                               + (result.stderr or "")[-1000:], 4)
        if not self.systemd_running():
            raise ManagerError(
                "systemd is not running; cannot verify Nginx runtime "
                "state (SEC-017)", 4)
        state = self.service_state("nginx.service")
        if expected_active is False:
            if state["active"]:
                raise ManagerError(
                    "Nginx is active but desired state is inactive", 4)
            return
        if state["active"]:
            result = self.run(["systemctl", "reload", "nginx"],
                              privileged=True, check=False, capture=True)
            if result.returncode != 0:
                raise ManagerError(
                    "nginx reload failed: "
                    + (result.stderr or result.stdout or "")[-1000:])
        elif expected_active:
            result = self.service("start", "nginx.service")
            if result.returncode != 0:
                raise ManagerError("nginx start failed", 4)
        else:
            raise ManagerError(
                "Nginx is not active; refusing to claim the new "
                "config is serving (SEC-017)", 4)
        if not self.service_state("nginx.service")["active"]:
            raise ManagerError(
                "Nginx is not active after reload/start (SEC-017)", 4)


def strip_nginx_comments(text):
    """nginx grammar: # outside quotes comments to end of
    line, including after { (a commented fastcgi_pass must
    not become a consumer)."""
    out = []
    for line in text.splitlines():
        quote, cut = None, len(line)
        for index, char in enumerate(line):
            if quote:
                if char == quote:
                    quote = None
            elif char in "\"'":
                quote = char
            elif char == "#":
                cut = index
                break
        out.append(line[:cut])
    return "\n".join(out)


def server_block_spans(text):
    """Top-level server { ... } spans in one linear pass.
    Braces inside quoted strings do not count; unclosed blocks
    end at EOF without quadratic rescans."""
    spans = []
    index, length = 0, len(text)
    pattern = re.compile(r"\bserver\s*\{")
    while index < length:
        match = pattern.search(text, index)
        if not match:
            break
        depth, cursor, quote = 1, match.end(), None
        while cursor < length and depth:
            char = text[cursor]
            if quote:
                if char == quote:
                    quote = None
            elif char == '"':
                quote = char
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
            cursor += 1
        spans.append((match.start(), cursor))
        index = cursor
    return spans


def server_blocks(text):
    return [text[start:end] for start, end in server_block_spans(text)]

def php_refs(text):
    """PHP versions referenced by a worker/cron/supervisor file."""
    refs = []
    for match in re.finditer(r"/opt/php-(\d+\.\d+\.\d+)/(?:bin/php|sbin/php-fpm)", text):
        refs.append(match.group(1))
    for match in re.finditer(r"php-src-(\d+\.\d+\.\d+)", text):
        refs.append(match.group(1))
    for match in re.finditer(
            r"/[\w.-]{1,64}(?:/[\w.-]{1,64}){0,16}/php(?:-cgi|-fpm)?-(\d+\.\d+)\b",
            text):
        refs.append(match.group(1))
    for match in re.finditer(
            r"/[\w.-]{1,64}(?:/[\w.-]{1,64}){0,16}/php(?:-cgi|-fpm)?(\d+\.\d+)\b",
            text):
        refs.append(match.group(1))
    for match in re.finditer(r"libphp(\d+\.\d+)\.so", text):
        refs.append(match.group(1))
    for match in re.finditer(r"(?<![\w/.-])php(?:-fpm)?(\d+\.\d+)\b", text):
        refs.append(match.group(1))
    for match in re.finditer(r"php(\d+\.\d+)-fpm(?:\.sock|\.service)?\b", text):
        refs.append(match.group(1))
    for match in re.finditer(r"/etc/php/(\d+\.\d+)/", text):
        refs.append(match.group(1))
    if re.search(r"(?<![\w/.-])(?:/usr/bin/php|php)(?![\w.-])",
                 text):
        refs.append("default")
    return sorted(set(refs))



def running_consumer_match(cmdline, version, exe=None,
                           default_version=None):
    """True when a live cmdline is a consumer of this PHP, not
    the version's own FPM master/workers (which retire stops)
    and not a bystander mentioning the string (log tail)."""
    branch = branch_of(version)
    own_fpm = (f"php-fpm: master process (/etc/php/{branch}/",
               f"php-fpm: master process (/opt/php-{version}/",
               f"/opt/php-{version}/sbin/php-fpm",
               f"php-fpm{branch}", f"php-src-{version}-fpm")
    if any(marker in cmdline for marker in own_fpm):
        return False
    if "php-manager" in cmdline:
        return False
    patterns = [
        re.compile(rf"/opt/php-{re.escape(version)}/bin/php\b"),
        re.compile(rf"(?:^|\s|/)php(?:-cgi)?{re.escape(branch)}"
                   r"(?:\s|$)"),
        re.compile(rf"/usr/bin/php(?:-cgi)?{re.escape(branch)}\b"),
        re.compile(rf"php-src-{re.escape(version)}/fpm\.sock"),
        re.compile(rf"php{re.escape(branch)}-fpm\.sock"),
    ]
    if any(pattern.search(cmdline) for pattern in patterns):
        return True
    # Bare `php` worker: cmdline carries no version. The exe
    # symlink is authoritative (real binary, even if deleted
    # after a CLI switch); without it, bare php counts when
    # the default CLI is this version.
    argv0 = cmdline.strip().split(" ", 1)[0]
    bare = Path(argv0).name in ("php", "php-cgi") or (
        Path(argv0).name == "env"
        and re.search(r"(?:^|\s)php(?:\s|$)", cmdline))
    if exe:
        exe_clean = exe.replace(" (deleted)", "")
        if f"/opt/php-{version}/" in exe_clean or \
                Path(exe_clean).name in (
                    f"php{branch}", f"php-cgi{branch}",
                    f"php-fpm{branch}"):
            return True
        if bare and Path(exe_clean).name in ("php", "php-cgi"):
            # Started via /usr/bin/php before a CLI switch:
            # version unprovable from exe name alone when the
            # alternatives target moved. Fail closed.
            return default_version in (None, version) or \
                exe.endswith(" (deleted)")
        return False
    return bool(bare and default_version == version)


# ---------------------------------------------------------------------------
# Operations (methods added to Manager below via subclass-free assignment is
# avoided; these are plain functions taking the manager for testability).
# ---------------------------------------------------------------------------

def _validate_metadata_fields(meta, label, kind=None):
    """SEC-009/011: structural validation of captured metadata."""
    if not isinstance(meta, dict):
        raise ManagerError(f"Backup metadata invalid: {label}", 4)
    mode = meta.get("mode")
    # Sticky bit is legitimate on directories (cron spool
    # 1730); setuid/setgid never are.
    if not isinstance(mode, str) or not re.fullmatch(r"0o[0-7]{3,4}", mode) \
            or int(mode, 8) & 0o4000 \
            or (int(mode, 8) & 0o3000
                and (kind or meta.get("type")) != "dir"):
        raise ManagerError(f"Backup mode invalid: {label}", 4)
    for field in ("uid", "gid"):
        if not isinstance(meta.get(field), int) or meta[field] < 0 \
                or meta[field] > 2 ** 32 - 1:
            raise ManagerError(f"Backup ownership invalid: {label}", 4)
    if not isinstance(meta.get("mtime_ns"), int):
        raise ManagerError(f"Backup mtime invalid: {label}", 4)
    xattrs = meta.get("xattrs") or {}
    if not isinstance(xattrs, dict) or len(xattrs) > 64:
        raise ManagerError(f"Backup xattrs invalid: {label}", 4)
    for name, encoded in xattrs.items():
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", name) \
                or (name.startswith(("security.", "trusted."))
                    and name != "security.capability") \
                or not isinstance(encoded, str) or len(encoded) > 65536:
            raise ManagerError(f"Backup xattr invalid: {label} {name}", 4)
        try:
            base64.b64decode(encoded, validate=True)
        except ValueError:
            raise ManagerError(f"Backup xattr encoding invalid: {label}", 4)


def _validate_backup(m, backup_id, allow_legacy=False):
    """SEC-001/003/009/011: fully validate a backup before any mutation.

    Returns (backup_dir, manifest, prepared entries). Raises on any
    schema, host, integrity, transaction-scope, containment, ownership,
    permission, metadata or checksum problem.
    """
    if not BACKUP_ID_RE.fullmatch(str(backup_id)):
        raise ManagerError(f"Invalid backup id: {backup_id!r}", 2)
    if m.backup_root.is_symlink():
        raise ManagerError("Refusing symlinked backup root", 4)
    backup_dir = m.backup_root / backup_id
    if backup_dir.is_symlink() or not backup_dir.is_dir():
        raise ManagerError(m.t("err_backup_not_found", id=backup_id), 3)
    trusted_uids = {0, os.geteuid()}
    for directory in (m.backup_root, backup_dir, backup_dir / "files"):
        if directory.exists():
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid not in trusted_uids:
                raise ManagerError(f"Untrusted backup directory: {directory}", 4)
            # SEC-011: backup storage is root/euid-only, no group/other.
            if info.st_mode & 0o077 and not m.sandbox:
                raise ManagerError(
                    f"Backup directory is group/world-accessible: {directory}", 4)
            if info.st_mode & 0o022:
                raise ManagerError(
                    f"Backup directory is group/world-writable: {directory}", 4)
    manifest_path = backup_dir / "manifest.json"
    info = manifest_path.lstat() if manifest_path.exists() else None
    if info is None or not stat.S_ISREG(info.st_mode) \
            or info.st_uid not in trusted_uids or info.st_mode & 0o022 \
            or (info.st_mode & 0o077 and not m.sandbox):
        raise ManagerError("Untrusted or missing backup manifest", 4)
    if info.st_size > 16 * 1024 * 1024:
        raise ManagerError("Backup manifest too large", 4)
    try:
        manifest = json_loads_safe(read_capped(manifest_path, 16 * MIB))
    except ValueError as exc:
        raise ManagerError(f"Corrupt backup manifest: {exc}", 4)
    if not isinstance(manifest, dict) or manifest.get("id") != backup_id:
        raise ManagerError("Backup manifest id mismatch", 4)
    if manifest.get("root") != str(m.root):
        raise ManagerError("Backup was created for a different root", 4)
    # SEC-011: schema 3 binds host + transaction + HMAC integrity.
    # Legacy schema-2 manifests need an explicit operator opt-in.
    schema = manifest.get("schema")
    if schema == 3:
        operation = backup_id.split("-", 2)[1] \
            if backup_id.count("-") >= 2 else None
        # operation may itself contain '-'; id is stamp-op-pid.
        operation = "-".join(backup_id.split("-")[1:-1])
        if manifest.get("operation") != operation:
            raise ManagerError("Backup operation does not match its id", 4)
        if not re.fullmatch(r"[a-f0-9]{32}",
                            str(manifest.get("transaction_id", ""))):
            raise ManagerError("Backup transaction id invalid", 4)
        if manifest.get("host_id") != host_identity(m):
            raise ManagerError(
                "Backup was created on a different host", 4)
        expected = manifest_integrity(m, manifest)
        if expected is None or not hmac.compare_digest(
                str(manifest.get("integrity", "")), expected):
            raise ManagerError(
                "Backup manifest integrity check failed", 4)
    elif schema == 2 and allow_legacy:
        pass
    else:
        raise ManagerError(
            f"Unsupported backup schema {schema!r}: schema 2 "
            "needs --allow-legacy-backup; other schemas are no "
            "longer restorable by this version (restore from "
            "the external snapshot instead)", 4)
    entries = manifest.get("entries")
    if not isinstance(entries, list) or len(entries) > 10000:
        raise ManagerError("Backup manifest entries invalid", 4)
    root = Path(m.root).resolve(strict=False)
    prepared = []
    seen_paths = set()
    seen_kinds = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ManagerError("Backup manifest entry invalid", 4)
        kind = entry.get("kind")
        if kind == "path":
            raw = entry.get("path")
            if not isinstance(raw, str) or "\0" in raw:
                raise ManagerError("Backup path invalid", 4)
            path = Path(raw)
            # Containment: absolute, inside the manager root, never the
            # root itself, no traversal components.
            if not path.is_absolute() or ".." in path.parts \
                    or not is_within(path, root) or path.resolve(
                        strict=False) == root:
                raise ManagerError(f"Backup path escapes root: {raw}", 4)
            if not restore_path_allowed(m, path):
                raise ManagerError(
                    f"Backup path not in restore allowlist: {raw}", 4)
            # SEC-011: one entry per resource path, and the recorded
            # resource scope must match the actual path.
            if raw in seen_paths:
                raise ManagerError(f"Duplicate backup path: {raw}", 4)
            seen_paths.add(raw)
            if schema == 3 and entry.get("resource") != resource_of(m, path):
                raise ManagerError(
                    f"Backup resource scope mismatch: {raw}", 4)
            # A symlinked parent on a real host would redirect the
            # privileged restore; sandbox fixtures legitimately link
            # sites-enabled -> sites-available inside the root.
            if not m.sandbox:
                parent = path.parent
                while str(parent) != "/" and parent != parent.parent:
                    if parent.is_symlink():
                        raise ManagerError(
                            f"Backup path parent is a symlink: {parent}", 4)
                    parent = parent.parent
            etype = entry.get("type")
            if etype == "missing":
                prepared.append((entry, path, None))
            elif etype == "symlink":
                target = entry.get("target")
                if not isinstance(target, str) or not target or "\0" in target:
                    raise ManagerError("Backup symlink target invalid", 4)
                if schema == 3:
                    _validate_metadata_fields(entry, raw, etype)
                prepared.append((entry, path, None))
            elif etype in ("file", "dir"):
                copy_rel = entry.get("copy")
                if not isinstance(copy_rel, str) \
                        or not re.fullmatch(r"files/\d+", copy_rel):
                    raise ManagerError("Backup copy path invalid", 4)
                copy = backup_dir / copy_rel
                if copy.is_symlink() or not copy.exists():
                    raise ManagerError(f"Backup copy missing: {copy_rel}", 4)
                cinfo = copy.lstat()
                # Ancestor dirs are verified 0700/non-writable above, so
                # preserved inner modes cannot be reached by other users.
                if cinfo.st_uid not in trusted_uids:
                    raise ManagerError(f"Untrusted backup copy: {copy_rel}", 4)
                if etype == "file" and not stat.S_ISREG(cinfo.st_mode):
                    raise ManagerError("Backup copy is not a regular file", 4)
                if etype == "dir" and not stat.S_ISDIR(cinfo.st_mode):
                    raise ManagerError("Backup copy is not a directory", 4)
                sha = entry.get("sha256")
                if not isinstance(sha, str) or not SHA_RE.fullmatch(sha):
                    raise ManagerError("Backup checksum missing/invalid", 4)
                actual = file_digest(copy) if etype == "file" \
                    else tree_digest(copy)
                if actual != sha.lower():
                    raise ManagerError(
                        f"Backup checksum mismatch for {raw}", 4)
                mode = entry.get("mode")
                if not isinstance(mode, str) \
                        or not re.fullmatch(r"0o[0-7]{3,4}", mode) \
                        or int(mode, 8) & 0o4000 \
                        or (int(mode, 8) & 0o3000
                            and etype != "dir"):
                    raise ManagerError("Backup mode invalid", 4)
                for field in ("uid", "gid"):
                    if field in entry and (not isinstance(entry[field], int)
                                           or entry[field] < 0):
                        raise ManagerError("Backup ownership invalid", 4)
                if schema == 3:
                    _validate_metadata_fields(entry, raw, etype)
                    if etype == "dir":
                        # SEC-009: node metadata must describe exactly
                        # the copied tree (names/types/symlink targets).
                        nodes = entry.get("nodes")
                        if not isinstance(nodes, dict) or not nodes \
                                or len(nodes) > 200000:
                            raise ManagerError(
                                "Backup tree metadata invalid", 4)
                        actual_nodes = capture_tree_metadata(copy)
                        if set(nodes) != set(actual_nodes):
                            raise ManagerError(
                                "Backup tree metadata does not match "
                                "the copied tree", 4)
                        for rel_node, node in nodes.items():
                            if rel_node != "." and (
                                    rel_node.startswith("/")
                                    or ".." in Path(rel_node).parts):
                                raise ManagerError(
                                    "Backup tree node path invalid", 4)
                            _validate_metadata_fields(
                                node, f"{raw}:{rel_node}")
                            if node.get("type") != \
                                    actual_nodes[rel_node]["type"]:
                                raise ManagerError(
                                    "Backup tree node type mismatch", 4)
                            if node.get("type") == "symlink" and \
                                    node.get("target") != \
                                    actual_nodes[rel_node].get("target"):
                                raise ManagerError(
                                    "Backup tree symlink mismatch", 4)
                prepared.append((entry, path, copy))
            else:
                raise ManagerError(f"Unknown backup entry type: {etype!r}", 4)
        elif kind == "service":
            unit = str(entry.get("unit", ""))
            if not UNIT_RE.fullmatch(unit) or unit.startswith(
                    ("ssh", "sshd", "systemd-", "dbus", "networking",
                     "NetworkManager")):
                raise ManagerError("Backup service unit invalid", 4)
            for field in ("active", "enabled", "masked"):
                if field in entry and entry[field] not in (True, False, None):
                    raise ManagerError("Backup service state invalid", 4)
            if entry.get("unit_file_state") not in (
                    None, "enabled", "disabled", "masked", "static",
                    "indirect", "generated", "alias", "enabled-runtime",
                    "not-found", "unknown"):
                raise ManagerError("Backup service unit_file_state "
                                   "invalid", 4)
            if entry.get("active_state") not in (
                    None, "active", "inactive", "failed", "unknown"):
                raise ManagerError("Backup service active_state invalid", 4)
            if entry.get("load_state") not in (
                    None, "loaded", "not-found", "masked", "error",
                    "bad-setting", "unknown"):
                raise ManagerError("Backup service load_state invalid", 4)
            if ("service", unit) in seen_kinds:
                raise ManagerError(f"Duplicate backup service: {unit}", 4)
            seen_kinds.add(("service", unit))
            prepared.append((entry, None, None))
        elif kind == "alternatives":
            if "alternatives" in seen_kinds:
                raise ManagerError("Duplicate backup alternatives entry", 4)
            seen_kinds.add("alternatives")
            target = entry.get("target")
            if target is not None:
                if not isinstance(target, str) or not re.fullmatch(
                        r"(?:/opt/php-\d+\.\d+\.\d+/bin/php"
                        r"|/usr/bin/php(?:\d+\.\d+|\.default))",
                        target.replace(str(m.root), "", 1)
                        if m.sandbox else target):
                    raise ManagerError("Backup alternatives target invalid", 4)
            if entry.get("mode") not in (None, "auto", "manual"):
                raise ManagerError("Backup alternatives mode invalid", 4)
            if entry.get("priority") is not None and (
                    not isinstance(entry["priority"], int)
                    or not 0 <= entry["priority"] <= 100000):
                raise ManagerError("Backup alternatives priority "
                                   "invalid", 4)
            prepared.append((entry, None, None))
        elif kind == "supervisor":
            program = entry.get("program")
            if not isinstance(program, str) or not re.fullmatch(
                    r"[A-Za-z0-9_.:-]+", program):
                raise ManagerError("Backup supervisor program invalid", 4)
            if entry.get("state") not in (
                    "RUNNING", "STOPPED", "EXITED", "FATAL", "unknown"):
                raise ManagerError("Backup supervisor state invalid", 4)
            if ("supervisor", program) in seen_kinds:
                raise ManagerError("Duplicate backup supervisor entry", 4)
            seen_kinds.add(("supervisor", program))
            prepared.append((entry, None, None))
        elif kind == "apt_state":
            if "apt_state" in seen_kinds:
                raise ManagerError("Duplicate backup apt_state entry", 4)
            seen_kinds.add("apt_state")
            packages = entry.get("packages")
            if not isinstance(packages, list) or len(packages) > 2000:
                raise ManagerError("Backup apt_state invalid", 4)
            seen_names = set()
            for pkg in packages:
                if not isinstance(pkg, dict) or set(pkg) != {
                        "name", "arch", "version", "state", "mark",
                        "hold", "conffiles"}:
                    raise ManagerError("Backup apt_state package "
                                       "invalid", 4)
                if not PACKAGE_RE.fullmatch(str(pkg["name"])) \
                        or pkg["name"] in seen_names:
                    raise ManagerError("Backup apt_state name invalid/"
                                       "duplicate", 4)
                seen_names.add(pkg["name"])
                if not re.fullmatch(r"[a-z0-9][a-z0-9-]*",
                                    str(pkg["arch"])):
                    raise ManagerError("Backup apt_state arch invalid", 4)
                if pkg["state"] not in ("installed", "config-files",
                                        "not-installed"):
                    raise ManagerError("Backup apt_state state invalid", 4)
                if pkg["state"] == "not-installed":
                    if pkg["version"] is not None:
                        raise ManagerError("Backup apt_state version "
                                           "invalid", 4)
                elif not isinstance(pkg["version"], str) \
                        or not PACKAGE_VERSION_RE.fullmatch(pkg["version"]):
                    raise ManagerError("Backup apt_state version "
                                       "invalid", 4)
                if pkg["mark"] not in ("manual", "auto") \
                        or not isinstance(pkg["hold"], bool):
                    raise ManagerError("Backup apt_state mark/hold "
                                       "invalid", 4)
                if not isinstance(pkg["conffiles"], dict) \
                        or len(pkg["conffiles"]) > 1000:
                    raise ManagerError("Backup apt_state conffiles "
                                       "invalid", 4)
                for cpath, digest in pkg["conffiles"].items():
                    if not str(cpath).startswith("/") \
                            or ".." in Path(str(cpath)).parts \
                            or not re.fullmatch(r"[a-f0-9]{32}|newconffile",
                                                str(digest)):
                        raise ManagerError("Backup apt_state conffile "
                                           "invalid", 4)
            artifacts = entry.get("artifacts") or []
            if not isinstance(artifacts, list) or len(artifacts) > 2000:
                raise ManagerError("Backup apt artifacts invalid", 4)
            for artifact in artifacts:
                if not isinstance(artifact, dict) or set(artifact) != {
                        "name", "file", "sha256"} \
                        or artifact["name"] not in seen_names \
                        or not re.fullmatch(r"apt/[A-Za-z0-9_.:%+-]+\.deb",
                                            str(artifact["file"])) \
                        or not SHA_RE.fullmatch(str(artifact["sha256"])):
                    raise ManagerError("Backup apt artifact invalid", 4)
                artifact_path = backup_dir / artifact["file"]
                if artifact_path.is_symlink() \
                        or not artifact_path.is_file() \
                        or artifact_path.lstat().st_uid not in trusted_uids \
                        or file_digest(artifact_path) \
                        != artifact["sha256"].lower():
                    raise ManagerError("Backup apt artifact checksum/"
                                       "owner invalid", 4)
                artifact["_path"] = str(artifact_path)
            prepared.append((entry, None, None))
        elif kind == "apt_removed":
            if "apt_removed" in seen_kinds:
                raise ManagerError("Duplicate backup apt entry", 4)
            seen_kinds.add("apt_removed")
            packages = entry.get("packages")
            if not isinstance(packages, list) or len(packages) > 1000:
                raise ManagerError("Backup apt packages invalid", 4)
            seen_names = set()
            for pkg in packages:
                if isinstance(pkg, dict):
                    name, version = pkg.get("name"), pkg.get("version")
                else:  # legacy V1 manifests: names only, still validated
                    name, version = pkg, None
                if not isinstance(name, str) \
                        or not PACKAGE_RE.fullmatch(name) \
                        or not (name.startswith("php")
                                or name.startswith("libapache2-mod-php")) \
                        or name in seen_names:
                    raise ManagerError(f"Backup apt package invalid: {name!r}", 4)
                seen_names.add(name)
                if version is not None and (not isinstance(version, str)
                        or not PACKAGE_VERSION_RE.fullmatch(version)):
                    raise ManagerError("Backup apt version invalid", 4)
            prepared.append((entry, None, None))
        else:
            raise ManagerError(f"Unknown backup entry kind: {kind!r}", 4)
    return backup_dir, manifest, prepared


# -- SEC-017/018: exact runtime + APT state reconcile -------------------

def supervisor_state(m, program):
    if m.sandbox or m.dry_run:
        return "unknown"
    result = m.run(["supervisorctl", "status", program],
                   check=False, capture=True, timeout=10)
    match = re.search(r"\b(RUNNING|STOPPED|STARTING|STOPPING|BACKOFF|"
                      r"EXITED|FATAL|UNKNOWN)\b", result.stdout or "")
    return match.group(1) if match else "unknown"


def _service_desired(entry):
    """Normalize legacy boolean and exact service entries."""
    unit_file = entry.get("unit_file_state")
    if unit_file is None:
        if entry.get("masked"):
            unit_file = "masked"
        elif entry.get("enabled") is True:
            unit_file = "enabled"
        elif entry.get("enabled") is False:
            unit_file = "disabled"
        else:
            unit_file = "unknown"
    active_state = entry.get("active_state")
    if active_state is None:
        if entry.get("active") is True:
            active_state = "active"
        elif entry.get("active") is False:
            active_state = "inactive"
        else:
            active_state = "unknown"
    return unit_file, active_state


def verify_service_state(m, entry):
    """Failures list; empty means runtime matches desired exactly."""
    if m.sandbox or m.dry_run:
        return []
    unit = entry["unit"]
    if not m.systemd_running():
        return [f"systemd not running; cannot verify {unit}"]
    want_file, want_active = _service_desired(entry)
    if want_file == "unknown" or want_active == "unknown":
        return [f"{unit}: desired runtime state unknown; refusing "
                "to claim recovery (SEC-017)"]
    state = m.service_state(unit)
    failures = []
    if want_file == "not-found":
        if state["load_state"] != "not-found":
            failures.append(
                f"{unit} load_state={state['load_state']}, want not-found")
    elif state["unit_file_state"] != want_file:
        failures.append(
            f"{unit} unit_file_state={state['unit_file_state']}, "
            f"want {want_file}")
    if want_active == "active" and not state["active"]:
        failures.append(
            f"{unit} active_state={state['active_state']}, want active")
    if want_active in ("inactive", "failed") and state["active"]:
        failures.append(f"{unit} is active, want {want_active}")
    if state.get("need_daemon_reload"):
        failures.append(f"{unit} still needs daemon-reload")
    return failures


def reconcile_service(m, entry, restart_if_active=False):
    """Drive one unit to its desired exact state; return failures."""
    if m.sandbox or m.dry_run:
        return []
    unit = entry["unit"]
    if not m.systemd_running():
        return [f"systemd not running; cannot restore {unit}"]
    want_file, want_active = _service_desired(entry)
    if want_file == "unknown" or want_active == "unknown":
        return [f"{unit}: desired runtime state unknown (SEC-017)"]
    failures = []

    def act(action):
        result = m.service(action, unit)
        if result.returncode != 0:
            failures.append(f"systemctl {action} {unit} failed")
        return result.returncode == 0

    state = m.service_state(unit)
    if want_file == "masked":
        if state["active"]:
            act("stop")
        if m.service_state(unit)["unit_file_state"] != "masked":
            act("mask")
    elif want_file == "not-found":
        if state["active"]:
            act("stop")
        # Unit file was restored away; daemon-reload in the caller
        # unloads it. Verify below.
    else:
        if state["unit_file_state"] == "masked":
            act("unmask")
            state = m.service_state(unit)
        if want_file == "enabled" \
                and state["unit_file_state"] != "enabled":
            act("enable")
        elif want_file == "enabled-runtime" \
                and state["unit_file_state"] != "enabled-runtime":
            result = m.run(["systemctl", "enable", "--runtime", unit],
                           privileged=True, check=False, capture=True)
            if result.returncode != 0:
                failures.append(f"systemctl enable --runtime {unit} failed")
        elif want_file == "disabled" \
                and state["unit_file_state"] not in ("disabled",):
            act("disable")
        # static/indirect/generated/alias: enablement is inherent;
        # verify-only, a mismatch is a real failure below.
        state = m.service_state(unit)
        if want_active == "active":
            if state["active"] and restart_if_active:
                act("restart")
            elif not state["active"]:
                act("start")
        elif state["active"]:
            act("stop")
    failures.extend(verify_service_state(m, entry))
    return failures


def fpm_pool_sockets(m, unit):
    """Pool sockets for an FPM unit from its on-disk pool configs."""
    pools = []
    match = re.fullmatch(r"php-src-(\d+\.\d+\.\d+)-fpm\.service", unit)
    if match:
        pool_dir = m.prefix(match.group(1)) / "etc" / "pool.d"
    else:
        match = re.fullmatch(r"php(\d+\.\d+)-fpm\.service", unit)
        if not match:
            return pools
        pool_dir = m.p(f"/etc/php/{match.group(1)}/fpm/pool.d")
    if not pool_dir.is_dir():
        return pools
    for conf in sorted(pool_dir.glob("*.conf")):
        try:
            text = read_capped(conf, 16 * MIB)
        except OSError:
            continue
        listen = re.search(r"^listen\s*=\s*(\S+)", text, re.M)
        if not listen or not listen.group(1).startswith("/"):
            continue
        owner = re.search(r"^listen\.owner\s*=\s*(\S+)", text, re.M)
        group = re.search(r"^listen\.group\s*=\s*(\S+)", text, re.M)
        mode = re.search(r"^listen\.mode\s*=\s*([0-7]+)", text, re.M)
        # php-fpm defaults listen.owner/group to the pool user/group
        # (themselves defaulting to the compiled www-data), not
        # unconditionally to www-data.
        pool_user = re.search(r"^user\s*=\s*(\S+)", text, re.M)
        pool_group = re.search(r"^group\s*=\s*(\S+)", text, re.M)
        pools.append({"socket": listen.group(1),
                      "owner": owner.group(1) if owner else (
                          pool_user.group(1) if pool_user
                          else "www-data"),
                      "group": group.group(1) if group else (
                          pool_group.group(1) if pool_group
                          else "www-data"),
                      "mode": int(mode.group(1), 8) if mode else 0o660,
                      "conf": str(conf)})
    return pools


def verify_fpm_sockets(m, unit, wait_seconds=5):
    """Active FPM must actually listen on every pool socket with
    the configured owner/group/mode (SEC-017)."""
    if m.sandbox or m.dry_run:
        return []
    failures = []
    for pool in fpm_pool_sockets(m, unit):
        socket = Path(pool["socket"])
        deadline = time.time() + wait_seconds
        while time.time() < deadline and not socket.exists():
            time.sleep(0.1)
        if not socket.exists():
            failures.append(f"FPM socket missing: {socket} ({unit})")
            continue
        info = socket.lstat()
        if not stat.S_ISSOCK(info.st_mode):
            failures.append(f"FPM socket is not a socket: {socket}")
            continue
        try:
            import grp
            import pwd
            owner = pwd.getpwuid(info.st_uid).pw_name
            group = grp.getgrgid(info.st_gid).gr_name
        except (KeyError, ImportError):
            owner = group = "?"
        if owner != pool["owner"] or group != pool["group"]:
            failures.append(
                f"FPM socket {socket} owner {owner}:{group}, "
                f"want {pool['owner']}:{pool['group']}")
        if stat.S_IMODE(info.st_mode) != pool["mode"]:
            failures.append(
                f"FPM socket {socket} mode "
                f"{oct(stat.S_IMODE(info.st_mode))}, "
                f"want {oct(pool['mode'])}")
    return failures


APT_SECURITY_OPTIONS = [
    "-o", "Acquire::AllowInsecureRepositories=false",
    "-o", "Acquire::https::Verify-Peer=true",
    "-o", "Acquire::https::Verify-Host=true",
    "-o", "APT::Get::AllowUnauthenticated=false",
    "-o", "Acquire::AllowDowngradeToInsecureRepositories=false",
    "-o", "Acquire::Check-Valid-Until=true",
]


def apt_trust_findings(m):
    """SEC-028 + item 7: third-party APT sources/hooks block APT
    mutation until the operator confirms the exact set. Both
    .list and Deb822 .sources are parsed properly (per stanza,
    case-insensitive fields); trusted keyrings and apt.conf
    redirections are audited too. Returns (findings, digest);
    digest binds file contents, so a source/key added tomorrow
    is not covered by today's confirmation."""
    findings = []
    digests = []
    official = ("archive.ubuntu.com", "security.ubuntu.com",
                "ports.ubuntu.com", "mirror.cogentco.com")
    truthy = r"(?:yes|true|1|on)"
    weaken = ("trusted", "allow-insecure",
              "allow-downgrade-to-insecure", "allow-weak",
              "check-valid-until")

    def check_uri(uri, path):
        found = False
        match = re.match(r"([a-z][a-z0-9+.-]*):(?://([^/\s]*))?",
                         uri)
        if not match:
            findings.append(f"unparseable APT source {uri} in {path}")
            return True
        scheme, host = match.group(1), match.group(2) or ""
        host = host.split("@")[-1].split(":")[0]
        if scheme not in ("http", "https"):
            findings.append(
                f"non-http APT source {scheme}://{host} in {path}")
            found = True
        elif not any(host == ok or host.endswith("." + ok)
                     for ok in official):
            findings.append(f"non-Ubuntu APT source {host} in {path}")
            found = True
        return found

    def check_option(name, value, path):
        name = name.strip().lower()
        value = value.strip().strip("\"'")
        if name == "signed-by":
            if not re.fullmatch(
                    r"/usr/share/keyrings/ubuntu-[^/]+\.gpg", value):
                findings.append(
                    f"APT source signed by non-Ubuntu key {value} "
                    f"in {path}")
                return True
            return False
        if name in weaken:
            weakened = re.fullmatch(truthy, value, re.I) \
                if name != "check-valid-until" else \
                re.fullmatch(r"(?:no|false|0|off)", value, re.I)
            if weakened:
                findings.append(
                    f"APT source weakens signature verification "
                    f"({name}={value}) in {path}")
                return True
        return False

    source_files = []
    for base in (m.p("/etc/apt/sources.list"),
                 m.p("/etc/apt/sources.list.d")):
        if base.is_file():
            source_files.append(base)
        elif base.is_dir():
            source_files += sorted(base.glob("*.list"))
            source_files += sorted(base.glob("*.sources"))
    for path in source_files:
        try:
            text = read_capped(path, 16 * MIB)
        except OSError:
            findings.append(f"unreadable APT source file {path}")
            continue
        found = False
        if path.suffix == ".sources":
            # Deb822: blank-line stanzas, case-insensitive
            # fields, continuation lines. Enabled: no disables
            # only its own stanza.
            stanzas = re.split(r"\n\s*\n", text)
            for stanza in stanzas:
                fields = {}
                last = None
                for line in stanza.splitlines():
                    if line.startswith("#"):
                        continue
                    if line[:1] in (" ", "\t") and last:
                        fields[last] += " " + line.strip()
                        continue
                    match = re.match(r"([A-Za-z-]+)\s*:\s*(.*)$",
                                     line)
                    if match:
                        last = match.group(1).lower()
                        fields[last] = match.group(2).strip()
                if not fields:
                    continue
                if fields.get("enabled", "yes").lower() in (
                        "no", "false", "0"):
                    continue
                for uri in fields.get("uris", "").split():
                    found |= check_uri(uri, path)
                for name, value in fields.items():
                    if name in ("uris", "types", "suites",
                                "components", "enabled"):
                        continue
                    found |= check_option(name, value, path)
        else:
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                match = re.match(
                    r"(?:deb|deb-src)\s+(?:\[([^\]]*)\]\s+)?"
                    r"(\S+)", line)
                if not match:
                    findings.append(
                        f"unparseable APT source line in {path}: "
                        f"{line[:80]}")
                    found = True
                    continue
                options, uri = match.group(1) or "", match.group(2)
                found |= check_uri(uri, path)
                for option in options.split():
                    if "=" in option:
                        name, value = option.split("=", 1)
                        found |= check_option(name, value, path)
        if found:
            digests.append(hashlib.sha256(
                text.encode()).hexdigest())
    # Default trusted keyrings: a foreign key here is trusted
    # for every source without signed-by.
    keyring_paths = []
    trusted_dir = m.p("/etc/apt/trusted.gpg.d")
    if trusted_dir.is_dir():
        keyring_paths += sorted(trusted_dir.iterdir())
    trusted_file = m.p("/etc/apt/trusted.gpg")
    if trusted_file.is_file():
        keyring_paths.append(trusted_file)
    for key_path in keyring_paths:
        if key_path.is_file() and not re.fullmatch(
                r"ubuntu-[^/]+\.gpg", key_path.name):
            findings.append(
                f"non-Ubuntu key in default APT trust store: "
                f"{key_path}")
            try:
                digests.append(file_digest(key_path))
            except OSError:
                digests.append(str(key_path))
    conf_files = []
    apt_conf = m.p("/etc/apt/apt.conf")
    if apt_conf.is_file():
        conf_files.append(apt_conf)
    conf_dir = m.p("/etc/apt/apt.conf.d")
    if conf_dir.is_dir():
        conf_files += [path for path in sorted(conf_dir.iterdir())
                       if path.is_file()]
    hook_re = re.compile(
        r"(Pre|Post)-(Invoke|Install-Pkgs)|DPkg::Tools::|"
        r'Dir::Bin::|Dir::Etc::|AllowUnauthenticated\s+"?true|'
        r'Acquire::[^\s"]*Proxy|Verify-(Peer|Host)\s+"?false|'
        r'CaInfo|Check-Valid-Until\s+"?false|'
        r'AllowDowngrade|AllowInsecureRepositories\s+"?true|'
        r'DPkg::Options')
    for path in conf_files:
        try:
            text = read_capped(path, 16 * MIB)
        except OSError:
            findings.append(f"unreadable APT config file {path}")
            continue
        active = "\n".join(
            line for line in text.splitlines()
            if not line.strip().startswith("//"))
        # Ubuntu's own debconf preconfigure hook is the one
        # default; every other hook/redirection is a finding.
        active = active.replace(
            'DPkg::Pre-Install-Pkgs '
            '{"/usr/sbin/dpkg-preconfigure --apt || true";};', "")
        if hook_re.search(active):
            findings.append(f"APT hook/redirection in {path}")
            digests.append(hashlib.sha256(
                text.encode()).hexdigest())
    findings = sorted(set(findings))
    digest = hashlib.sha256(
        ("\n".join(findings + sorted(digests))).encode()
    ).hexdigest() if findings else None
    return findings, digest


def apt_supply_chain_audit(m):
    return apt_trust_findings(m)[0]


def require_apt_trust(m, context="APT operation"):
    """SEC-028: block, do not warn. Consent is the exact token
    TRUST-APT-<digest12> via --confirm-third-party-apt, or typed
    interactively once per session. Dry-run only reports."""
    if m.sandbox:
        return
    findings, digest = apt_trust_findings(m)
    if not findings:
        return
    token = f"TRUST-APT-{digest[:12]}"
    if m.dry_run:
        print(f"[dry-run] {context} would be BLOCKED (SEC-028) by "
              "unverified APT sources/hooks:")
        for finding in findings:
            print(f"  - {finding}")
        print(f"  Confirm explicitly with "
              f"--confirm-third-party-apt {token}")
        return
    if getattr(m, "_apt_trust_ok", False) and \
            getattr(m, "_apt_trust_digest", None) == digest:
        return
    if getattr(m, "apt_trust_token", None) == token:
        m._apt_trust_ok = True
        m._apt_trust_digest = digest
        print(f"Operator confirmed unverified APT sources/hooks "
              f"({token}); maintainer scripts/hooks run as root.")
        return
    if getattr(m, "interactive", False):
        print(f"BLOCKED (SEC-028): unverified APT sources/hooks "
              f"would run as root during {context}:")
        for finding in findings:
            print(f"  - {finding}")
        try:
            typed = input(f"Type {token} to confirm exactly "
                          "these, anything else cancels: ").strip()
        except EOFError:
            typed = ""
        if typed == token:
            m._apt_trust_ok = True
            m._apt_trust_digest = digest
            return
        raise ManagerError(
            "APT operation cancelled: third-party sources/hooks "
            "not confirmed (SEC-028)", 3)
    raise ManagerError(
        f"Blocked (SEC-028): unverified APT sources/hooks would "
        f"run as root during {context}: " + "; ".join(findings)
        + f". If the operator verified exactly these, rerun with "
          f"--confirm-third-party-apt {token}", 3)


def _apt_env():
    env = _build_env("/tmp")
    env["LC_ALL"] = "C"
    return env


def apt_state_snapshot(m, names):
    """SEC-018: exact package state for a scope: version, arch,
    dpkg status, manual/auto mark, hold, conffile hashes.

    Fail-closed: any query error aborts instead of guessing.
    """
    names = sorted(set(names))
    for name in names:
        if not PACKAGE_RE.fullmatch(name):
            raise ManagerError(f"Invalid package name: {name!r}", 2)
    if m.sandbox:
        return [{"name": name, "arch": "amd64", "version": None,
                 "state": "not-installed", "mark": "auto",
                 "hold": False, "conffiles": {}} for name in names]
    native = m.capture(["dpkg", "--print-architecture"]).strip() \
        or "amd64"
    manual = set(m.capture(["apt-mark", "showmanual"]).split())
    holds = set(m.capture(["apt-mark", "showhold"]).split())
    result = m.run(
        ["dpkg-query", "-W",
         "-f=${Package} ${Version} ${Architecture} ${Status}\n"]
        + names, check=False, capture=True, env=_apt_env())
    found = {}
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        name, version, arch = parts[0], parts[1], parts[2]
        status = parts[5]
        if status not in ("installed", "config-files",
                          "not-installed"):
            raise ManagerError(
                f"Package {name} is in dpkg state {status!r} "
                "(half-configured/unpacked); refusing to "
                "snapshot or mutate until dpkg is repaired "
                "(dpkg --configure -a)", 3)
        state = status
        found[name] = {"name": name, "arch": arch or native,
                       "version": version if state != "not-installed"
                       else None,
                       "state": state,
                       "mark": "manual" if name in manual else "auto",
                       "hold": name in holds, "conffiles": {}}
    packages = []
    for name in names:
        pkg = found.get(name) or {
            "name": name, "arch": native, "version": None,
            "state": "not-installed",
            "mark": "manual" if name in manual else "auto",
            "hold": name in holds, "conffiles": {}}
        if pkg["state"] != "not-installed":
            conf = m.run(["dpkg-query", "-W", "-f=${Conffiles}\n", name],
                         check=False, capture=True, env=_apt_env())
            for line in (conf.stdout or "").splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].startswith("/"):
                    pkg["conffiles"][parts[0]] = parts[1]
        packages.append(pkg)
    return packages


def _apt_simulate(m, args):
    """Parse an apt simulation; return (inst, remv, conf) name sets
    with versions. Fail-closed on simulation error."""
    result = m.run(["apt-get", "-s", "--no-install-recommends"]
                   + APT_SECURITY_OPTIONS + args,
                   check=False, capture=True, env=_apt_env())
    if result.returncode != 0:
        raise ManagerError(
            "APT simulation failed; refusing: "
            + (result.stderr or result.stdout or "")[-500:], 3)
    inst, remv, conf = {}, set(), set()
    for line in (result.stdout or "").splitlines():
        match = re.match(r"Inst (\S+)(?: \[([^\]]+)\])? \(([^ )]+)", line)
        if match:
            inst[match.group(1)] = match.group(3)
            continue
        match = re.match(r"(?:Remv|Purg) (\S+)", line)
        if match:
            remv.add(match.group(1))
            continue
        match = re.match(r"Conf (\S+)", line)
        if match:
            conf.add(match.group(1))
    return inst, remv, conf


def _apt_run(m, args):
    require_apt_trust(m)
    # Item 8: APT is a heavy phase too: lowest CPU/IO priority
    # and a modest download rate so websites keep bandwidth.
    return m.run(["nice", "-n", "10", "ionice", "-c", "3",
                  "apt-get", "-y", "--no-install-recommends",
                  "-o", "Dpkg::Options::=--force-confold",
                  "-o", "Acquire::http::Dl-Limit=20480",
                  "-o", "Acquire::https::Dl-Limit=20480"]
                 + APT_SECURITY_OPTIONS + args,
                 privileged=True, check=False, capture=True,
                 env=_apt_env())


def reconcile_apt_state(m, desired, artifacts=None):
    """SEC-018: drive a package scope to the exact desired state.

    Simulation first: changes outside the recorded scope, or
    removal/upgrade of packages the scope does not own, refuse
    before mutation. Post-state is verified package by package
    (version/arch/status/mark/hold/conffiles); any mismatch is a
    failure, never a warning.
    """
    if m.sandbox or m.dry_run:
        return []
    require_apt_trust(m, "APT state reconciliation")
    failures = []
    audit = m.run(["dpkg", "--audit"], check=False, capture=True,
                  env=_apt_env())
    if (audit.stdout or "").strip():
        # Pending dpkg state: only configure scope packages.
        scope = {pkg["name"] for pkg in desired}
        pending = set(re.findall(r"^ ([a-z0-9][a-z0-9+.-]*)",
                                 audit.stdout, re.M))
        outside = pending - scope
        if outside:
            return ["dpkg has pending state outside transaction "
                    f"scope: {', '.join(sorted(outside))}"]
        for name in sorted(pending):
            result = m.run(["dpkg", "--configure", name],
                           privileged=True, check=False, capture=True,
                           env=_apt_env())
            if result.returncode != 0:
                failures.append(f"dpkg --configure {name} failed")
        if failures:
            return failures
    current = {pkg["name"]: pkg for pkg in apt_state_snapshot(
        m, [pkg["name"] for pkg in desired])}
    scope = {pkg["name"] for pkg in desired}
    # Unhold scope packages that need to change; rehold at the end.
    for pkg in desired:
        cur = current[pkg["name"]]
        if cur["hold"] and (cur["state"] != pkg["state"]
                            or cur["version"] != pkg["version"]):
            m.run(["apt-mark", "unhold", pkg["name"]], privileged=True,
                  check=False, capture=True, env=_apt_env())
    install_pins = []
    remove_names = []
    purge_names = []
    for pkg in desired:
        cur = current[pkg["name"]]
        if pkg["state"] == "installed":
            if cur["state"] != "installed" \
                    or cur["version"] != pkg["version"] \
                    or cur["arch"] != pkg["arch"]:
                install_pins.append(pkg)
        elif pkg["state"] == "config-files":
            if cur["state"] == "installed":
                remove_names.append(pkg["name"])
            elif cur["state"] == "not-installed":
                # Install exact version first, then remove, so the
                # config-files state (and conffiles) really exist.
                install_pins.append(pkg)
                remove_names.append(pkg["name"])
        elif cur["state"] == "installed":
            remove_names.append(pkg["name"])
            purge_names.append(pkg["name"])
        elif cur["state"] == "config-files":
            purge_names.append(pkg["name"])
    artifact_files = {}
    for artifact in artifacts or []:
        artifact_files[artifact["name"]] = artifact
    if install_pins:
        pins = []
        for pkg in install_pins:
            artifact = artifact_files.get(pkg["name"])
            if artifact and artifact.get("_path"):
                pins.append(artifact["_path"])
            else:
                pins.append(f"{pkg['name']}:{pkg['arch']}"
                            f"={pkg['version']}")
        inst, remv, _conf = _apt_simulate(m, ["install"] + pins)
        outside_remv = remv - scope
        if outside_remv:
            return ["APT install would remove packages outside "
                    f"scope: {', '.join(sorted(outside_remv))}"]
        changed_existing = {
            name for name, version in inst.items()
            if name not in scope
            and apt_state_snapshot(m, [name])[0]["state"] == "installed"}
        if changed_existing:
            return ["APT install would change installed packages "
                    "outside scope: "
                    + ", ".join(sorted(changed_existing))]
        # New dependencies pulled in are recorded by the caller in
        # the pre-transaction scope; here they must already be in
        # scope or be brand-new installs the caller accounted for.
        result = _apt_run(m, ["install", "--allow-downgrades", "--"]
                          + pins)
        if result.returncode != 0:
            failures.append("apt install failed: "
                            + (result.stderr or "")[-500:])
    if remove_names and not failures:
        inst, remv, _conf = _apt_simulate(m, ["remove"] + remove_names)
        if inst or remv - scope:
            return ["APT remove simulation escapes scope: "
                    + ", ".join(sorted((remv - scope) | set(inst)))]
        result = _apt_run(m, ["remove", "--"] + remove_names)
        if result.returncode != 0:
            failures.append("apt remove failed: "
                            + (result.stderr or "")[-500:])
    if purge_names and not failures:
        # Only packages whose desired state is exactly absent are
        # purged, and only inside the recorded scope: this undoes
        # a transaction install, it is not a general purge.
        result = _apt_run(m, ["purge", "--"] + purge_names)
        if result.returncode != 0:
            failures.append("apt purge (exact-absent restore) failed: "
                            + (result.stderr or "")[-500:])
    if failures:
        return failures
    # Marks and holds, exact.
    for pkg in desired:
        action = "manual" if pkg["mark"] == "manual" else "auto"
        m.run(["apt-mark", action, pkg["name"]], privileged=True,
              check=False, capture=True, env=_apt_env())
        m.run(["apt-mark", "hold" if pkg["hold"] else "unhold",
               pkg["name"]], privileged=True, check=False,
              capture=True, env=_apt_env())
    after = {pkg["name"]: pkg for pkg in apt_state_snapshot(
        m, [pkg["name"] for pkg in desired])}
    for pkg in desired:
        got = after[pkg["name"]]
        for field in ("state", "version", "arch", "mark", "hold"):
            if got[field] != pkg[field]:
                failures.append(
                    f"package {pkg['name']} {field}={got[field]!r}, "
                    f"want {pkg[field]!r}")
        if pkg["state"] != "not-installed" and pkg.get("conffiles"):
            for path, digest in pkg["conffiles"].items():
                if got["conffiles"].get(path) != digest:
                    failures.append(
                        f"conffile {path} of {pkg['name']} changed")
    audit = m.run(["dpkg", "--audit"], check=False, capture=True,
                  env=_apt_env())
    if (audit.stdout or "").strip():
        failures.append("dpkg --audit not clean after APT reconcile: "
                        + audit.stdout.strip()[:300])
    return failures


def _derived_runtime_units(m, prepared):
    units = set()
    nginx = False
    supervisor = set()
    systemd_touched = False
    for entry, path, copy in prepared:
        if entry.get("kind") == "service":
            continue  # state reconciled separately, no restart
        elif entry.get("kind") == "supervisor":
            supervisor.add(entry["program"])
        elif entry.get("kind") == "path" and path is not None:
            rel = _rel_path(m, path)
            if rel == "/etc/nginx" or rel.startswith("/etc/nginx/"):
                nginx = True
                units.add("nginx.service")
            match = re.match(r"/opt/php-(\d+\.\d+\.\d+)(?:/|$)", rel)
            if match:
                units.add(f"php-src-{match.group(1)}-fpm.service")
            match = re.match(r"/etc/php/(\d+\.\d+)(?:/|$)", rel)
            if match:
                units.add(f"php{match.group(1)}-fpm.service")
            # Tree entries (/etc/php itself, /opt) hide which
            # branch changed: derive from changed children via
            # the copy tree names.
            if rel in ("/etc/php", "/opt") and copy is not None \
                    and Path(copy).is_dir():
                for child in Path(copy).iterdir():
                    if rel == "/etc/php" and re.fullmatch(
                            r"\d+\.\d+", child.name):
                        units.add(f"php{child.name}-fpm.service")
                    match = re.fullmatch(
                        r"php-(\d+\.\d+\.\d+)", child.name)
                    if rel == "/opt" and match:
                        units.add(
                            f"php-src-{match.group(1)}-fpm.service")
            match = re.fullmatch(
                r"/etc/systemd/system/([A-Za-z0-9_.@-]+\.service)", rel)
            if match:
                units.add(match.group(1))
                systemd_touched = True
            elif rel == "/etc/systemd/system" \
                    or rel.startswith("/etc/systemd/system/"):
                systemd_touched = True
            if rel == "/etc/supervisor" \
                    or rel.startswith("/etc/supervisor/"):
                # Programs named in the restored config itself.
                texts = []
                if copy is not None and Path(copy).is_file():
                    texts.append(Path(copy).read_text(
                        encoding="utf-8", errors="replace"))
                elif copy is not None and Path(copy).is_dir():
                    for conf in sorted(Path(copy).rglob("*.conf")):
                        texts.append(conf.read_text(
                            encoding="utf-8", errors="replace"))
                for text in texts:
                    supervisor.update(re.findall(
                        r"^\[program:([^\]]+)\]", text, re.M))
    return units, nginx, supervisor, systemd_touched


def _apt_scope_for_target(m, prepared):
    """Package scope a rollback may change, incl. simulated new
    dependencies, so the pre-rollback snapshot covers recovery."""
    scope = set()
    pins = []
    for entry, _path, _copy in prepared:
        if entry.get("kind") == "apt_state":
            scope.update(pkg["name"] for pkg in entry["packages"])
            pins.extend(f"{pkg['name']}:{pkg['arch']}={pkg['version']}"
                        for pkg in entry["packages"]
                        if pkg["state"] in ("installed", "config-files"))
        elif entry.get("kind") == "apt_removed":
            for pkg in entry.get("packages") or []:
                name = pkg["name"] if isinstance(pkg, dict) else pkg
                scope.add(name)
                version = pkg.get("version") if isinstance(pkg, dict) \
                    else None
                pins.append(f"{name}={version}" if version else name)
    if pins and not m.sandbox:
        inst, remv, _conf = _apt_simulate(m, ["install"] + pins)
        outside_remv = remv - scope
        if outside_remv:
            raise ManagerError(
                "Rollback APT install would remove packages outside "
                f"scope: {', '.join(sorted(outside_remv))}; refusing "
                "before mutation", 3)
        scope.update(inst)
    return sorted(scope)


def _snapshot_pre_rollback(m, prepared):
    pre = Backup(m, "pre-rollback")
    units, nginx, supervisor, _systemd = _derived_runtime_units(m, prepared)
    for entry, path, _copy in prepared:
        if entry.get("kind") == "path":
            pre.snapshot(path)
        elif entry.get("kind") == "alternatives":
            pre.snapshot_alternatives()
    for unit in sorted(units):
        pre.snapshot_service(unit)
    for program in sorted(supervisor):
        pre.snapshot_supervisor(program)
    scope = _apt_scope_for_target(m, prepared)
    if scope:
        pre.snapshot_apt_state(scope)
    return pre.save()


def _transaction_candidates(prepared, tx):
    suffix = tx[:12]
    candidates = []
    for entry, path, _copy in prepared:
        if entry.get("kind") != "path" or path is None:
            continue
        candidates.append(path.parent / f".{path.name}.restore-{suffix}")
        candidates.append(
            path.parent / f".{path.name}.pre-rollback-{suffix}")
    return candidates


def _remove_transaction_artifact(m, candidate):
    """SEC-016: delete only an exact transaction artifact name,
    never through a symlinked parent on a real host."""
    if not (candidate.exists() or candidate.is_symlink()):
        return
    if not re.fullmatch(r"\..+\.(?:restore|pre-rollback)-[a-f0-9]{12}",
                        candidate.name):
        raise ManagerError(
            f"Refusing to delete non-transaction path: {candidate}", 4)
    if not m.sandbox:
        parent = candidate.parent
        while str(parent) != "/" and parent != parent.parent:
            if parent.is_symlink():
                raise ManagerError(
                    f"Transaction artifact parent is a symlink: "
                    f"{parent}", 4)
            parent = parent.parent
    m.remove_system_path(candidate)


def _cleanup_transaction_artifacts(m, prepared, txs):
    failures = []
    for tx in txs:
        if not tx:
            continue
        for candidate in _transaction_candidates(prepared, tx):
            try:
                _remove_transaction_artifact(m, candidate)
            except Exception as exc:
                failures.append(f"cleanup {candidate}: {exc}")
    return failures


def verify_apt_desired(m, prepared):
    failures = []
    for entry, _path, _copy in prepared:
        if entry.get("kind") == "apt_state" and not m.sandbox:
            after = {pkg["name"]: pkg for pkg in apt_state_snapshot(
                m, [pkg["name"] for pkg in entry["packages"]])}
            for pkg in entry["packages"]:
                got = after[pkg["name"]]
                for field in ("state", "version", "arch", "mark",
                              "hold"):
                    if got[field] != pkg[field]:
                        failures.append(
                            f"package {pkg['name']} {field}="
                            f"{got[field]!r}, want {pkg[field]!r}")
        elif entry.get("kind") == "apt_removed" and not m.sandbox:
            names = [pkg["name"] if isinstance(pkg, dict) else pkg
                     for pkg in entry.get("packages") or []]
            after = {pkg["name"]: pkg
                     for pkg in apt_state_snapshot(m, names)}
            for pkg in entry.get("packages") or []:
                name = pkg["name"] if isinstance(pkg, dict) else pkg
                version = pkg.get("version") \
                    if isinstance(pkg, dict) else None
                got = after[name]
                if got["state"] != "installed" or (
                        version and got["version"] != version):
                    failures.append(
                        f"package {name} state={got['state']} "
                        f"version={got['version']}, want installed "
                        f"{version}")
    return failures


def _verify_restored_runtime(m, prepared, pre_prepared=None):
    """SEC-017: verify (not mutate) runtime matches desired state."""
    if m.sandbox or m.dry_run:
        return []
    failures = []
    units, nginx, supervisor, _systemd = _derived_runtime_units(
        m, prepared)
    desired = {entry["unit"]: entry for entry, _p, _c in prepared
               if entry.get("kind") == "service"}
    if pre_prepared:
        for entry, _p, _c in pre_prepared:
            if entry.get("kind") == "service":
                desired.setdefault(entry["unit"], entry)
    if units and not m.systemd_running():
        return ["systemd not running; runtime state unverifiable"]
    for unit in sorted(units):
        entry = desired.get(unit)
        if entry is None:
            failures.append(f"{unit}: no desired runtime state recorded")
            continue
        failures.extend(verify_service_state(m, entry))
        _file, active = _service_desired(entry)
        if active == "active" and unit.endswith("-fpm.service"):
            failures.extend(verify_fpm_sockets(m, unit))
    if nginx:
        entry = desired.get("nginx.service")
        if entry is not None:
            _file, active = _service_desired(entry)
            if active == "active":
                # Verify only: nginx -t, never a reload here.
                result = m.run(["nginx", "-t"], check=False,
                               capture=True)
                if result.returncode != 0:
                    failures.append(
                        "nginx -t failed: "
                        + (result.stderr or "")[-300:])
    for entry, _p, _c in prepared:
        if entry.get("kind") == "supervisor" \
                and entry.get("state") in ("RUNNING", "STOPPED"):
            got = supervisor_state(m, entry["program"])
            if got != entry["state"]:
                failures.append(
                    f"supervisor {entry['program']} state={got}, "
                    f"want {entry['state']}")
        if entry.get("kind") == "alternatives":
            got = m.alternatives_state()
            if got["target"] != entry.get("target"):
                failures.append(
                    f"alternatives target={got['target']}, "
                    f"want {entry.get('target')}")
            if entry.get("mode") and got["mode"] != entry["mode"]:
                failures.append(
                    f"alternatives mode={got['mode']}, "
                    f"want {entry['mode']}")
    failures.extend(verify_apt_desired(m, prepared))
    return failures


def _entry_changed(m, entry, path):
    """True when current on-disk state differs from the backup
    entry (item 2: unchanged trees are not swapped and their
    services are not restarted)."""
    if entry.get("kind") != "path" or path is None:
        return False
    kind = entry.get("type")
    try:
        if kind == "missing":
            return path.exists() or path.is_symlink()
        if kind == "symlink":
            return not path.is_symlink() or \
                os.readlink(path) != entry.get("target")
        if kind in ("file", "dir"):
            if path.is_symlink() or not path.exists():
                return True
            info = path.lstat()
            if entry.get("mode") is not None and \
                    oct(stat.S_IMODE(info.st_mode)) != entry["mode"]:
                return True
            if entry.get("uid") is not None and \
                    info.st_uid != entry["uid"]:
                return True
            if entry.get("gid") is not None and \
                    info.st_gid != entry["gid"]:
                return True
            if entry.get("mtime_ns") is not None and \
                    info.st_mtime_ns != entry["mtime_ns"]:
                return True
            if kind == "file":
                return not path.is_file() or \
                    file_digest(path) != entry.get("sha256")
            return not path.is_dir() or \
                tree_digest(path) != entry.get("sha256")
    except OSError:
        return True
    return True


def restore_backup(m, backup_id, allow_legacy=False, _inject_failure=None,
                   _is_recovery=False, _transaction_id=None,
                   _journal=None):
    """SEC-001/003/007/009/010/011/013/016/017/018.

    Validate everything first, snapshot the exact pre-rollback
    state (files, metadata, service/Nginx/FPM/Supervisor runtime,
    alternatives, APT package scope), journal the transaction
    with HMAC, stage beside destinations, reconcile APT, swap
    atomically, reconcile and verify runtime, and only then mark
    the journal committed and clean up. Any failure after mutation
    began automatically recovers the pre-rollback state; if
    recovery or its runtime verification fails, the journal and
    transaction artifacts are kept and success is never reported.
    """
    m.require_root_for_mutation()
    nested_precheck = bool(getattr(m, "_journal_active", False)) \
        and not _is_recovery
    if not _is_recovery and not nested_precheck and not m.dry_run \
            and (m.journal_path.exists()
                 or m.journal_path.is_symlink()):
        # Never layer a rollback over an unfinished transaction:
        # its journal is the only recover path for that state.
        raise ManagerError(
            "Unfinished transaction journal exists; run "
            "'php-manager recover' first (rollback would overwrite "
            "the journal and lose the original recovery state)", 3)
    _backup_dir, manifest, prepared = _validate_backup(
        m, backup_id, allow_legacy=allow_legacy)
    if m.dry_run:
        for entry, path, _copy in prepared:
            print(f"  [dry-run] restore {entry.get('kind')} "
                  f"{path or entry.get('unit') or ''}")
        print(m.t("dry_run"))
        return backup_id
    nested = bool(getattr(m, "_journal_active", False)) \
        and not _is_recovery
    changed_ids = {id(entry) for entry, path, _copy in prepared
                   if _entry_changed(m, entry, path)}
    # Runtime units derive only from changed paths; service
    # entries alone do not restart anything (item 2). A service
    # whose recorded state differs from current is reconciled
    # below without restart_if_active unless its config changed.
    effective = [(entry, path, copy) for entry, path, copy
                 in prepared if id(entry) in changed_ids]
    units, nginx_touched, supervisor_programs, systemd_touched = \
        _derived_runtime_units(m, effective)
    # Nginx is reloaded gracefully below, never hard-restarted
    # as part of rollback (item 2).
    units.discard("nginx.service")
    if (units or nginx_touched) and not m.sandbox \
            and not m.systemd_running():
        raise ManagerError(
            "systemd is not running; refusing a runtime-affecting "
            "rollback that cannot be verified (SEC-017)", 3)
    # Drift report: files changed since the backup are about to
    # be overwritten; name them before swapping anything.
    drift = [str(path) for entry, path, _copy in prepared
             if path is not None and id(entry) in changed_ids
             and entry.get("kind") == "path"]
    if drift and not _is_recovery:
        print("Rollback will overwrite current state of:")
        for item in drift[:50]:
            print(f"  {item}")
        if len(drift) > 50:
            print(f"  ... and {len(drift) - 50} more")
    space_items = []
    for entry, path, copy in prepared:
        if copy is not None:
            # Staging holds the backup copy beside the destination;
            # pre-rollback holds the CURRENT tree (which may be far
            # larger than the backup) in the backup root.
            current_size = tree_size(path) if path.exists() \
                and not path.is_symlink() else 0
            space_items.append((path.parent, tree_size(copy),
                                f"rollback staging for {path}"))
            space_items.append((m.backup_root, current_size,
                                f"pre-rollback backup of {path}"))
    require_space_many(space_items)
    pre_id = None
    pre_prepared = None
    if not _is_recovery:
        pre_id = _snapshot_pre_rollback(m, prepared)
        _d, _mf, pre_prepared = _validate_backup(m, pre_id)
    tx = _transaction_id or uuid.uuid4().hex
    suffix = tx[:12]
    journal = _journal
    if not _is_recovery and not nested:
        journal = {
            "schema": 1, "kind": "rollback-journal",
            "transaction_id": tx, "recovery_transaction_id": None,
            "backup_id": backup_id, "pre_rollback_id": pre_id,
            "transaction_kind": "rollback",
            "host_id": host_identity(m), "phase": "prepared",
            "pid": os.getpid(),
            "created_at": datetime.now(timezone.utc).isoformat()}
        journal = m.write_journal(journal)
    staged = []   # [path, stage_or_None, trash_or_None, entry]
    failures = []
    mutated = False
    try:
        # Phase 1: stage all content beside its destination.
        for entry, path, copy in reversed(prepared):
            if entry.get("kind") != "path":
                continue
            if id(entry) not in changed_ids:
                continue  # unchanged: no swap, no restart
            stage = None
            if entry["type"] in ("file", "dir"):
                path.parent.mkdir(parents=True, exist_ok=True)
                stage = path.parent / f".{path.name}.restore-{suffix}"
                _remove_transaction_artifact(m, stage)
                if entry["type"] == "dir":
                    shutil.copytree(copy, stage, symlinks=True)
                    if tree_digest(stage) != entry["sha256"]:
                        raise ManagerError(
                            f"Staged tree checksum mismatch: {path}", 4)
                    if entry.get("nodes"):
                        apply_tree_metadata(stage, entry["nodes"], m)
                    else:
                        os.chmod(stage, int(entry["mode"], 8))
                else:
                    copy_stream_verified(copy, stage,
                                         expected_sha256=entry["sha256"])
                    if manifest.get("schema") == 3:
                        apply_metadata(stage, entry, m)
                    else:
                        os.chmod(stage, int(entry["mode"], 8))
                        if not m.sandbox and os.geteuid() == 0 \
                                and "uid" in entry:
                            os.chown(stage, entry["uid"], entry["gid"])
            elif entry["type"] == "symlink":
                path.parent.mkdir(parents=True, exist_ok=True)
                stage = path.parent / f".{path.name}.restore-{suffix}"
                _remove_transaction_artifact(m, stage)
                stage.symlink_to(entry["target"])
                if manifest.get("schema") == 3:
                    apply_metadata(stage, entry, m)
            staged.append([path, stage, None, entry])
        if not _is_recovery and not nested:
            journal["phase"] = "staged"
            journal = m.write_journal(journal)
        if _inject_failure == "after_stage":
            raise ManagerError("Injected failure after staging", 4)
        # Phase 2: APT reconcile before config swap, so maintainer
        # scripts cannot overwrite restored config (SEC-018).
        apt_entries = [entry for entry, _p, _c in prepared
                       if entry.get("kind") in ("apt_state",
                                                "apt_removed")]
        if apt_entries and not m.sandbox:
            if not _is_recovery:
                journal["phase"] = "apt-pending"
                journal = m.write_journal(journal)
            mutated = True
            for entry in apt_entries:
                if entry["kind"] == "apt_state":
                    failures.extend(reconcile_apt_state(
                        m, entry["packages"],
                        artifacts=entry.get("artifacts")))
                else:
                    desired = []
                    current = {pkg["name"]: pkg for pkg in
                               apt_state_snapshot(m, [
                                   pkg["name"] if isinstance(pkg, dict)
                                   else pkg
                                   for pkg in entry.get("packages")
                                   or []])}
                    for pkg in entry.get("packages") or []:
                        name = pkg["name"] if isinstance(pkg, dict) \
                            else pkg
                        version = pkg.get("version") \
                            if isinstance(pkg, dict) else None
                        cur = current[name]
                        desired.append({
                            "name": name, "arch": cur["arch"],
                            "version": version or cur["version"],
                            "state": "installed",
                            "mark": cur["mark"], "hold": cur["hold"],
                            "conffiles": {}})
                    failures.extend(reconcile_apt_state(m, desired))
            if _inject_failure == "during_apt":
                failures.append("Injected failure during APT phase")
            if failures:
                raise ManagerError(
                    "Rollback APT phase failed: "
                    + "; ".join(failures), 4)
        # Phase 3: atomic swaps; replaced data kept as trash until
        # runtime verification passes.
        mutated = True
        for record in staged:
            path, stage, _trash, entry = record
            if entry["type"] == "missing" and not (
                    restore_path_allowed(m, path)
                    or any(part in str(path) for part in
                           ("/opt/php-", "/etc/systemd/system/php",
                            "/etc/nginx/", "/usr/local/bin/php"))
                    or path.suffix in (".ini", ".conf", ".service")):
                continue
            trash = path.parent / f".{path.name}.pre-rollback-{suffix}"
            record[2] = trash
            if path.exists() or path.is_symlink():
                _remove_transaction_artifact(m, trash)
                os.rename(path, trash)
                fsync_dir(path.parent)
            if stage is not None:
                os.rename(stage, path)
                fsync_dir(path.parent)
                record[1] = None
        if not _is_recovery and not nested:
            journal["phase"] = "swapped"
            journal = m.write_journal(journal)
        if _inject_failure == "after_swap":
            raise ManagerError("Injected failure after swap", 4)
        # Phase 4: runtime reconcile + verification (SEC-017).
        if (systemd_touched or units) and not m.sandbox:
            result = m.run(["systemctl", "daemon-reload"],
                           privileged=True, check=False, capture=True)
            if result.returncode != 0:
                failures.append("systemctl daemon-reload failed")
        desired_services = {
            entry["unit"]: entry for entry, _p, _c in prepared
            if entry.get("kind") == "service"}
        pre_services = {}
        if pre_prepared:
            pre_services = {
                entry["unit"]: entry for entry, _p, _c in pre_prepared
                if entry.get("kind") == "service"}
        for unit in sorted(units | set(desired_services)):
            entry = desired_services.get(unit) \
                or pre_services.get(unit)
            if entry is None:
                if m.sandbox:
                    continue
                # Legacy/manual backup without a runtime entry:
                # preserve the current runtime state exactly.
                entry = {"kind": "service", "unit": unit,
                         **m.service_state(unit)}
            if _inject_failure == "during_services":
                failures.append("Injected failure during services")
                break
            # Config/unit/prefix touched: an active unit must be
            # restarted onto the restored files, not left running
            # the old generation.
            failures.extend(reconcile_service(
                m, entry, restart_if_active=unit in units))
            _file, active = _service_desired(entry)
            if active == "active" and unit.endswith("-fpm.service"):
                failures.extend(verify_fpm_sockets(m, unit))
        if nginx_touched:
            entry = desired_services.get("nginx.service") \
                or pre_services.get("nginx.service")
            _file, active = _service_desired(entry) if entry \
                else (None, "active")
            try:
                m.nginx_test_and_reload(
                    expected_active=(active == "active"))
            except Exception as exc:
                failures.append(f"nginx: {exc}")
        for entry, _p, _c in prepared:
            kind = entry.get("kind")
            try:
                if kind == "alternatives" and not m.sandbox:
                    target = entry.get("target")
                    if target:
                        switch_cli(m, target, record_backup=False,
                                   allow_missing=True)
                        if entry.get("priority") not in (None, 100):
                            m.run(["update-alternatives", "--install",
                                   "/usr/bin/php", "php", target,
                                   str(entry["priority"])],
                                  privileged=True)
                            m.run(["update-alternatives", "--set",
                                   "php", target], privileged=True)
                        if entry.get("mode") == "auto":
                            m.run(["update-alternatives", "--auto",
                                   "php"], privileged=True)
                    else:
                        current = m.alternatives_target()
                        if current:
                            result = m.run(
                                ["update-alternatives", "--remove",
                                 "php", current], privileged=True,
                                check=False, capture=True)
                            if result.returncode != 0:
                                failures.append(
                                    "alternatives remove failed")
                    got = m.alternatives_state()
                    if got["target"] != target:
                        failures.append(
                            f"alternatives target={got['target']}, "
                            f"want {target}")
                    if entry.get("mode") and got["mode"] != entry["mode"]:
                        failures.append(
                            f"alternatives mode={got['mode']}, "
                            f"want {entry['mode']}")
                elif kind == "supervisor" and not m.sandbox:
                    supervisor_changed = any(
                        id(e) in changed_ids
                        for e, pth, _c in prepared
                        if e.get("kind") == "path" and pth
                        and "/etc/supervisor" in _rel_path(m, pth))
                    for cmd in ([["supervisorctl", "reread"],
                                 ["supervisorctl", "update"]]
                                if supervisor_changed else []):
                        result = m.run(cmd, privileged=True,
                                       check=False, capture=True)
                        if result.returncode != 0:
                            failures.append(
                                f"{' '.join(cmd)} failed")
                    program = entry["program"]
                    if entry.get("state") == "RUNNING" and \
                            supervisor_changed:
                        result = m.run(
                            ["supervisorctl", "restart", program],
                            privileged=True, check=False, capture=True)
                        if result.returncode != 0:
                            failures.append(
                                f"supervisor restart {program} failed")
                    elif entry.get("state") == "STOPPED" and \
                            supervisor_changed:
                        m.run(["supervisorctl", "stop", program],
                              privileged=True, check=False,
                              capture=True)
                    if entry.get("state") in ("RUNNING", "STOPPED"):
                        got = supervisor_state(m, program)
                        if got != entry["state"]:
                            failures.append(
                                f"supervisor {program} state={got}, "
                                f"want {entry['state']}")
            except Exception as exc:
                failures.append(f"{kind}: {exc}")
        failures.extend(verify_apt_desired(m, prepared))
        if failures:
            raise ManagerError(
                "Rollback incomplete. Failures: "
                + "; ".join(failures), 4)
    except BaseException as exc:
        if _is_recovery or nested:
            # Nested: the outer journal owns recovery; never
            # overwrite or clear it here.
            raise
        if not mutated:
            cleanup = _cleanup_transaction_artifacts(
                m, prepared, [tx])
            if cleanup:
                journal["phase"] = "recovery-failed"
                m.write_journal(journal)
                raise ManagerError(
                    f"Rollback failed ({exc}); stage cleanup also "
                    f"failed ({'; '.join(cleanup)}); journal kept",
                    4) from exc
            m.clear_journal()
            raise
        # SEC-010/017/018: recover exact pre-rollback state,
        # including APT scope and runtime; journal survives any
        # recovery or verification failure.
        recovery_tx = journal.get("recovery_transaction_id") \
            or uuid.uuid4().hex
        journal["recovery_transaction_id"] = recovery_tx
        journal["phase"] = "recovering"
        journal = m.write_journal(journal)
        try:
            restore_backup(m, pre_id, _is_recovery=True,
                           _transaction_id=recovery_tx,
                           _journal=journal)
        except Exception as recovery_exc:
            journal["phase"] = "recovery-failed"
            m.write_journal(journal)
            raise ManagerError(
                f"Rollback failed ({exc}) and pre-rollback recovery "
                f"also failed ({recovery_exc}); journal and "
                "transaction artifacts kept, run 'php-manager "
                "recover' after fixing the cause", 4) from exc
        journal["phase"] = "recovered"
        journal = m.write_journal(journal)
        cleanup = _cleanup_transaction_artifacts(
            m, pre_prepared, [tx, recovery_tx])
        if cleanup:
            raise ManagerError(
                f"Rollback failed ({exc}); pre-rollback state "
                f"({pre_id}) restored and verified, but artifact "
                f"cleanup failed ({'; '.join(cleanup)}); journal "
                "kept for 'php-manager recover'", 4) from exc
        m.clear_journal()
        raise ManagerError(
            f"Rollback failed ({exc}); pre-rollback state "
            f"({pre_id}) was restored and verified", 4) from exc
    if not _is_recovery and not nested:
        journal["phase"] = "committed"
        journal = m.write_journal(journal)
    # Always remove this restore's own trash/stage artifacts:
    # nested/recovery restores previously leaked .pre-rollback-*
    # trees (config copies) forever once the journal was cleared.
    cleanup = _cleanup_transaction_artifacts(m, prepared, [tx])
    if cleanup and not _is_recovery and not nested:
        raise ManagerError(
            "Rollback committed and verified, but artifact "
            f"cleanup failed ({'; '.join(cleanup)}); journal "
            "kept for 'php-manager recover'", 4)
    if cleanup:
        print("Warning: artifact cleanup incomplete: "
              + "; ".join(cleanup), file=sys.stderr)
    if not _is_recovery and not nested:
        m.clear_journal()
    m.log("rollback", backup_id)
    return backup_id


_MUTATION_SCOPES = {
    "switch-cli": ((), False, False),
    "switch-site": (("/etc/nginx", "/etc/php",
                     "/etc/systemd/system"), True, True),
    "switch-sites": (("/etc/nginx", "/etc/php",
                      "/etc/systemd/system"), True, True),
    # create-site: only nginx config + the exact docroot/index
    # passed as extra_paths. Snapshotting all of /var/www would
    # copy gigabytes and rollback would revert live uploads/DBs.
    "create-site": (("/etc/nginx",), True, False),
    "setup-fpm": (("/etc/systemd/system", "/etc/php",
                   "/etc/logrotate.d"), False, True),
    "tune": (("/etc/php",), False, True),
    "extension": (("/etc/php",), False, True),
    "pecl": (("/etc/php",), False, True),
    "switch-worker": (("/etc/systemd/system", "/etc/supervisor",
                       "/etc/cron.d", "/etc/cron.hourly",
                       "/etc/cron.daily", "/etc/cron.weekly",
                       "/etc/cron.monthly", "/etc/crontab",
                       "/var/spool/cron/crontabs"), False, False),
    "retire": (("/etc/systemd/system",), False, True),
}


def _snapshot_pre_state(m, operation, label=None,
                        extra_paths=()):
    """Pre-transaction snapshot scoped to what the operation can
    touch (items 2+4): managed PHP etc/, crontab/spool and
    worker runtime included; unrelated trees are not captured
    and therefore never restored/restarted."""
    backup = Backup(m, operation)
    paths, nginx_service, fpm_services = _MUTATION_SCOPES.get(
        label, (("/etc/nginx", "/etc/php", "/etc/systemd/system",
                 "/etc/supervisor", "/etc/cron.d", "/etc/crontab",
                 "/var/spool/cron/crontabs"), True, True))
    paths = list(paths) + list(extra_paths)
    if label in (None, "setup-fpm", "tune", "extension", "pecl",
                 "retire", "switch-site", "switch-sites"):
        opt = m.p("/opt")
        if opt.is_dir():
            paths += [str(d / "etc") for d in sorted(
                opt.glob("php-*")) if (d / "etc").is_dir()]
            paths += [str(d / ".php-manager.json") for d in sorted(
                opt.glob("php-*"))
                if (d / ".php-manager.json").is_file()]
            if label == "pecl":
                paths += [str(d / "lib") for d in sorted(
                    opt.glob("php-*")) if (d / "lib").is_dir()]
    for path in paths:
        target = m.p(path) if path.startswith("/") and \
            not str(path).startswith(str(m.root)) else Path(path)
        # Snapshot scope paths even when missing, so recovery
        # removes exactly what the operation created (e.g. a
        # new /etc/logrotate.d entry).
        backup.snapshot(target)
    backup.snapshot_alternatives()
    if not m.sandbox and not m.dry_run:
        if nginx_service:
            backup.snapshot_service("nginx.service")
        if fpm_services:
            for row in m.installed():
                if row["verified"]:
                    backup.snapshot_service(
                        m.unit_name(row["version"]))
        if label in (None, "switch-worker"):
            for worker in m.parse_workers():
                if worker["kind"] == "systemd":
                    unit = Path(worker["file"]).name
                    if unit.endswith(".service"):
                        backup.snapshot_service(unit)
                elif worker["kind"] == "supervisor":
                    try:
                        text = Path(worker["file"]).read_text(
                            encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    for program in re.findall(
                            r"(?m)^\[program:([^\]]+)\]", text):
                        backup.snapshot_supervisor(program)
    return backup


@contextlib.contextmanager
def journaled_mutation(m, label, extra_paths=()):
    """SEC-023: every mutating command runs under the HMAC journal.
    SIGKILL/SSH-loss leaves the journal; recover restores the exact
    pre-command config/runtime state. Dry-run is untouched."""
    if m.dry_run:
        yield
        return
    if getattr(m, "_journal_active", False):
        raise ManagerError(
            "Nested journaled mutation refused: it would "
            "overwrite the outer transaction journal", 4)
    m.preflight_mutating()
    backup = _snapshot_pre_state(m, "mutation", label,
                                 extra_paths)
    backup_id = backup.save()
    _validate_backup(m, backup_id)  # never mutate on an
    # unrestorable snapshot (setgid/capability/encoding shapes)
    pre = _snapshot_pre_state(m, "pre-rollback", label,
                              extra_paths)
    pre_id = pre.save()
    _validate_backup(m, pre_id)
    tx = uuid.uuid4().hex
    journal = {
        "schema": 1, "kind": "rollback-journal",
        "transaction_id": tx, "recovery_transaction_id": None,
        "backup_id": backup_id, "pre_rollback_id": pre_id,
        "transaction_kind": "mutation",
        "host_id": host_identity(m), "phase": "mutation-pending",
        "pid": os.getpid(),
        "created_at": datetime.now(timezone.utc).isoformat()}
    journal = m.write_journal(journal)
    m._journal_active = True
    m._active_tx = tx
    old_handlers = {}
    def _interrupt(signum, frame):
        raise ManagerError(
            f"Interrupted by signal {signum} during {label}; "
            "restoring pre-command state", 4)
    if not m.sandbox:
        for sig in (signal.SIGHUP, signal.SIGTERM):
            try:
                old_handlers[sig] = signal.signal(sig, _interrupt)
            except (ValueError, OSError):
                pass
    try:
        yield
    except BaseException:
        try:
            recovery_tx = uuid.uuid4().hex
            journal["recovery_transaction_id"] = recovery_tx
            journal["phase"] = "recovering"
            m.write_journal(journal)
            restore_backup(m, pre_id, _is_recovery=True,
                           _transaction_id=recovery_tx,
                           _journal=journal)
            _d, _mf, pre_prepared = _validate_backup(m, pre_id)
            cleanup = _cleanup_transaction_artifacts(
                m, pre_prepared, [tx, recovery_tx])
            if cleanup:
                raise ManagerError(
                    "Pre-command state restored but artifact "
                    "cleanup failed: " + "; ".join(cleanup), 4)
            journal["phase"] = "recovered"
            m.write_journal(journal)
            m.clear_journal()
        except Exception as recovery_exc:
            journal["phase"] = "recovery-failed"
            try:
                m.write_journal(journal)
            except Exception:
                pass
            print(f"WARNING: recovery to pre-command state "
                  f"failed ({recovery_exc}); journal kept, run "
                  "'php-manager recover'", file=sys.stderr)
        raise
    else:
        journal["phase"] = "committed"
        m.write_journal(journal)
        m.clear_journal()
    finally:
        m._journal_active = False
        m._active_tx = None
        for sig, handler in old_handlers.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass


def _cleanup_install_artifacts(m, prepared, tx):
    """Exact derived install artifacts: work dir + tmp prefix named
    by transaction ID, version from the validated manifest."""
    failures = []
    versions = set()
    for entry, _path, _copy in prepared:
        match = re.fullmatch(r"/opt/php-(\d+\.\d+\.\d+)",
                             str(entry.get("path", "")))
        if match:
            versions.add(match.group(1))
    candidates = []
    for parent in (Path("/var/lib/php-manager-build"), Path("/var/tmp"),
                   m.state_dir):
        candidates.append(parent / f"php-manager-build-{tx[:12]}")
    for version in versions:
        candidates.append(
            m.p("/opt") / f".php-{version}.tmp-{tx[:12]}")
    for candidate in candidates:
        if candidate.is_symlink():
            candidate.unlink()
        elif candidate.is_dir():
            shutil.rmtree(candidate, ignore_errors=True)
            if candidate.exists():
                failures.append(f"cleanup {candidate} failed")
        elif candidate.exists():
            candidate.unlink()
    return failures


def abandon_journal(m, confirm=None):
    """Controlled escape from a wedged journal: print exactly
    what is being given up, delete ONLY the journal, keep every
    backup. Never a silent rm of the journal file."""
    m.require_root_for_mutation()
    try:
        journal = m.read_journal()
    except ManagerError as exc:
        # The escape hatch must work when the journal itself is
        # corrupt/unsafe: fixed confirm token, journal only,
        # backups kept.
        if confirm != "ABANDON-CORRUPT-JOURNAL":
            raise ManagerError(
                f"Journal is unreadable/invalid ({exc}). To give "
                "up recovery and delete ONLY the journal (backups "
                "kept), re-run with --confirm "
                "ABANDON-CORRUPT-JOURNAL.", 3) from exc
        if m.dry_run:
            print(m.t("dry_run"))
            return None
        print("Deleting corrupt journal; backups kept for manual "
              "rollback. Current on-disk state is accepted.")
        m.journal_path.unlink(missing_ok=True)
        m.log("recover-abandon-corrupt", "")
        return "corrupt"
    if journal is None:
        print("No unfinished transaction journal.")
        return None
    tx = journal["transaction_id"]
    if confirm != f"ABANDON-{tx[:12]}":
        raise ManagerError(
            "Abandoning recovery requires --confirm "
            f"ABANDON-{tx[:12]}. Journal phase="
            f"{journal['phase']}, backup={journal['backup_id']}, "
            f"pre-rollback={journal['pre_rollback_id']}. Backups "
            "are kept; only the journal is deleted and the "
            "current on-disk state becomes the accepted state.", 3)
    if m.dry_run:
        print(m.t("dry_run"))
        return None
    print(f"Abandoning journal {tx[:12]} phase={journal['phase']}; "
          f"backups {journal['backup_id']} and "
          f"{journal['pre_rollback_id']} are kept for manual "
          "rollback.")
    m.clear_journal()
    m.log("recover-abandon", tx[:12])
    return tx


def recover_transaction(m):
    """SEC-010/016/017/018: recover an interrupted transaction.

    Journal is HMAC-validated; cleanup paths are derived from the
    validated manifest + transaction IDs, never read from the
    journal. Journal is cleared only after the restored runtime
    and APT state verify and cleanup succeeds.
    """
    if m.dry_run:
        journal = m.read_journal()
        if journal is None:
            print("No unfinished rollback transaction.")
            return None
        print(m.t("dry_run"))
        print(f"  Would recover {journal.get('transaction_kind', 'rollback')}"
              f" transaction phase={journal['phase']} "
              f"backup={journal['backup_id']} "
              f"pre-rollback={journal['pre_rollback_id']}; "
              "journal and artifacts unchanged in dry-run.")
        return None
    m.require_root_for_mutation()
    journal = m.read_journal()
    if journal is None:
        print("No unfinished rollback transaction.")
        return None
    pre_id = journal["pre_rollback_id"]
    backup_id = journal["backup_id"]
    # SEC-026: a killed manager may leave its build scope running;
    # stop the transaction-derived unit before touching state.
    stop_build_scopes(m, [journal["transaction_id"],
                          journal.get("recovery_transaction_id")])
    # SEC-028: auto-consent only to the identical APT finding set
    # the operator confirmed when the transaction started.
    if journal.get("apt_trust_digest") and not m.sandbox:
        _findings, digest = apt_trust_findings(m)
        if digest == journal["apt_trust_digest"]:
            m._apt_trust_ok = True
            m._apt_trust_digest = digest
    _d, _mf, pre_prepared = _validate_backup(m, pre_id)
    _d, _mf, target_prepared = _validate_backup(m, backup_id)
    m._recovering = True
    try:
        if journal["phase"] == "committed" \
                and journal.get("transaction_kind") in (
                    "apt", "mutation", "install"):
            # Commit point is written only after perform+verify
            # succeeded; backup_id here is the pre-transaction
            # rollback backup, not the desired state, so verifying
            # against it would wedge the journal forever. Only
            # exact derived artifacts remain to clean.
            cleanup = _cleanup_transaction_artifacts(
                m, target_prepared + pre_prepared,
                [journal["transaction_id"]])
            if cleanup:
                raise ManagerError(
                    "Artifact cleanup failed: " + "; ".join(cleanup)
                    + "; journal kept", 4)
            m.clear_journal()
            m.log("recover-committed-apt", backup_id)
            print("Transaction was already committed before "
                  "interruption; transaction journal cleared.")
            return backup_id
        if journal["phase"] == "committed":
            failures = _verify_restored_runtime(
                m, target_prepared, pre_prepared)
            if failures:
                raise ManagerError(
                    "Committed rollback runtime verification failed: "
                    + "; ".join(failures)
                    + "; journal kept", 4)
            cleanup = _cleanup_transaction_artifacts(
                m, target_prepared, [journal["transaction_id"]])
            if cleanup:
                raise ManagerError(
                    "Artifact cleanup failed: " + "; ".join(cleanup)
                    + "; journal kept", 4)
            m.clear_journal()
            m.log("recover-committed", backup_id)
            print(f"Rollback {backup_id} was already committed and "
                  "verified; transaction journal cleared.")
            return backup_id
        if journal["phase"] == "recovered":
            failures = _verify_restored_runtime(m, pre_prepared)
            if failures:
                raise ManagerError(
                    "Recovered state verification failed: "
                    + "; ".join(failures) + "; journal kept", 4)
            cleanup = _cleanup_transaction_artifacts(
                m, pre_prepared,
                [journal["transaction_id"],
                 journal["recovery_transaction_id"]])
            if cleanup:
                raise ManagerError(
                    "Artifact cleanup failed: " + "; ".join(cleanup)
                    + "; journal kept", 4)
            m.clear_journal()
            m.log("recover", pre_id)
            print(f"Recovered pre-rollback state {pre_id} verified; "
                  "transaction journal cleared.")
            return pre_id
        recovery_tx = journal.get("recovery_transaction_id") \
            or uuid.uuid4().hex
        journal["recovery_transaction_id"] = recovery_tx
        journal["phase"] = "recovering"
        journal = m.write_journal(journal)
        try:
            restore_backup(m, pre_id, _is_recovery=True,
                           _transaction_id=recovery_tx,
                           _journal=journal)
        except Exception as exc:
            journal["phase"] = "recovery-failed"
            m.write_journal(journal)
            raise ManagerError(
                f"Recovery failed ({exc}); journal and transaction "
                "artifacts kept. Fix the cause and run "
                "'php-manager recover' again. If the pre-state is "
                "provably no longer wanted, the controlled escape "
                "is 'php-manager recover --abandon --confirm "
                f"ABANDON-{journal['transaction_id'][:12]}' "
                "(backups are kept).", 4) from exc
        journal["phase"] = "recovered"
        journal = m.write_journal(journal)
        cleanup = _cleanup_transaction_artifacts(
            m, pre_prepared,
            [journal["transaction_id"], recovery_tx])
        if journal.get("transaction_kind") == "install":
            cleanup += _cleanup_install_artifacts(
                m, pre_prepared, journal["transaction_id"])
        if cleanup:
            raise ManagerError(
                "Pre-rollback state restored and verified, but "
                "artifact cleanup failed: " + "; ".join(cleanup)
                + "; journal kept", 4)
        m.clear_journal()
        m.log("recover", pre_id)
        print(f"Recovered pre-rollback state {pre_id}; runtime and "
              "package state verified; transaction journal cleared.")
        return pre_id
    finally:
        m._recovering = False


def list_backups(m):
    rows = []
    try:
        entries = sorted(m.backup_root.iterdir(), reverse=True) \
            if m.backup_root.is_dir() else []
    except OSError:
        return rows  # e.g. non-root vs 0700 backup root: no crash
    for entry in entries:
        manifest = entry / "manifest.json"
        size = _tree_size_inodes(entry)[0] if entry.is_dir() \
            and not entry.is_symlink() else 0
        if manifest.exists() and not entry.is_symlink():
            try:
                data = json_loads_safe(
                    read_capped(manifest, 16 * MIB))
                if not isinstance(data, dict):
                    raise ValueError("manifest not an object")
                rows.append({"id": entry.name,
                             "created_at": data.get("created_at"),
                             "entries": len(data.get("entries", []))
                             if isinstance(data.get("entries"), list)
                             else 0,
                             "size_bytes": size})
            except (ValueError, OSError, TypeError, AttributeError):
                rows.append({"id": entry.name, "size_bytes": size,
                             "incomplete": True})
        else:
            # Interrupted snapshot / foreign entry: must be
            # visible and counted, never a silent disk leak.
            rows.append({"id": entry.name, "size_bytes": size,
                         "incomplete": True,
                         "foreign": not bool(
                             BACKUP_ID_RE.fullmatch(entry.name))})
    # Clock skew: a future created_at (NTP step) must not make
    # prune keep that backup and delete the real newest.
    horizon = (datetime.now(timezone.utc)
               + timedelta(days=1)).isoformat()
    def sort_key(row):
        created = str(row.get("created_at") or "")
        if created > horizon:
            created = ""  # untrusted: sorts oldest, by id next
        return (created, row["id"])
    rows.sort(key=sort_key, reverse=True)
    return rows

def backup_usage(m):
    rows = list_backups(m)
    total = sum(row.get("size_bytes", 0) for row in rows)
    disk = disk_budget(m.backup_root, 0) \
        if m.backup_root.exists() else None
    return {"count": len(rows), "total_bytes": total, "rows": rows,
            "disk_free": disk["free"] if disk else None,
            "warn": bool(disk) and total > disk["free"] // 2}


def prune_backups(m, keep=10, confirm=None):
    if not isinstance(keep, int) or keep < 1:
        raise ManagerError(
            "prune-backups --keep must be at least 1 (refusing to "
            "delete every backup)", 2)
    """Explicit prune only. Never auto-deletes, never deletes the
    newest `keep`, and never deletes backups a live journal needs
    for rollback/recovery."""
    rows = list_backups(m)
    protected = {row["id"] for row in rows[:keep]}
    journal = None
    try:
        journal = m.read_journal()
    except ManagerError:
        journal = None
    if journal:
        protected.add(journal["backup_id"])
        protected.add(journal["pre_rollback_id"])
    candidates = [row for row in rows if row["id"] not in protected
                  and not row.get("foreign")]
    foreign = [row for row in rows if row.get("foreign")]
    if foreign:
        print("Note: foreign entries in backup root are never "
              "pruned automatically: "
              + ", ".join(row["id"] for row in foreign))
    total = sum(row.get("size_bytes", 0) for row in candidates)
    if confirm != "PRUNE":
        print(f"Dry-run: {len(candidates)} backup(s), "
              f"{total // MIB} MiB would be pruned; keeping newest "
              f"{keep} plus journal-referenced backups. Re-run "
              "with --confirm PRUNE to delete.")
        for row in candidates:
            print(f"  {row['id']} {row.get('size_bytes', 0) // MIB} MiB")
        return candidates
    if m.dry_run:
        print(m.t("dry_run"))
        return candidates
    m.require_root_for_mutation()
    m.preflight_mutating()
    # Validate EVERY candidate before deleting any: a bad entry
    # must not leave prune half-done.
    for row in candidates:
        target = m.backup_root / row["id"]
        if target.is_symlink() or not target.is_dir() \
                or not BACKUP_ID_RE.fullmatch(row["id"]):
            raise ManagerError(
                f"Refusing to prune {target}; nothing deleted", 4)
    for row in candidates:
        shutil.rmtree(m.backup_root / row["id"])
    print(f"Pruned {len(candidates)} backup(s), "
          f"{total // MIB} MiB freed.")
    return candidates


def _run_apt_transaction(m, backup_id, pre_id, perform, verify):
    """SEC-018: journal an APT mutation so SIGKILL/partial failure
    is recoverable to the exact pre-transaction state."""
    _d, _mf, backup_prepared = _validate_backup(m, backup_id)
    _d, _mf, pre_prepared = _validate_backup(m, pre_id)
    tx = uuid.uuid4().hex
    journal = {
        "schema": 1, "kind": "rollback-journal",
        "transaction_id": tx, "recovery_transaction_id": None,
        "backup_id": backup_id, "pre_rollback_id": pre_id,
        "transaction_kind": "apt",
        "host_id": host_identity(m), "phase": "apt-pending",
        "pid": os.getpid(),
        "created_at": datetime.now(timezone.utc).isoformat()}
    journal = m.write_journal(journal)
    try:
        perform()
        failures = verify()
        if failures:
            raise ManagerError(
                "APT transaction verification failed: "
                + "; ".join(failures), 4)
    except BaseException as exc:
        recovery_tx = uuid.uuid4().hex
        journal["recovery_transaction_id"] = recovery_tx
        journal["phase"] = "recovering"
        journal = m.write_journal(journal)
        try:
            restore_backup(m, pre_id, _is_recovery=True,
                           _transaction_id=recovery_tx,
                           _journal=journal)
        except Exception as recovery_exc:
            journal["phase"] = "recovery-failed"
            m.write_journal(journal)
            raise ManagerError(
                f"APT transaction failed ({exc}) and recovery also "
                f"failed ({recovery_exc}); journal kept, run "
                "'php-manager recover' after fixing the cause",
                4) from exc
        journal["phase"] = "recovered"
        journal = m.write_journal(journal)
        cleanup = _cleanup_transaction_artifacts(
            m, pre_prepared, [tx, recovery_tx])
        if cleanup:
            raise ManagerError(
                f"APT transaction failed ({exc}); pre-transaction "
                "state restored and verified, but cleanup failed "
                f"({'; '.join(cleanup)}); journal kept", 4) from exc
        m.clear_journal()
        raise ManagerError(
            f"APT transaction failed ({exc}); exact "
            "pre-transaction state was restored and verified",
            4) from exc
    journal["phase"] = "committed"
    journal = m.write_journal(journal)
    cleanup = _cleanup_transaction_artifacts(m, backup_prepared, [tx])
    if cleanup:
        raise ManagerError(
            "APT transaction committed and verified, but cleanup "
            f"failed ({'; '.join(cleanup)}); journal kept", 4)
    m.clear_journal()


def _download_apt_artifacts(m, backup, packages):
    """Cache exact .deb artifacts in the backup so rollback does
    not depend on the archive still carrying the version."""
    if m.sandbox:
        return []
    backup._ensure()
    apt_dir = backup.dir / "apt"
    if apt_dir.is_symlink():
        raise ManagerError(f"Refusing symlinked apt cache: {apt_dir}", 4)
    apt_dir.mkdir(parents=True, exist_ok=True)
    chmod_dir_no_follow(apt_dir, 0o700)
    pins = [f"{pkg['name']}={pkg['version']}" for pkg in packages]
    require_apt_trust(m)
    result = m.run(["apt-get"] + APT_SECURITY_OPTIONS
                   + ["download"] + pins, privileged=True,
                   check=False, capture=True, cwd=str(apt_dir),
                   env=_apt_env())
    if result.returncode != 0:
        raise ManagerError(
            "Cannot cache exact .deb artifacts for rollback; "
            "refusing APT removal: "
            + (result.stderr or "")[-500:], 3)
    artifacts = []
    by_name = {}
    for deb in sorted(apt_dir.glob("*.deb")):
        fields = m.capture(
            ["dpkg-deb", "-f", str(deb), "Package", "Version",
             "Architecture"], check=False)
        values = {}
        for line in fields.splitlines():
            if ": " in line:
                key, value = line.split(": ", 1)
                values[key] = value.strip()
        by_name[values.get("Package")] = (deb, values)
        deb.chmod(0o600)
    for pkg in packages:
        found = by_name.get(pkg["name"])
        if not found or found[1].get("Version") != pkg["version"]:
            raise ManagerError(
                f"Exact .deb artifact missing/mismatched for "
                f"{pkg['name']}={pkg['version']}; refusing removal", 3)
        artifacts.append({"name": pkg["name"],
                          "file": f"apt/{found[0].name}",
                          "sha256": file_digest(found[0])})
    return artifacts



def install_dependencies(m, with_nginx=False):
    """SEC-018: install only missing packages, simulation-checked,
    journaled, and recoverable to the exact pre-state. A simulation
    that would upgrade/remove existing packages is refused."""
    m.preflight_mutating()
    packages = list(BUILD_PACKAGES) + (["nginx"] if with_nginx else [])
    require_apt_trust(m, "dependency install")
    if m.dry_run:
        print(m.t("dry_run"))
        print("apt-get install -y --no-install-recommends "
              + " ".join(packages))
        return
    if m.sandbox:
        print(m.t("info_deps"))
        return
    print(m.t("info_deps"))
    apt = ["nice", "-n", "10", "ionice", "-c", "3", "apt-get"] \
        + APT_SECURITY_OPTIONS + [
           "-o", "Acquire::http::Dl-Limit=20480",
           "-o", "Acquire::https::Dl-Limit=20480",
           "-o", "Acquire::Retries=2",
           "-o", "Acquire::http::Timeout=30",
           "-o", "Acquire::https::Timeout=30"]
    require_space_many([
        (m.p("/var/cache/apt/archives"), 2 * 1024 * MIB,
         "APT dependency download/install headroom"),
        (m.p("/usr"), 2 * 1024 * MIB,
         "APT dependency install headroom")])
    m.run(apt + ["update"], privileged=True, env=_apt_env())
    inst, remv, _conf = _apt_simulate(m, ["install"] + packages)
    if remv:
        raise ManagerError(
            "Dependency install would remove packages: "
            + ", ".join(sorted(remv)) + "; refusing", 3)
    if not inst:
        print("Build dependencies already installed.")
        return
    current = {pkg["name"]: pkg
               for pkg in apt_state_snapshot(m, sorted(inst))}
    changed = [name for name in inst
               if current[name]["state"] == "installed"]
    if changed:
        raise ManagerError(
            "Dependency install would upgrade/change installed "
            "packages: " + ", ".join(sorted(changed))
            + "; refusing (handle dependencies manually)", 3)
    scope = sorted(inst)
    require_space_many([
        (m.p("/var/cache/apt/archives"), 2 * 1024 * MIB,
         "APT dependency download/install headroom"),
        (m.p("/usr"), 2 * 1024 * MIB,
         "APT dependency install headroom")])
    backup = Backup(m, "dependencies")
    backup.snapshot_apt_state(scope)
    backup_id = backup.save()
    pre = Backup(m, "pre-rollback")
    pre.snapshot_apt_state(scope)
    pre_id = pre.save()
    pins = [f"{name}={inst[name]}" for name in scope]

    def perform():
        result = _apt_run(m, ["install", "--"] + pins)
        if result.returncode != 0:
            raise ManagerError(
                "apt dependency install failed: "
                + (result.stderr or "")[-500:], 4)
        for name in packages:
            if name in inst:
                m.run(["apt-mark", "manual", name], privileged=True,
                      check=False, capture=True, env=_apt_env())

    def verify():
        failures = []
        after = {pkg["name"]: pkg
                 for pkg in apt_state_snapshot(m, scope)}
        for name in scope:
            got = after[name]
            if got["state"] != "installed" \
                    or got["version"] != inst[name]:
                failures.append(
                    f"package {name} state={got['state']} "
                    f"version={got['version']}, want installed "
                    f"{inst[name]}")
            want_mark = "manual" if name in packages else "auto"
            if got["mark"] != want_mark:
                failures.append(
                    f"package {name} mark={got['mark']}, "
                    f"want {want_mark}")
        return failures

    _run_apt_transaction(m, backup_id, pre_id, perform, verify)
    print(m.t("backup_created", id=backup_id))
    m.log("dependencies", ",".join(packages))

def missing_packages(m, packages):
    if m.sandbox:
        return []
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

def _descendant_pids(root_pid):
    children = {}
    try:
        entries = list(Path("/proc").iterdir())
    except OSError:
        return [root_pid]
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            stat_text = (entry / "stat").read_text(
                encoding="utf-8", errors="replace")
            ppid = int(stat_text.rsplit(") ", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            continue
        children.setdefault(ppid, []).append(int(entry.name))
    found, stack = [], [root_pid]
    while stack:
        pid = stack.pop()
        found.append(pid)
        stack.extend(children.get(pid, []))
    return found


def _descendant_rss(root_pid):
    total = 0
    for pid in _descendant_pids(root_pid):
        try:
            for line in Path(f"/proc/{pid}/status").read_text(
                    encoding="utf-8", errors="replace").splitlines():
                if line.startswith("VmRSS:"):
                    total += int(line.split()[1]) * 1024
        except (OSError, IndexError, ValueError):
            continue
    return total


def _process_group_rss(pgid):
    total = 0
    proc = Path("/proc")
    for entry in proc.iterdir():
        if not entry.name.isdigit():
            continue
        try:
            stat_text = (entry / "stat").read_text()
            fields = stat_text[stat_text.rfind(")") + 2:].split()
            if int(fields[2]) != pgid:  # pgrp
                continue
            for line in (entry / "status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    total += int(line.split()[1]) * 1024
        except (OSError, ValueError, IndexError):
            continue
    return total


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


def build_scope_unit(m):
    tx = getattr(m, "_active_tx", None) or uuid.uuid4().hex
    return f"php-manager-build-{tx[:12]}.scope"


def stop_build_scopes(m, transaction_ids):
    """SEC-026: stop transaction-derived build scopes (cgroup kill
    reaches setsid/double-forked children too)."""
    if m.sandbox or not _which("systemctl"):
        return
    for tx in transaction_ids:
        if tx and re.fullmatch(r"[a-f0-9]{32}", tx):
            unit = f"php-manager-build-{tx[:12]}.scope"
            subprocess.run(["systemctl", "stop", unit],
                           capture_output=True, timeout=30)


def _scope_plan(m, budget, unit, timeout, work_dir):
    """Scope argv plus the exact cgroup values the build process
    must verify from inside its own scope before exec (SEC-026
    acceptance: root-hierarchy controllers are not proof that
    this scope's limits were applied by the kernel)."""
    memory_max = budget.get("memory_max") or BUILD_PEAK_BYTES
    expected = {
        "unit": unit,
        "memory_max": memory_max,
        "memory_high": int(memory_max * 0.8),
        "memory_swap_max": 0,
        "cpu_quota_percent": budget.get("cpu_quota_percent", 100),
        "tasks_max": budget.get("tasks_max", 256),
        "io_device": None,
        "io_bps": 64 * MIB,
    }
    props = [
        f"MemoryMax={memory_max}",
        f"MemoryHigh={int(memory_max * 0.8)}",
        "MemorySwapMax=0",
        f"CPUQuota={budget.get('cpu_quota_percent', 100)}%",
        "CPUWeight=10",
        f"TasksMax={budget.get('tasks_max', 256)}",
        "IOWeight=10",
        f"RuntimeMaxSec={timeout + 60}",
        "KillMode=control-group",
    ]
    # IO bandwidth cap only when the backing block device resolves
    # (overlay/tmpfs have no /dev/block node; IOWeight still set).
    if work_dir:
        try:
            dev = os.stat(work_dir).st_dev
            node = f"/dev/block/{os.major(dev)}:{os.minor(dev)}"
            if os.path.exists(node):
                props.append(f"IOReadBandwidthMax={node} 64M")
                props.append(f"IOWriteBandwidthMax={node} 64M")
                expected["io_device"] = \
                    f"{os.major(dev)}:{os.minor(dev)}"
        except OSError:
            pass
    argv = ["systemd-run", "--scope", "--collect", "--quiet",
            f"--unit={unit}"]
    for prop in props:
        argv += ["-p", prop]
    return argv + ["--"], expected


def _scope_argv(m, budget, unit, timeout, work_dir):
    return _scope_plan(m, budget, unit, timeout, work_dir)[0]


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
    return 3  # unreachable


def run_limited(m, argv, cwd=None, env=None, budget=None,
                work_dir=None, quota_bytes=None, quota_inodes=None,
                timeout=3600, label="build", capture=False):
    """SEC-026 low-resource runner: real cgroup limits (CPU, RAM,
    tasks, IO) via a systemd scope for the whole build tree,
    polling as a supplementary layer, pause under pressure, safe
    abort (scope stop = cgroup kill, then process-group kill).
    Running services are never touched to make room. If cgroup
    enforcement is unavailable the build is refused unless the
    operator explicitly passes --allow-unconfined-build."""
    argv = [str(a) for a in argv]
    if m.dry_run or m.sandbox:
        return m.run(argv, cwd=cwd, env=env, timeout=timeout,
                     capture=capture)
    budget = budget or resource_budget()
    if not budget.get("ok", True):
        raise ManagerError(budget["reason"], 3)
    memory_max = budget.get("memory_max") or BUILD_PEAK_BYTES
    reserve = budget.get("reserve") or SERVICE_RESERVE_MIN
    enforcement = cgroup_enforcement(m)
    unit = None
    prefix = []
    if enforcement["enforced"]:
        unit = build_scope_unit(m)
        prefix, expected = _scope_plan(m, budget, unit, timeout,
                                       work_dir)
        # Decisive check happens inside the scope, before exec.
        argv = [sys.executable, os.path.abspath(__file__),
                "_verify-scope", json.dumps(expected), "--"] + argv
        print(f"[low-resource] {label}: cgroup scope {unit} "
              f"MemoryMax={memory_max // MIB}MiB "
              f"CPUQuota={budget.get('cpu_quota_percent', 100)}% "
              f"TasksMax={budget.get('tasks_max', 256)} IOWeight=10")
    elif getattr(m, "allow_unconfined_build", False):
        print(f"Warning (SEC-026): cgroup limits NOT enforced "
              f"({enforcement['reason']}); operator passed "
              "--allow-unconfined-build, polling-only protection "
              f"for {label}.")
    else:
        raise ManagerError(
            f"Refusing to build without enforced cgroup limits "
            f"(SEC-026): {enforcement['reason']}. Fix cgroup "
            "delegation/systemd, or explicitly pass "
            "--allow-unconfined-build to accept polling-only "
            "protection.", 3)
    if _which("nice"):
        prefix += ["nice", "-n", "10"]
    if _which("ionice"):
        prefix += ["ionice", "-c", "3"]
    out_file = None
    stdout_target = None
    if capture:
        fd, out_name = tempfile.mkstemp(
            prefix="php-manager-capture-", dir=str(work_dir or cwd
                                                  or "/tmp"))
        out_file = os.fdopen(fd, "wb")
        stdout_target = out_file
    proc = subprocess.Popen(
        prefix + argv, cwd=cwd, env=env, start_new_session=True,
        stdout=stdout_target,
        stderr=subprocess.STDOUT if capture else None)
    pgid = proc.pid
    started = time.time()
    peak_rss = 0
    paused_since = None
    last_disk_check = 0.0
    try:
        while True:
            rc = proc.poll()
            if rc is not None:
                break
            if time.time() - started > timeout:
                raise ManagerError(
                    f"{label} timed out after {timeout}s; aborting "
                    "build process group", 4)
            rss = _descendant_rss(proc.pid)
            peak_rss = max(peak_rss, rss)
            res = detect_resources()
            available = res.get("effective_available") or 0
            pressure = available < reserve // 2 or rss > memory_max
            hard = rss > int(memory_max * 1.25)
            if work_dir and time.time() - last_disk_check > 5:
                last_disk_check = time.time()
                size, inodes = _tree_size_inodes(work_dir)
                if quota_bytes and size > quota_bytes:
                    raise ManagerError(
                        f"{label} exceeded disk quota "
                        f"{quota_bytes // MIB} MiB; aborting safely",
                        4)
                if quota_inodes and inodes > quota_inodes:
                    raise ManagerError(
                        f"{label} exceeded inode quota "
                        f"{quota_inodes}; aborting safely", 4)
                disk = disk_budget(work_dir, 0)
                if disk["free"] < 128 * MIB:
                    raise ManagerError(
                        f"disk nearly full on {disk['probe']} "
                        f"({disk['free'] // MIB} MiB free); aborting "
                        f"{label} to protect running services", 4)
            if hard:
                raise ManagerError(
                    f"{label} RSS {rss // MIB} MiB exceeded hard "
                    f"limit {int(memory_max * 1.25) // MIB} MiB; "
                    "aborting safely", 4)
            if pressure and paused_since is None:
                # Build tree may be in its own session (supervisor
                # start_new_session): stop descendants, not only
                # the manager's process group.
                for pid in _descendant_pids(proc.pid):
                    try:
                        os.kill(pid, signal.SIGSTOP)
                    except OSError:
                        pass
                paused_since = time.time()
                print(f"[low-resource] paused {label}: RSS "
                      f"{rss // MIB} MiB, available "
                      f"{available // MIB} MiB")
            elif not pressure and paused_since is not None:
                for pid in _descendant_pids(proc.pid):
                    try:
                        os.kill(pid, signal.SIGCONT)
                    except OSError:
                        pass
                print(f"[low-resource] resumed {label}")
                paused_since = None
            elif paused_since is not None and \
                    time.time() - paused_since > 300:
                raise ManagerError(
                    f"{label} paused 300s under memory pressure "
                    "without recovery; aborting safely", 4)
            time.sleep(1)
    except BaseException:
        if paused_since is not None:
            try:
                os.killpg(pgid, signal.SIGCONT)
            except OSError:
                pass
        # Scope stop first: cgroup kill reaches children that
        # escaped the process group via setsid/double-fork.
        if unit:
            subprocess.run(["systemctl", "stop", unit],
                           capture_output=True, timeout=30)
        try:
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass
            proc.wait(timeout=10)
        raise
    finally:
        if out_file is not None:
            out_file.close()
    output = ""
    if capture:
        # Tail-read via fd: never load a multi-GB build log
        # into RAM, never follow a swapped symlink name.
        try:
            fd = os.open(out_name, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                size = os.fstat(fd).st_size
                os.lseek(fd, max(0, size - 1024 * 1024),
                         os.SEEK_SET)
                output = os.read(fd, 1024 * 1024).decode(
                    "utf-8", errors="replace")
            finally:
                os.close(fd)
        except OSError:
            output = ""
        Path(out_name).unlink(missing_ok=True)
    m._last_build_stats = {
        "label": label, "peak_rss": peak_rss,
        "seconds": round(time.time() - started, 1),
        "cgroup_enforced": enforcement["enforced"], "unit": unit}
    print(f"[low-resource] {label} done: peak RSS "
          f"{peak_rss // MIB} MiB, "
          f"{m._last_build_stats['seconds']}s")
    if rc != 0:
        raise ManagerError(
            f"Command failed ({rc}): {' '.join(argv)}"
            + (f"\n{output[-500:]}" if output else ""), 4)
    return subprocess.CompletedProcess(argv, rc, output, "")


# SEC-029: build isolation bootstrap. Runs as root inside
# unshare --mount --net --pid --fork --kill-child, assembles an
# allowlist rootfs (ro /usr + managed prefix, rw work dir, minimal
# /etc, fresh /dev+/proc+/tmp), pivot_roots, drops to the build
# user with no_new_privs, execs the command. No network, no
# /home, /var/www, /etc/nginx, backups or operator data visible.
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


# SEC-026: supervisor between scope and isolation. If the manager
# process is SIGKILLed, systemd-run/unshare would otherwise keep
# the build tree alive as an orphan; the supervisor polls the
# manager pid+starttime and kills the build group when it dies.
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
             sys.executable, "-c", ISOLATION_BOOTSTRAP,
             json.dumps(spec), "--"] + argv, rootfs)


def _build_env(work):
    return {"PATH": SYSTEM_PATH,
            "HOME": str(work), "TMPDIR": str(work),
            "LANG": "C.UTF-8",
            "DEBIAN_FRONTEND": "noninteractive"}


def build_user():
    if os.geteuid() != 0:
        return os.environ.get("USER") or str(os.getuid()), False
    sudo_user = os.environ.get("SUDO_USER")
    sudo_uid = os.environ.get("SUDO_UID", "")
    if sudo_user and sudo_user != "root" and sudo_uid.isdigit():
        try:
            entry = pwd.getpwnam(sudo_user)
            # Require SUDO_UID to match: a spoofed SUDO_USER
            # alone (wrapper/cron env) must not pick the
            # build identity.
            if entry.pw_uid >= 1000 and \
                    entry.pw_uid == int(sudo_uid):
                return sudo_user, True
        except Exception:
            pass
    return "nobody", True


def run_as_build_user(m, cmd, cwd, env, budget=None, work_dir=None,
                      quota_bytes=None, quota_inodes=None,
                      label="build", capture=False, ro_paths=()):
    """Every third-party build step (extract/configure/make/test/
    stage, PHP and PECL) runs isolated: no network, allowlist
    filesystem, build uid, no_new_privs (SEC-029), under the
    cgroup scope + polling of run_limited (SEC-026)."""
    argv = [str(c) for c in cmd]
    work = work_dir or cwd
    if m.sandbox or m.dry_run:
        return run_limited(m, argv, cwd=cwd, env=env, budget=budget,
                           work_dir=work, quota_bytes=quota_bytes,
                           quota_inodes=quota_inodes, label=label,
                           capture=capture)
    if os.geteuid() != 0:
        raise ManagerError(
            "Refusing unisolated build (SEC-029): build isolation "
            "needs root to create namespaces, then drops to the "
            "build user.", 3)
    rootfs = create_rootfs_dir()
    wrapped, rootfs = isolated_argv(m, argv, cwd, work, ro_paths,
                                    rootfs=rootfs)
    wrapped = [sys.executable, "-c", BUILD_SUPERVISOR,
               str(os.getpid()), _proc_starttime(os.getpid()),
               "--"] + wrapped
    try:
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


def normalize_stage_modes(stage):
    """Build umask can leave prefix dirs 0700/0770; FPM pool and
    worker users must traverse the prefix. Directories become
    0755, fd-relative so a planted symlink dir is never chmodded
    through (SEC-015)."""
    def walk(dir_fd):
        os.fchmod(dir_fd, 0o755)
        for name in os.listdir(dir_fd):
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW,
                                dir_fd=dir_fd)
                try:
                    walk(child)
                finally:
                    os.close(child)
    fd = os.open(stage, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        walk(fd)
    finally:
        os.close(fd)

FPM_CHILD_BYTES = 64 * MIB
# Measured 2026-12-22 on the isolated host: an idle FPM worker
# sits at ~15-17 MiB RSS and a 50 MiB PHP allocation raised it
# to ~65 MiB, i.e. RSS ~= memory in use + ~15 MiB. A worker may
# legitimately grow to its memory_limit (PHP default 128M), so
# budgeting a flat 64 MiB per child undercounts by >2x.
FPM_CHILD_OVERHEAD = 16 * MIB
PHP_DEFAULT_MEMORY_LIMIT = 128 * MIB


def parse_php_size(value):
    """PHP shorthand size to bytes; -1 stays -1 (unlimited),
    unparseable returns None."""
    if value is None:
        return None
    match = re.fullmatch(r"(-?[0-9]{1,12})([KMGkmg]?)",
                         str(value).strip())
    if not match:
        return None
    number = int(match.group(1))
    if number < 0:
        return -1
    factor = {"": 1, "K": 1024, "M": MIB, "G": 1024 * MIB}[
        match.group(2).upper()]
    return number * factor


def configured_memory_limit_bytes(m, version):
    """memory_limit configured for a version (php.ini then
    conf.d, last wins), PHP's 128M default when unset, or -1
    when configured unlimited. SEC-027 budgets real config."""
    if re.fullmatch(r"\d+\.\d+\.\d+", version or ""):
        files = [m.prefix(version) / "etc" / "php.ini"]
        conf_d = m.prefix(version) / "etc" / "conf.d"
    elif version:
        files = [m.p(f"/etc/php/{version}/fpm/php.ini")]
        conf_d = m.p(f"/etc/php/{version}/fpm/conf.d")
    else:
        return PHP_DEFAULT_MEMORY_LIMIT
    if conf_d.is_dir():
        files += sorted(conf_d.glob("*.ini"))
    result = None
    for ini in files:
        try:
            text = read_capped(ini, 16 * MIB)
        except OSError:
            continue
        for value in re.findall(
                r"^\s*memory_limit\s*=\s*([^\s;#]+)",
                text, re.M):
            parsed = parse_php_size(value.strip("\"'"))
            # Last assignment wins even when unparseable
            # (${VAR} expansion, 1.5G): fail closed, never
            # keep an earlier smaller value.
            result = parsed if parsed is not None else -1
    return PHP_DEFAULT_MEMORY_LIMIT if result is None else result


def pool_child_bytes(m, entry):
    """Worst-case RSS of one worker of this pool, or None when
    unbounded (memory_limit=-1: RAM use unknown, fail closed)."""
    if entry.get("memory_limit") == "unparseable":
        return None
    limit = parse_php_size(entry.get("memory_limit"))
    if limit is None:
        limit = configured_memory_limit_bytes(
            m, entry.get("version"))
    if limit < 0:
        return None
    return max(FPM_CHILD_BYTES, limit + FPM_CHILD_OVERHEAD)



def configured_opcache_mb(m, version):
    """Actual OPcache SHM configured for a version (php.ini then
    conf.d in scan order, last wins, plus interned strings),
    or None when OPcache is not configured at all."""
    if re.fullmatch(r"\d+\.\d+\.\d+", version or ""):
        files = [m.prefix(version) / "etc" / "php.ini"]
        conf_d = m.prefix(version) / "etc" / "conf.d"
    elif version:
        files = [m.p(f"/etc/php/{version}/fpm/php.ini")]
        conf_d = m.p(f"/etc/php/{version}/fpm/conf.d")
    else:
        return None
    if conf_d.is_dir():
        files += sorted(conf_d.glob("*.ini"))
    consumption = None
    interned = None
    for ini in files:
        try:
            text = read_capped(ini, 16 * MIB)
        except OSError:
            continue
        for value in re.findall(
                r"(?m)^\s*opcache\.memory_consumption\s*=\s*(\d+)",
                text):
            consumption = int(value)
        for value in re.findall(
                r"(?m)^\s*opcache\.interned_strings_buffer\s*="
                r"\s*(\d+)", text):
            interned = int(value)
    if consumption is None:
        return None
    return consumption + (interned if interned is not None else 8)


def fpm_ram_budget(m, resources=None):
    """SEC-027 aggregate budget: ALL versions/pools (old + new +
    migration copies), actual configured OPcache per master, half
    of effective RAM reserved for OS/Nginx/database/services.
    No floors: insufficient budget yields 0, and gates refuse."""
    res = resources or (detect_resources() if not m.sandbox else {
        "effective_total": 8192 * MIB,
        "effective_available": 8192 * MIB})
    total = res.get("effective_total") or 2048 * MIB
    budget = total // 2
    pools = m.parse_pools()
    versions = {entry["version"] for entry in pools if entry["version"]}
    unknown = [entry["file"] for entry in pools
               if entry.get("unknown")
               or entry.get("max_children") is None]
    existing_children = sum(entry.get("max_children") or 0
                            for entry in pools)
    # Per-pool worst-case worker RSS from configured
    # memory_limit; unbounded pools make RAM use unknown.
    child_sizes = []
    committed_children = 0
    for entry in pools:
        size = pool_child_bytes(m, entry)
        if size is None:
            if entry["file"] not in unknown:
                unknown.append(entry["file"])
            size = PHP_DEFAULT_MEMORY_LIMIT + FPM_CHILD_OVERHEAD
        child_sizes.append(size)
        committed_children += (entry.get("max_children") or 0) * size
    # Size assumed for added/migrated workers: never below the
    # largest existing pool's worker or a default-limit worker.
    child_bytes = max(
        [PHP_DEFAULT_MEMORY_LIMIT + FPM_CHILD_OVERHEAD]
        + child_sizes)
    masters = max(1, len(versions))
    # Share for a NEW master; existing masters count at their
    # configured value (never assumed to shrink).
    opcache_mb = min(256, (budget // masters // 4) // MIB)
    configured = {}
    for version in versions:
        value = configured_opcache_mb(m, version)
        configured[version] = value if value is not None \
            else int(opcache_mb)
    committed = committed_children \
        + sum(configured.values()) * MIB
    remaining = max(0, budget - committed)
    return {"total": total, "budget": budget, "pools": len(pools),
            "versions": masters, "version_set": versions,
            "existing_children": existing_children,
            "opcache_mb": int(opcache_mb),
            "configured_opcache": configured,
            "unknown_pools": unknown,
            "available": res.get("effective_available"),
            "committed": committed, "remaining": remaining,
            "child_bytes": child_bytes,
            "new_pool_max_children": min(
                50, max(0, remaining - int(opcache_mb) * MIB)
                // child_bytes)}


def fpm_budget_gate(m, add_children=0, add_masters=0,
                    add_opcache_mb=0, what="FPM change",
                    resources=None):
    """SEC-027: refuse to grant workers/OPcache beyond budget.
    Dual gate: aggregate ceiling (total/2, old+new+migration
    counted) and real available RAM after a service reserve.
    Existing production config is never reduced by this gate."""
    info = fpm_ram_budget(m, resources=resources)
    if add_children <= 0 and add_masters <= 0 and add_opcache_mb <= 0:
        return info
    if info["unknown_pools"]:
        raise ManagerError(
            f"Refusing {what} (SEC-027): pool config unreadable or "
            "missing pm.max_children, RAM use unknown: "
            + ", ".join(info["unknown_pools"]), 3)
    delta = add_children * info["child_bytes"] \
        + (add_masters * info["opcache_mb"]
           + add_opcache_mb) * MIB
    if info["committed"] + delta > info["budget"]:
        raise ManagerError(
            f"Refusing {what} (SEC-027): FPM RAM budget exceeded. "
            f"Committed {info['committed'] // MIB} MiB "
            f"({info['existing_children']} workers across "
            f"{info['versions']} version(s) + configured OPcache), "
            f"adding {delta // MIB} MiB, budget "
            f"{info['budget'] // MIB} MiB of "
            f"{info['total'] // MIB} MiB total (half reserved for "
            "OS/Nginx/database). Retire/disable the old version or "
            "reduce pools first; existing config was not changed.",
            3)
    available = info.get("available")
    if available is not None and not m.sandbox:
        reserve = max(384 * MIB, info["total"] // 4)
        if delta > available - reserve:
            raise ManagerError(
                f"Refusing {what} (SEC-027): only "
                f"{available // MIB} MiB RAM available with "
                f"running services, {reserve // MIB} MiB must stay "
                f"reserved, adding {delta // MIB} MiB of FPM "
                "workers/OPcache would overcommit. Existing "
                "config was not changed.", 3)
    return info


def tune_ini_content(m, version, opcache_so=None, opcache_mb=None):
    if opcache_mb is None:
        opcache_mb = fpm_ram_budget(m)["opcache_mb"]
    lines = [
        "; Managed by php-manager. Edit via: php-manager tune",
        "expose_php=Off", "display_errors=Off",
        "display_startup_errors=Off", "log_errors=On",
        "allow_url_include=Off", "cgi.fix_pathinfo=0",
        "session.use_strict_mode=1", "session.cookie_httponly=1",
        "session.cookie_samesite=Lax",
        "opcache.enable=1", "opcache.enable_cli=0",
        f"opcache.memory_consumption={opcache_mb}",
        f"opcache.interned_strings_buffer={max(4, opcache_mb // 8)}",
        "opcache.max_accelerated_files=50000",
        "opcache.validate_timestamps=1", "opcache.revalidate_freq=2",
        "realpath_cache_size=4M", "realpath_cache_ttl=600",
    ]
    if opcache_so:
        lines.insert(1, f"zend_extension={opcache_so}")
    return "\n".join(lines) + "\n", opcache_mb


def nginx_worker_identity(m):
    """Socket owner must be connectable by nginx workers; root
    probes cannot see a permission mismatch. Derive from the
    nginx.conf `user` directive, default www-data."""
    try:
        text = m.p("/etc/nginx/nginx.conf").read_text(
            encoding="utf-8", errors="replace")
    except OSError:
        return "www-data", "www-data"
    match = re.search(r"(?m)^\s*user\s+(\S+)(?:\s+(\S+))?\s*;",
                      strip_nginx_comments(text))
    if match:
        return match.group(1), match.group(2) or match.group(1)
    return "www-data", "www-data"


def pool_runtime_dir(m, version, pool, kind):
    """Session/upload-temp dir OUTSIDE the FPM unit PrivateTmp:
    sessions must survive FPM restart and be visible to CLI/
    worker processes, like /var/lib/php/sessions on Ubuntu."""
    return m.p(f"/var/lib/php-manager-runtime/{kind}/"
               f"{version}-{pool}")


def ensure_pool_runtime_dirs(m, version):
    """Create per-pool session/tmp dirs owned by the pool user.
    Creation only; never deleted by rollback (session data)."""
    if m.dry_run:
        return
    for pool in m.parse_pools():
        if pool.get("version") != version or pool.get("unknown") \
                or not pool.get("user") or not pool.get("group") \
                or not POOL_RE.fullmatch(pool["name"]):
            continue
        for kind in ("sessions", "tmp"):
            path = pool_runtime_dir(m, version, pool["name"], kind)
            # Parents must be traversable by pool workers:
            # 0711 root:root (x only, no listing). The state
            # dir /var/lib/php-manager stays 0700.
            for parent in (path.parent.parent, path.parent):
                if parent.is_symlink():
                    raise ManagerError(
                        f"Refusing symlinked runtime parent: "
                        f"{parent}", 4)
                parent.mkdir(parents=True, exist_ok=True)
                chmod_dir_no_follow(parent, 0o711)
            if path.is_symlink():
                raise ManagerError(
                    f"Refusing symlinked pool {kind} dir: {path}", 4)
            path.mkdir(parents=True, exist_ok=True)
            chmod_dir_no_follow(path, 0o700)
            if not m.sandbox:
                try:
                    uid = int(pool["user"]) if str(
                        pool["user"]).isdigit() else \
                        pwd.getpwnam(pool["user"]).pw_uid
                    gid = int(pool["group"]) if str(
                        pool["group"]).isdigit() else \
                        grp.getgrnam(pool["group"]).gr_gid
                    os.chown(path, uid, gid)
                except (KeyError, OSError) as exc:
                    raise ManagerError(
                        f"Cannot chown pool {kind} dir {path} to "
                        f"{pool['user']}:{pool['group']}: {exc}", 4)


def pool_content(m, version, name="www", user="www-data", group="www-data",
                 max_children=None):
    if max_children is None:
        max_children = fpm_ram_budget(m)["new_pool_max_children"]
        if max_children < 1:
            raise ManagerError(
                "Refusing new FPM pool (SEC-027): RAM budget "
                "cannot fit even one worker; retire/disable an "
                "old version or reduce pools first.", 3)
    socket = m.socket_path(version, name)
    nginx_user, nginx_group = nginx_worker_identity(m)
    return f"""[{name}]
user = {user}
group = {group}
listen = {socket}
listen.owner = {nginx_user}
listen.group = {nginx_group}
listen.mode = 0660
pm = ondemand
pm.max_children = {max_children}
pm.process_idle_timeout = 10s
pm.max_requests = 500
clear_env = yes
security.limit_extensions = .php
request_slowlog_timeout = 5s
slowlog = /var/log/php-src-{version}-{name}-slow.log
catch_workers_output = yes
listen.backlog = 511
php_admin_value[session.save_path] = {pool_runtime_dir(m, version, name, "sessions")}
php_admin_value[upload_tmp_dir] = {pool_runtime_dir(m, version, name, "tmp")}
"""


def fpm_config_content(m, version):
    prefix = m.prefix(version)
    return f"""[global]
pid = /run/php-src-{version}/fpm.pid
error_log = /var/log/php-src-{version}-fpm.log
daemonize = no
include = {prefix}/etc/pool.d/*.conf
"""


def unit_content(m, version):
    prefix = m.prefix(version)
    return f"""[Unit]
Description=PHP {version} FPM (php-manager)
After=network.target
Before=nginx.service

[Service]
Type=simple
RuntimeDirectory=php-src-{version}
RuntimeDirectoryMode=0755
ExecStart={prefix}/sbin/php-fpm --nodaemonize --fpm-config {prefix}/etc/php-fpm.conf
ExecReload=/bin/kill -USR2 $MAINPID
# SIGQUIT is php-fpm graceful stop; SIGTERM cuts in-flight
# requests immediately.
KillSignal=SIGQUIT
TimeoutStopSec=30
Restart=on-failure
RestartSec=2
PrivateTmp=true
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"""


def setup_fpm(m, version, backup=None, pools_from=None, start=True):
    """Create per-version FPM config, pools and systemd unit; start it."""
    m.preflight_mutating(need_systemd=True)
    row = m.find_installed(version)
    if not row or row["kind"] != "managed":
        raise ManagerError(m.t("err_not_installed", version=version), 3)
    prefix = m.prefix(version)
    own_backup = backup is None
    if own_backup:
        backup = Backup(m, "setup-fpm")
    pool_dir = prefix / "etc" / "pool.d"
    unit_path = m.p(f"/etc/systemd/system/{m.unit_name(version)}")
    for path in (prefix / "etc" / "php-fpm.conf", pool_dir, unit_path):
        backup.snapshot(path)
    backup.snapshot_service(m.unit_name(version))
    backup.save()  # manifest persisted before mutation (kill safety)
    if m.dry_run:
        print(m.t("dry_run"))
        print(f"  FPM {version}: unit {m.unit_name(version)}, "
              f"socket {m.socket_path(version)}")
        return backup
    # SEC-027 gate before writing: migration copies and a new
    # master/OPcache count against the aggregate budget with the
    # old version still running. Pools already present in the
    # target are already committed, delta 0.
    budget_info = fpm_ram_budget(m)
    add_children = 0
    unit_state = m.service_state(m.unit_name(version))
    starting_stopped = not m.sandbox and not unit_state["active"]
    if pools_from:
        old_row = m.find_installed(pools_from)
        if old_row:
            source_dir = (m.prefix(pools_from) / "etc" / "pool.d"
                          if old_row["kind"] == "managed" else
                          m.p(f"/etc/php/{branch_of(pools_from)}"
                              "/fpm/pool.d"))
            if source_dir.is_dir():
                for conf in sorted(source_dir.glob("*.conf")):
                    if (pool_dir / conf.name).exists():
                        continue
                    try:
                        text = conf.read_text(
                            encoding="utf-8", errors="replace")
                    except OSError:
                        raise ManagerError(
                            "Refusing pool migration (SEC-027): "
                            f"unreadable source pool {conf}", 3)
                    matches = re.findall(
                        r"(?m)^\s*pm\.max_children\s*=\s*(\d+)",
                        text)
                    sections = [name for name in re.findall(
                        r"(?m)^\s*\[([^\]]+)\]\s*$", text)
                        if name != "global"]
                    if not matches or len(matches) < len(sections):
                        raise ManagerError(
                            "Refusing pool migration (SEC-027): "
                            f"{conf} has a pool without "
                            "pm.max_children, RAM use unknown", 3)
                    add_children += sum(int(v) for v in matches)
    elif not (pool_dir / "www.conf").exists():
        add_children = max(1, budget_info["new_pool_max_children"])
    add_masters = 0 if version in budget_info["version_set"] else 1
    if starting_stopped and not pools_from:
        # Starting a stopped master commits its existing pools +
        # OPcache now; delta-0 must not bypass the budget gate.
        existing = [pool for pool in m.parse_pools()
                    if pool.get("version") == version]
        if existing:
            add_children = max(add_children, sum(
                pool["max_children"] or 0 for pool in existing))
            add_masters = max(add_masters, 1)
    fpm_budget_gate(m, add_children=add_children,
                    add_masters=add_masters,
                    what=f"FPM setup for PHP {version}")
    if pool_dir.is_symlink():
        raise ManagerError(f"Refusing symlinked pool dir: {pool_dir}", 4)
    pool_dir.mkdir(parents=True, exist_ok=True)
    if not m.sandbox:
        chmod_dir_no_follow(pool_dir, 0o755)  # SEC-019 trusted tree
    marker_path = prefix / ".php-manager.json"
    try:
        meta = json_loads_safe(read_capped(marker_path, 1024 * 1024))
    except (OSError, ValueError):
        meta = {}
    if not meta.get("binary_hashes"):
        meta["binary_hashes"] = {
            rel: file_digest(prefix / rel)
            for rel in ("bin/php", "sbin/php-fpm", "bin/phpize",
                        "bin/php-config")
            if (prefix / rel).is_file()
            and not (prefix / rel).is_symlink()}
        m.write_system_file(
            marker_path, json.dumps(meta, indent=2) + "\n", 0o644)
    copied = []
    if pools_from:
        old = m.find_installed(pools_from)
        if not old:
            raise ManagerError(
                m.t("err_not_installed", version=pools_from), 3)
        if old:
            if old["kind"] == "managed":
                source_dir = m.prefix(pools_from) / "etc" / "pool.d"
            else:
                source_dir = m.p(f"/etc/php/{branch_of(pools_from)}/fpm/pool.d")
            if source_dir.is_dir():
                for conf in sorted(source_dir.glob("*.conf")):
                    if (pool_dir / conf.name).exists():
                        # Never overwrite a target pool that may
                        # already serve sites / be admin-tuned.
                        for existing_name in re.findall(
                                r"(?m)^\s*\[([^\]]+)\]\s*$",
                                (pool_dir / conf.name).read_text(
                                    encoding="utf-8",
                                    errors="replace")):
                            if existing_name != "global":
                                copied.append(existing_name)
                        continue
                    text = conf.read_text(encoding="utf-8", errors="replace")
                    names = [n for n in re.findall(
                        r"(?m)^\s*\[([^\]]+)\]\s*$", text)
                        if n != "global"]
                    if not names or not all(
                            POOL_RE.fullmatch(n) for n in names) \
                            or not POOL_RE.fullmatch(conf.stem):
                        continue
                    if re.search(r"^\s*user\s*=\s*root\s*$", text,
                                 re.M):
                        raise ManagerError(
                            f"Refusing FPM pool running as root: {conf}", 4)
                    # Per-section socket: multi-pool files must not
                    # collapse every pool onto one listen socket.
                    # Identity/env/access settings are preserved
                    # verbatim; only listen/slowlog move.
                    parts = re.split(
                        r"(?m)^(\s*\[[^\]]+\]\s*)$", text)
                    rebuilt = [parts[0]]
                    for index in range(1, len(parts) - 1, 2):
                        header, body = parts[index], parts[index + 1]
                        section = re.search(
                            r"\[([^\]]+)\]", header).group(1)
                        if section != "global":
                            body = re.sub(
                                r"(?m)^\s*listen\s*=.*$",
                                f"listen = "
                                f"{m.socket_path(version, section)}",
                                body)
                            body = re.sub(
                                r"(?m)^\s*slowlog\s*=.*$",
                                f"slowlog = /var/log/php-src-"
                                f"{version}-{section}-slow.log", body)
                            if not re.search(
                                    r"(?m)^\s*security\."
                                    r"limit_extensions\s*=", body):
                                body += ("\nsecurity."
                                         "limit_extensions = .php\n")
                            if not re.search(r"(?m)^\s*clear_env\s*=",
                                             body):
                                body += "clear_env = yes\n"
                            if "session.save_path" not in body:
                                body += (
                                    "php_admin_value"
                                    "[session.save_path] = "
                                    f"{pool_runtime_dir(m, version, section, 'sessions')}\n"
                                    "php_admin_value"
                                    "[upload_tmp_dir] = "
                                    f"{pool_runtime_dir(m, version, section, 'tmp')}\n")
                        rebuilt += [header, body]
                    text = "".join(rebuilt)
                    mode = min(conf.stat().st_mode & 0o777, 0o640)
                    m.write_system_file(pool_dir / conf.name, text, mode)
                    copied.extend(names)
    config_changed = bool(copied)
    def write_if_changed(path, content, mode=0o644):
        try:
            if path.read_text(encoding="utf-8",
                              errors="replace") == content:
                return False
        except OSError:
            pass
        m.write_system_file(path, content, mode)
        return True
    # Migrate pre-fix session/tmp paths out of the 0700 state
    # dir in existing pool files (workers could not traverse).
    for conf in sorted(pool_dir.glob("*.conf")):
        try:
            text = read_capped(conf, 16 * MIB)
        except OSError:
            continue
        fixed = text.replace("/var/lib/php-manager/sessions/",
                             "/var/lib/php-manager-runtime/sessions/")
        fixed = fixed.replace("/var/lib/php-manager/tmp/",
                              "/var/lib/php-manager-runtime/tmp/")
        if fixed != text:
            config_changed = write_if_changed(
                conf, fixed,
                min(conf.stat().st_mode & 0o777, 0o640)) \
                or config_changed
    if "www" not in copied and not (pool_dir / "www.conf").exists():
        config_changed = write_if_changed(
            pool_dir / "www.conf", pool_content(m, version)) \
            or config_changed
    config_changed = write_if_changed(
        prefix / "etc" / "php-fpm.conf",
        fpm_config_content(m, version)) or config_changed
    unit_changed = write_if_changed(
        unit_path, unit_content(m, version))
    ensure_pool_runtime_dirs(m, version)
    # Log rotation + log files with restricted mode (slowlog
    # backtraces must not be world-readable or grow unbounded).
    logrotate_path = m.p(f"/etc/logrotate.d/php-src-{version}")
    config_changed = write_if_changed(
        logrotate_path,
        f"/var/log/php-src-{version}-fpm.log "
        f"/var/log/php-src-{version}-*-slow.log {{\n"
        "    daily\n    rotate 14\n    compress\n"
        "    missingok\n    notifempty\n    copytruncate\n"
        "    create 0640 root adm\n}\n") or config_changed
    if not m.sandbox:
        for pool in m.parse_pools():
            if pool.get("version") != version or \
                    not POOL_RE.fullmatch(pool["name"]):
                continue
            for log_name in (
                    f"php-src-{version}-fpm.log",
                    f"php-src-{version}-{pool['name']}-slow.log"):
                log_path = m.p(f"/var/log/{log_name}")
                if log_path.is_symlink():
                    raise ManagerError(
                        f"Refusing symlinked FPM log: {log_path}", 4)
                if not log_path.exists():
                    try:
                        fd = os.open(
                            log_path,
                            os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                            0o640)
                        os.close(fd)
                    except FileExistsError:
                        pass
                try:
                    os.chmod(log_path, 0o640)
                    os.chown(log_path, 0,
                             grp.getgrnam("adm").gr_gid)
                except (KeyError, OSError):
                    pass
    # Runtime + log locations for the config test and the service.
    run_dir = m.p(f"/run/php-src-{version}")
    if run_dir.is_symlink():
        raise ManagerError(f"Refusing symlinked FPM run dir: {run_dir}", 4)
    run_dir.mkdir(parents=True, exist_ok=True)
    chmod_dir_no_follow(run_dir, 0o755)
    fpm_binary = prefix / "sbin" / "php-fpm"
    if fpm_binary.exists() and not m.sandbox:
        m.run([str(fpm_binary), "-tt", "--fpm-config",
               str(prefix / "etc" / "php-fpm.conf")], capture=True)
    if start and not m.sandbox:
        result = m.run(["systemctl", "daemon-reload"], privileged=True,
                       check=False, capture=True)
        if result.returncode != 0:
            raise ManagerError("systemctl daemon-reload failed", 4)
        result = m.service("enable", m.unit_name(version))
        if result.returncode != 0:
            raise ManagerError(
                f"systemctl enable {m.unit_name(version)} failed", 4)
        active = bool(m.service_state(m.unit_name(version))["active"])
        # Idempotent setup on a serving FPM must not hard-restart
        # it: reload only when config changed, restart only when
        # the unit itself changed or the master is down.
        if unit_changed or not active:
            action = "restart" if active else "start"
        elif config_changed:
            action = "reload"
        else:
            action = None
        if action:
            result = m.service(action, m.unit_name(version))
            if result.returncode != 0 and action == "reload":
                result = m.service("restart", m.unit_name(version))
            if result.returncode != 0:
                raise ManagerError(
                    f"systemctl {action} {m.unit_name(version)} "
                    "failed", 4)
        state = m.service_state(m.unit_name(version))
        if not state["active"] or state["unit_file_state"] != "enabled":
            raise ManagerError(
                f"FPM unit not enabled/active after setup: {state}", 4)
        failures = verify_fpm_sockets(m, m.unit_name(version))
        if failures:
            raise ManagerError("; ".join(failures), 4)
    if own_backup:
        backup_id = backup.save()
        print(m.t("backup_created", id=backup_id))
    print(m.t("info_fpm_ready", version=version,
              unit=m.unit_name(version), socket=m.socket_path(version)))
    m.log("setup-fpm", version)
    return backup


def restart_fpm(m, version):
    """Graceful FPM reload when running; verify unit + sockets.
    Any failure raises (SEC-017) instead of reporting success."""
    unit = m.unit_name(version)
    if m.sandbox or m.dry_run:
        m.service("restart", unit)
        return
    if not m.systemd_running():
        raise ManagerError(
            "systemd is not running; cannot restart/verify FPM", 4)
    if not m.service_state(unit)["active"]:
        print(f"{unit} is not active; leaving it stopped "
              "(config change applies on next start)")
        return
    action = "reload"
    result = m.service(action, unit)
    if result.returncode != 0 and action == "reload":
        # Never turn a failed reload into downtime when the new
        # config itself is invalid: the old master is still
        # serving. Config-test first; only a wedged master with
        # valid config gets the hard restart.
        row = m.find_installed(version)
        if row and row["kind"] == "managed":
            conf = m.prefix(version) / "etc" / "php-fpm.conf"
            fpm = m.prefix(version) / "sbin" / "php-fpm"
        else:
            conf = m.p(f"/etc/php/{branch_of(version)}/fpm/"
                       "php-fpm.conf")
            fpm = Path(f"/usr/sbin/php-fpm{branch_of(version)}")
        test = m.run([str(fpm), "-tt", "--fpm-config", str(conf)],
                     check=False, capture=True, timeout=30) \
            if Path(fpm).exists() else None
        if test is not None and test.returncode != 0:
            raise ManagerError(
                f"FPM reload failed and config test fails; old "
                f"master left serving, NOT hard-restarting: "
                f"{(test.stderr or '')[-500:]}", 4)
        result = m.service("restart", unit)
        if result.returncode != 0:
            raise ManagerError(f"FPM {action}/restart failed: {unit}", 4)
    if not m.service_state(unit)["active"]:
        raise ManagerError(f"FPM unit not active after {action}: {unit}", 4)
    failures = verify_fpm_sockets(m, unit)
    if failures:
        raise ManagerError("; ".join(failures), 4)

def apply_tune(m, version, max_children=None):
    m.preflight_mutating(need_systemd=True)
    validate_version(version, branch_ok=True)
    if max_children is not None and not 1 <= max_children <= 1000:
        raise ManagerError("max_children must be between 1 and 1000", 2)
    row = m.find_installed(version)
    if not row:
        raise ManagerError(m.t("err_not_installed", version=version), 3)
    backup = Backup(m, "tune")
    backup.snapshot_service(m.unit_name(version))
    if row["kind"] == "managed":
        conf_dirs = [m.prefix(version) / "etc" / "conf.d"]
    else:
        branch = branch_of(version)
        conf_dirs = [m.p(f"/etc/php/{branch}/cli/conf.d"),
                     m.p(f"/etc/php/{branch}/fpm/conf.d")]
    loaded = m.extensions(version)
    opcache_so = None
    if "opcache" not in loaded and row["kind"] == "managed":
        ext_dir = m.capture(
            [row["binary"], "-n", "-r",
             "echo ini_get('extension_dir');"], check=False).strip()
        candidate = Path(ext_dir) / "opcache.so" if ext_dir else None
        if candidate and candidate.exists():
            opcache_so = "opcache.so"
    # SEC-027: never auto-reduce running OPcache; increases and
    # worker increases must fit the aggregate budget.
    budget_info = fpm_ram_budget(m)
    existing_opcache = configured_opcache_mb(
        m, version if row["kind"] == "managed"
        else branch_of(version))
    target_opcache = max(existing_opcache or 0,
                         budget_info["opcache_mb"])
    if existing_opcache and \
            existing_opcache > budget_info["opcache_mb"]:
        print(f"Keeping configured OPcache {existing_opcache} MiB "
              f"for PHP {version} (budget share "
              f"{budget_info['opcache_mb']} MiB); not reducing "
              "running production config (SEC-027).")
    if target_opcache < 8:
        raise ManagerError(
            "Refusing tune (SEC-027): RAM budget cannot fit even "
            "8 MiB OPcache; retire/disable an old version first.",
            3)
    add_opcache = max(0, target_opcache - (existing_opcache or 0))
    pool_glob = ((m.prefix(version) / "etc" / "pool.d")
                 if row["kind"] == "managed" else
                 m.p(f"/etc/php/{branch_of(version)}/fpm/pool.d"))
    add_children = 0
    tune_files = sorted(pool_glob.glob("*.conf"))
    if max_children:
        # Count every pool section incl. include= files; the
        # rewrite below sets every pool in each file, so the
        # budget delta must sum over pools, not files.
        version_pools = [pool for pool in m.parse_pools()
                         if pool.get("version") in
                         (version, branch_of(version))
                         and (row["kind"] == "managed") ==
                         (pool.get("version") == version)]
        if any(pool.get("unknown") or
               pool["max_children"] is None
               for pool in version_pools):
            raise ManagerError(
                "Refusing tune (SEC-027): a pool has no "
                "pm.max_children, RAM use unknown", 3)
        add_children = sum(
            max(0, max_children - pool["max_children"])
            for pool in version_pools)
        tune_files = sorted({Path(pool["file"])
                             for pool in version_pools}) \
            or tune_files
        for conf in tune_files:
            if not restore_path_allowed(m, conf):
                raise ManagerError(
                    f"Refusing tune: pool file {conf} is outside "
                    "the journal/rollback scope (include= to an "
                    "unmanaged path); move it under the PHP "
                    "config tree first", 3)
    if not m.dry_run:
        fpm_budget_gate(m, add_children=add_children,
                        add_opcache_mb=add_opcache,
                        what=f"tune for PHP {version}")
    content, _ = tune_ini_content(m, version, opcache_so,
                                  opcache_mb=target_opcache)
    try:
        for conf_dir in conf_dirs:
            target = conf_dir / "90-php-manager.ini"
            backup.snapshot(target)
            backup.save()
            if m.dry_run:
                print(m.t("dry_run"))
                print(content)
            else:
                m.write_system_file(target, content)
        if max_children:
            for conf in tune_files:
                backup.snapshot(conf)
                backup.save()
                text = conf.read_text(encoding="utf-8", errors="replace")
                text = re.sub(r"(?m)^\s*pm\.max_children\s*=.*$",
                              f"pm.max_children = {max_children}",
                              text)
                if not m.dry_run:
                    m.write_system_file(conf, text)
        if not m.dry_run:
            # Verify the binary still starts and values took effect.
            # cgi.fix_pathinfo only exists in CGI/FPM SAPIs, so CLI
            # ini_get() returns empty for it; verify expose_php via CLI
            # and the written ini content for the rest.
            out = m.capture([row["binary"], "-r",
                             "echo ini_get('expose_php'), '|',"
                             "ini_get('display_errors');"], check=False)
            if row["kind"] == "managed" and out.strip() not in (
                    "|", "|0", "0|0", "0|"):
                raise ManagerError(f"Tune verification failed: {out!r}")
            for conf_dir in conf_dirs:
                written = (conf_dir / "90-php-manager.ini").read_text(
                    encoding="utf-8")
                for needle in ("expose_php=Off", "cgi.fix_pathinfo=0",
                               "allow_url_include=Off"):
                    if needle not in written:
                        raise ManagerError(
                            f"Tune verification failed: {needle} missing")
            restart_fpm(m, version)
    except Exception:
        if not m.dry_run:
            backup.save()
            restore_backup(m, backup.id)
        raise
    backup_id = backup.save() if not m.dry_run else None
    if backup_id:
        print(m.t("backup_created", id=backup_id))
    print(m.t("info_tuned", version=version))
    m.log("tune", version)
    return backup_id


def chown_tree_no_follow(root, user):
    """SEC-015: fd-relative chown; never follow a swapped symlink."""
    import pwd
    entry = pwd.getpwnam(user)
    uid, gid = entry.pw_uid, entry.pw_gid
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ManagerError(f"Refusing chown of non-directory: {root}", 4)

    def walk(dir_fd):
        os.fchown(dir_fd, uid, gid)
        for name in os.listdir(dir_fd):
            info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW,
                                dir_fd=dir_fd)
                try:
                    if os.fstat(child).st_ino != info.st_ino:
                        raise ManagerError(
                            "Work tree changed during chown", 4)
                    walk(child)
                finally:
                    os.close(child)
            else:
                os.chown(name, uid, gid, dir_fd=dir_fd,
                         follow_symlinks=False)

    fd = os.open(root, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        walk(fd)
    finally:
        os.close(fd)


def _write_stage_file(dir_fd, name, data):
    """Write a file inside a build-user-owned stage dir fd-relative
    with O_EXCL|O_NOFOLLOW, replacing any planted symlink name."""
    try:
        os.unlink(name, dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW, 0o644, dir_fd=dir_fd)
    try:
        write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)



def choose_work_parent(manager, needed, label):
    """SEC-013: pick a work filesystem that can actually hold the
    build/stage tree (e.g. /var/tmp is often a small tmpfs), instead
    of failing on a fixed path. Falls back to a root-owned 0711
    directory whose per-build subdirs are chowned to the build user."""
    if manager.sandbox:
        return manager.state_dir
    # Prefer the root-owned parent: the build user cannot rename
    # its work dir out from under privileged operations there.
    candidates = [Path("/var/lib/php-manager-build"), Path("/var/tmp")]
    for candidate in candidates:
        probe = _space_probe(candidate)
        if shutil.disk_usage(probe).free >= needed + 64 * 1024 * 1024:
            if candidate == candidates[0]:
                if candidate.is_symlink():
                    raise ManagerError(
                        f"Refusing symlinked work parent: {candidate}", 4)
                if not candidate.exists():
                    candidate.mkdir(parents=True, exist_ok=True)
                info = candidate.lstat()
                if info.st_uid != 0:
                    raise ManagerError(
                        f"Work parent not root-owned/safe: {candidate}",
                        4)
                # A fresh mkdir under a restrictive umask lands
                # group-writable (0750); normalize before verifying
                # instead of refusing our own directory.
                chmod_dir_no_follow(candidate, 0o711)
                if candidate.lstat().st_mode & 0o022:
                    raise ManagerError(
                        f"Work parent not root-owned/safe: {candidate}",
                        4)
            return candidate
    raise ManagerError(
        f"Insufficient disk space for {label} on every work "
        f"filesystem ({', '.join(str(c) for c in candidates)})", 3)


ZEND_EXTENSIONS = {"opcache", "xdebug", "pcov", "blackfire",
                   "ioncube", "ioncube_loader", "sourceguardian",
                   "tideways", "uopz", "spx"}
PECL_SYSTEM_DEPS = {
    "imagick": "libmagickwand-dev",
    "memcached": "libmemcached-dev zlib1g-dev",
    "yaml": "libyaml-dev", "swoole": "libssl-dev libc-ares-dev",
    "rdkafka": "librdkafka-dev", "amqp": "librabbitmq-dev",
    "ssh2": "libssh2-1-dev", "gnupg": "libgpgme-dev",
    "lz4": "liblz4-dev", "zstd": "libzstd-dev",
    "grpc": "zlib1g-dev", "mongodb": "libssl-dev",
}


def _refuse_sandbox_build(m, what):
    if m.sandbox and not m.dry_run:
        raise ManagerError(
            f"Refusing {what} in sandbox (--root): it would "
            "download from the network and build with the "
            "caller's privileges WITHOUT namespace/cgroup "
            "isolation. Sandbox is for config fixtures only; "
            "use --dry-run to preview, or run on a disposable "
            "VM without --root.", 3)


def install_php(m, release, jobs=None, run_tests=False, install_deps=False,
                with_nginx=False, gpg_keyring=None, allow_unsupported=False,
                expected_sha256=None):
    _refuse_sandbox_build(m, "install")
    version = release["version"]
    if expected_sha256 and expected_sha256.lower() != release["sha256"]:
        raise ManagerError(m.t("err_sha"), 4)
    if not release.get("supported") and not allow_unsupported:
        raise ManagerError(
            f"PHP {version} is {m.t('unsupported')}; "
            "pass --allow-unsupported to install it anyway.", 3)
    m.preflight_mutating(need_systemd=True)
    prefix = m.prefix(version)
    if prefix.exists() or prefix.is_symlink():
        raise ManagerError(m.t("err_prefix_exists", path=prefix), 3)
    # SEC-022: dry-run returns before touching any directory.
    budget = None
    if not m.sandbox:
        budget = resource_budget(requested_jobs=jobs)
    if m.dry_run:
        print(m.t("dry_run"))
        print(f"  Download {DOWNLOAD_URL.format(version=version)}")
        print(f"  SHA-256 {release['sha256']}")
        if budget:
            print(f"  Low-resource budget: ok={budget['ok']} "
                  f"jobs={budget['jobs']} "
                  f"available={budget['resources']['effective_available'] // MIB} MiB "
                  f"reserve={budget.get('reserve', 0) // MIB} MiB")
            if not budget["ok"]:
                print(f"  Would refuse: {budget['reason']}")
        print(f"  Build side-by-side into {prefix}; no service switch.")
        return None
    if budget and not budget["ok"]:
        raise ManagerError(budget["reason"], 3)
    if budget and budget.get("capped"):
        print(f"[low-resource] {budget['capped']}")
    jobs = budget["jobs"] if budget else (jobs or 1)
    opt_parent = prefix.parent
    work_parent = choose_work_parent(m, 2 * 1024 ** 3, "PHP build tree")
    require_space_many([
        (opt_parent, 2 * 1024 ** 3, "PHP install prefix"),
        (work_parent, 2 * 1024 ** 3, "PHP build tree"),
        (m.backup_root, 256 * 1024 * 1024, "PHP install backup")])
    for path, needed in ((opt_parent, 1024 ** 3),
                         (work_parent, 2 * 1024 ** 3)):
        disk = disk_budget(path, needed, needed_inodes=100000)
        if not disk["ok"] and not m.sandbox:
            raise ManagerError(
                f"Insufficient disk/inode headroom on {disk['probe']}: "
                f"free {disk['free'] // MIB} MiB, reserve "
                f"{disk['reserve'] // MIB} MiB, free inodes "
                f"{disk['free_inodes']}; refusing to build", 3)
    missing = missing_packages(m, BUILD_PACKAGES)
    if missing and not m.sandbox:
        if install_deps:
            install_dependencies(m, with_nginx=with_nginx)
        else:
            raise ManagerError(
                "Missing build packages: " + ", ".join(missing)
                + ". Run: php-manager dependencies", 3)
    user, drop = build_user()
    # SEC-023: journal the whole install before download. Work and
    # tmp-prefix names derive from the transaction ID so recovery
    # cleanup is exact, never journal-supplied paths.
    tx = uuid.uuid4().hex
    if m.sandbox:
        work = m.state_dir / f"php-manager-build-{tx[:12]}"
        work.mkdir(parents=True, exist_ok=True)
    elif drop:
        work = work_parent / f"php-manager-build-{tx[:12]}"
        work.mkdir(mode=0o700)
        shutil.chown(work, user=user)
        work.chmod(0o700)
    else:
        cache = Path.home() / ".cache" / "php-manager"
        cache.mkdir(parents=True, exist_ok=True)
        work = cache / f"php-manager-build-{tx[:12]}"
        work.mkdir(mode=0o700)
    install_paths = [
        prefix,
        m.p(f"/etc/systemd/system/php-src-{version}-fpm.service"),
        m.p("/etc/systemd/system/multi-user.target.wants/"
            f"php-src-{version}-fpm.service"),
        m.p(f"/etc/logrotate.d/php-src-{version}"),
        m.p("/var/lib/php-manager-runtime"),
        m.p(f"/var/log/php-src-{version}-fpm.log"),
        m.p(f"/run/php-src-{version}"),
    ]
    backup = Backup(m, "install")
    backup.snapshot_service(f"php-src-{version}-fpm.service")
    for path in install_paths:
        backup.snapshot(path)
    backup_id = backup.save()  # persisted before download/build/install
    _validate_backup(m, backup_id)
    pre = Backup(m, "pre-rollback")
    pre.snapshot_service(f"php-src-{version}-fpm.service")
    for path in install_paths:
        pre.snapshot(path)
    pre_id = pre.save()
    journal = {
        "schema": 1, "kind": "rollback-journal",
        "transaction_id": tx, "recovery_transaction_id": None,
        "backup_id": backup_id, "pre_rollback_id": pre_id,
        "transaction_kind": "install",
        "host_id": host_identity(m), "phase": "install-prepared",
        "pid": os.getpid(),
        "created_at": datetime.now(timezone.utc).isoformat()}
    journal = m.write_journal(journal)
    m._journal_active = True
    m._active_tx = tx

    def set_phase(phase):
        journal["phase"] = phase
        m.write_journal(journal)

    tmp_prefix = prefix.parent / f".php-{version}.tmp-{tx[:12]}"
    try:
        print(m.t("info_downloading", version=version))
        tarball = work / f"php-{version}.tar.xz"
        url = DOWNLOAD_URL.format(version=version)
        opener = _secure_opener(_https_only_redirect())
        request = urllib.request.Request(
            url, headers={"User-Agent": "php-manager/1.0"})
        with opener.open(request, timeout=120) as response:
            # SEC-014: partial-write-safe, size-capped, SHA-256 verified
            # during and after the copy.
            copy_stream_verified(response, tarball,
                                 expected_sha256=release["sha256"],
                                 max_size=512 * 1024 * 1024,
                                 deadline_seconds=1800,
                                 rate_limit_bps=20 * 1024 * 1024)
        if gpg_keyring:
            signature = work / f"php-{version}.tar.xz.asc"
            sig_request = urllib.request.Request(
                url + ".asc", headers={"User-Agent": "php-manager/1.0"})
            with opener.open(sig_request, timeout=60) as response:
                copy_stream_verified(response, signature,
                                     max_size=1024 * 1024)
            result = m.run(["gpg", "--no-default-keyring", "--homedir",
                            str(work), "--keyring", gpg_keyring, "--verify",
                            str(signature), str(tarball)],
                           check=False, capture=True)
            if result.returncode != 0:
                raise ManagerError(m.t("err_gpg"), 4)
        if drop and not m.sandbox:
            shutil.chown(tarball, user=user)
        source_dir = work / f"php-{version}"
        # SEC-012: never unpack a third-party archive as root.
        run_as_build_user(
            m, ["tar", "--no-same-owner", "--no-same-permissions",
                "-xJf", str(tarball), "-C", str(work)],
            cwd=work, env=_build_env(work), budget=budget,
            work_dir=work, quota_bytes=2 * 1024 ** 3,
            quota_inodes=300000, label="extract PHP")
        if drop and not m.sandbox:
            chown_tree_no_follow(work, user)
        help_out = run_as_build_user(
            m, ["./configure", "--help"], cwd=source_dir,
            env=_build_env(work), budget=budget, work_dir=work,
            quota_bytes=3 * 1024 ** 3, quota_inodes=400000,
            label="configure PHP --help", capture=True).stdout
        flags, skipped = [], []
        for flag, required, _ext in CONFIGURE_FLAGS:
            name = flag.split("=")[0]
            if name in help_out:
                flags.append(flag)
            elif required:
                raise ManagerError(
                    f"Required configure flag unsupported by PHP "
                    f"{version}: {flag}. Stopping (UNVERIFIED branch).", 3)
            else:
                skipped.append(flag)
        if skipped:
            print("Skipped optional flags: " + ", ".join(skipped))
        set_phase("install-building")
        print(m.t("info_building", version=version, jobs=jobs, user=user))
        env = _build_env(work)
        run_as_build_user(m, ["./configure", f"--prefix={prefix}",
                              f"--with-config-file-path={prefix}/etc",
                              f"--with-config-file-scan-dir={prefix}/etc/conf.d"]
                          + flags, cwd=source_dir, env=env,
                          budget=budget, work_dir=work,
                          quota_bytes=3 * 1024 ** 3,
                          quota_inodes=400000, label="configure PHP")
        run_as_build_user(m, ["make", f"-j{jobs}"], cwd=source_dir,
                          env=env, budget=budget, work_dir=work,
                          quota_bytes=3 * 1024 ** 3,
                          quota_inodes=400000, label="build PHP")
        if run_tests:
            # Full test suite only on explicit --run-tests, never
            # automatically on production.
            run_as_build_user(
                m, ["make", f"-j{jobs}", "test"], cwd=source_dir,
                env={**env, "NO_INTERACTION": "1",
                     "REPORT_EXIT_STATUS": "1"},
                budget=budget, work_dir=work,
                quota_bytes=3 * 1024 ** 3, quota_inodes=400000,
                label="PHP test suite")
        stage = work / "stage"
        run_as_build_user(m, ["make", "install", f"INSTALL_ROOT={stage}"],
                          cwd=source_dir, env=env, budget=budget,
                          work_dir=work, quota_bytes=3 * 1024 ** 3,
                          quota_inodes=400000, label="stage PHP")
        set_phase("install-staged")
        staged_prefix = stage / str(prefix).lstrip("/")
        # SEC-015: root writes into the build-user-owned stage are
        # fd-relative O_NOFOLLOW; a planted symlink cannot redirect
        # them outside the stage.
        prefix_fd = os.open(staged_prefix, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            try:
                os.mkdir("etc", 0o755, dir_fd=prefix_fd)
            except FileExistsError:
                pass
            etc_fd = os.open("etc", os.O_RDONLY | os.O_NOFOLLOW,
                             dir_fd=prefix_fd)
            try:
                try:
                    os.mkdir("conf.d", 0o755, dir_fd=etc_fd)
                except FileExistsError:
                    pass
                ini_fd = os.open(
                    source_dir / "php.ini-production",
                    os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    ini_data = b""
                    while True:
                        chunk = os.read(ini_fd, 65536)
                        if not chunk:
                            break
                        ini_data += chunk
                finally:
                    os.close(ini_fd)
                _write_stage_file(etc_fd, "php.ini", ini_data)
            finally:
                os.close(etc_fd)
            # SEC-019: bind the marker to the exact binaries that
            # will later be executed as root.
            binary_hashes = {}
            for rel in ("bin/php", "sbin/php-fpm", "bin/phpize",
                        "bin/php-config"):
                tool = staged_prefix / rel
                if tool.is_file() and not tool.is_symlink():
                    binary_hashes[rel] = file_digest(tool)
            marker = {"version": version, "sha256": release["sha256"],
                      "source": url,
                      "supported": release.get("supported"),
                      "binary_hashes": binary_hashes,
                      "installed_at": datetime.now(
                          timezone.utc).isoformat(),
                      "skipped_flags": skipped}
            _write_stage_file(
                prefix_fd, ".php-manager.json",
                (json.dumps(marker, indent=2) + "\n").encode())
        finally:
            os.close(prefix_fd)
        normalize_stage_modes(staged_prefix)
        problems = scan_stage(staged_prefix, prefix)
        if problems:
            raise ManagerError("Staged install rejected: "
                               + "; ".join(problems[:10]), 4)
        # Atomic privileged install: copy to a temp prefix on the same
        # filesystem, fix ownership, then rename into place.
        if tmp_prefix.exists() or tmp_prefix.is_symlink():
            m.remove_system_path(tmp_prefix)
        require_space_many([
            (opt_parent, tree_size(staged_prefix), "staged PHP prefix"),
            (m.backup_root, tree_size(staged_prefix),
             "pre-rollback backup")])
        # SEC-006/015: fd-relative validated copy for root and
        # whole-process sudo alike; no cp -a of a build-user-owned
        # staging tree, ever. Non-root invokers were refused in
        # preflight before the build started.
        secure_copy_tree(staged_prefix, tmp_prefix, prefix)
        problems = scan_stage(tmp_prefix, prefix)
        if problems:
            m.remove_system_path(tmp_prefix)
            raise ManagerError("Installed stage rejected: "
                               + "; ".join(problems[:10]), 4)
        os.rename(tmp_prefix, prefix)
        fsync_dir(prefix.parent)
        set_phase("install-swapped")
        actual = m._php_version_of(prefix / "bin" / "php")
        if actual != version:
            raise ManagerError(
                f"Installed binary reports {actual}, expected {version}")
        set_phase("install-configuring")
        planned = {ext for _f, _r, ext in CONFIGURE_FLAGS if ext}
        planned.discard("opcache")  # enabled by tune, checked there
        built = set(m.extensions(version))
        missing_built = sorted(planned - built)
        if missing_built:
            print("WARNING: PHP " + version + " built WITHOUT "
                  "planned extensions: "
                  + ", ".join(missing_built)
                  + " (optional configure flags skipped or "
                  "libraries missing). Cutover parity will block "
                  "sites that need them.", file=sys.stderr)
        setup_fpm(m, version, backup=backup)
        apply_tune(m, version)
        set_phase("committed")
    except BaseException:
        # SEC-023: any interruption (error, SIGTERM/SIGHUP via the
        # handler below, KeyboardInterrupt) restores the exact
        # pre-install state; SIGKILL leaves the journal for recover.
        try:
            recovery_tx = uuid.uuid4().hex
            journal["recovery_transaction_id"] = recovery_tx
            journal["phase"] = "recovering"
            m.write_journal(journal)
            restore_backup(m, pre_id, _is_recovery=True,
                           _transaction_id=recovery_tx,
                           _journal=journal)
            journal["phase"] = "recovered"
            m.write_journal(journal)
            m.clear_journal()
        except Exception:
            journal["phase"] = "recovery-failed"
            try:
                m.write_journal(journal)
            except Exception:
                pass
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)
        if tmp_prefix.exists() or tmp_prefix.is_symlink():
            try:
                m.remove_system_path(tmp_prefix)
            except Exception:
                pass
    m.clear_journal()
    print(m.t("backup_created", id=backup_id))
    print(m.t("info_installed", version=version, path=prefix))
    m.log("install", version)
    return backup_id


def switch_cli(m, version_or_binary, record_backup=True,
               allow_missing=False):
    if record_backup:
        m.preflight_mutating()
    if VERSION_RE.fullmatch(str(version_or_binary)):
        version = version_or_binary
        row = m.find_installed(version)
        if not row:
            raise ManagerError(m.t("err_not_installed", version=version), 3)
        binary = row["binary"]
    else:
        # Alternatives targets from a validated manifest may be a path;
        # it must still be a verified installed binary, never arbitrary.
        binary = str(version_or_binary)
        match = [r for r in m.installed()
                 if r["verified"] and r["binary"] == binary]
        if not match and binary == "/usr/bin/php.default" \
                and m._dpkg_owned(binary):
            # Ubuntu's php.default alternatives entry resolves to the
            # dpkg-owned APT binary; accept only that exact resolution.
            resolved = os.path.realpath(binary)
            match = [r for r in m.installed()
                     if r["verified"] and r["binary"] == resolved]
        if not match:
            raise ManagerError(
                f"Refusing unverified CLI binary: {binary}", 3)
        version = match[0]["version"]
    current = m.default_cli()
    if current.get("unverified") and not allow_missing:
        raise ManagerError(
            "Current default CLI is an unverified binary "
            f"({current['binary']}); extension parity cannot be "
            "checked. Refusing to switch (pass "
            "--allow-missing-extensions to override explicitly)", 3)
    if current["version"] and version != "?" and not allow_missing:
        missing = m.missing_extensions(current["version"], version)
        if missing:
            raise ManagerError(m.t("err_missing_ext_block",
                                   list=", ".join(missing)), 3)
    backup = Backup(m, "switch-cli") if record_backup else None
    if backup:
        backup.snapshot_alternatives()
        backup.save()
    if m.dry_run:
        print(m.t("dry_run"))
        print(f"  update-alternatives --set php {binary}")
        return None
    try:
        if m.sandbox:
            link = m.p("/etc/alternatives/php")
            link.parent.mkdir(parents=True, exist_ok=True)
            if link.is_symlink() or link.exists():
                link.unlink()
            link.symlink_to(binary)
            usr_bin_php = m.p("/usr/bin/php")
            usr_bin_php.parent.mkdir(parents=True, exist_ok=True)
            if usr_bin_php.is_symlink() or not usr_bin_php.exists():
                if usr_bin_php.is_symlink():
                    usr_bin_php.unlink()
                usr_bin_php.symlink_to("/etc/alternatives/php")
        else:
            m.run(["update-alternatives", "--install", "/usr/bin/php",
                   "php", binary, "100"], privileged=True)
            m.run(["update-alternatives", "--set", "php", binary],
                  privileged=True)
        actual = m._php_version_of(binary)
        if version != "?" and actual != version:
            raise ManagerError(f"CLI verify failed: {actual} != {version}")
    except Exception:
        if backup:
            backup.save()
            restore_backup(m, backup.id)
        raise
    backup_id = backup.save() if backup else None
    if backup_id:
        print(m.t("backup_created", id=backup_id))
    print(m.t("info_cli_switched", version=version, path=binary))
    m.log("switch-cli", str(version))
    return backup_id


INI_DIFF_KEYS = ("memory_limit", "post_max_size",
                 "upload_max_filesize", "max_execution_time",
                 "max_input_time", "date.timezone",
                 "session.save_handler", "session.save_path",
                 "error_log", "display_errors", "open_basedir",
                 "disable_functions", "max_input_vars")


def _ini_values(m, version):
    row = m.find_installed(version)
    if not row:
        return {}
    if row["kind"] == "managed":
        files = [m.prefix(version) / "etc" / "php.ini"]
        conf_d = m.prefix(version) / "etc" / "conf.d"
    else:
        branch = branch_of(version)
        files = [m.p(f"/etc/php/{branch}/fpm/php.ini")]
        conf_d = m.p(f"/etc/php/{branch}/fpm/conf.d")
    if conf_d.is_dir():
        files += sorted(conf_d.glob("*.ini"))
    values = {}
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            match = re.match(
                r"\s*([A-Za-z0-9_.]+)\s*=\s*(.*?)\s*$", line)
            if match and not line.lstrip().startswith(";"):
                values[match.group(1).lower()] = match.group(2)
    return values


def warn_ini_diff(m, source_version, target_version):
    """Extension parity is not config parity: surface ini
    customisations of the old PHP that the target does not
    carry (upload limits, timezone, session handler...)."""
    if source_version == target_version:
        return []
    source = _ini_values(m, source_version)
    target = _ini_values(m, target_version)
    diffs = []
    for key in INI_DIFF_KEYS:
        if key in source and source.get(key) != target.get(key):
            diffs.append(
                f"{key}: {source_version}={source[key]!r} -> "
                f"{target_version}={target.get(key, '(default)')!r}")
    if diffs:
        print("WARNING: php.ini differences NOT migrated from "
              f"PHP {source_version} to {target_version}:",
              file=sys.stderr)
        for diff in diffs:
            print(f"  {diff}", file=sys.stderr)
        print("  Apply them to the target conf.d before "
              "cutover if the app depends on them.",
              file=sys.stderr)
    return diffs


def _check_parity(m, target_version, current_sockets, allow_missing):
    """SEC-020: extension parity for every source version behind the
    site's current sockets, custom pool sockets included. A socket
    whose source cannot be identified fails closed instead of
    silently skipping the gate."""
    sources = set()
    for socket in current_sockets:
        pool = m.pool_for_socket(socket)
        if pool and pool["version"]:
            sources.add(pool["version"])
            continue
        matched = False
        for row in m.installed():
            if row["verified"] and \
                    m.socket_path(row["version"]) == socket:
                sources.add(row["version"])
                matched = True
        if not matched and not allow_missing:
            raise ManagerError(
                f"Cannot identify PHP version behind socket "
                f"{socket}; extension parity cannot be verified. "
                "Refusing to switch (pass "
                "--allow-missing-extensions to override explicitly)",
                3)
    for source in sorted(sources):
        if source == target_version:
            continue
        row = m.find_installed(source)
        if not row and not allow_missing:
            raise ManagerError(
                f"Source PHP {source} is not a verified install; "
                "extension parity cannot be verified. Refusing to "
                "switch (pass --allow-missing-extensions to "
                "override explicitly)", 3)
        if not row:
            continue
        warn_ini_diff(m, row["version"], target_version)
        missing = m.missing_fpm_extensions(row["version"], target_version)
        if missing and not allow_missing:
            raise ManagerError(m.t("err_missing_ext_block",
                                   list=", ".join(missing)), 3)


def fpm_socket_probe(socket_path, timeout=5):
    """Prove a real FPM worker answers on this Unix socket via
    the FastCGI protocol (item 9): socket file existence and
    nginx -t are not proof the site will work. Any FastCGI
    response (even 'File not found' for the probe script) means
    FPM accepted and processed the request."""
    import socket as socket_module
    import struct

    def record(kind, request_id, content):
        padding = (-len(content)) % 8
        return struct.pack("!BBHHBB", 1, kind, request_id,
                           len(content), padding, 0) + content \
            + b"\0" * padding

    def param(name, value):
        name, value = name.encode(), value.encode()
        def length(n):
            return bytes([n]) if n < 128 else struct.pack(
                "!I", n | 0x80000000)
        return length(len(name)) + length(len(value)) + name + value

    try:
        info = Path(socket_path).lstat()
    except OSError as exc:
        raise ManagerError(
            f"FPM socket {socket_path} missing/unreadable: {exc}",
            4) from exc
    if not stat.S_ISSOCK(info.st_mode):
        raise ManagerError(f"{socket_path} is not a Unix socket", 4)
    params = b"".join([
        param("REQUEST_METHOD", "GET"),
        param("SCRIPT_FILENAME", "/php-manager-probe.php"),
        param("SCRIPT_NAME", "/php-manager-probe.php"),
        param("SERVER_PROTOCOL", "HTTP/1.1"),
        param("GATEWAY_INTERFACE", "CGI/1.1"),
    ])
    request = (
        record(1, 1, struct.pack("!HB5x", 1, 0))
        + record(4, 1, params) + record(4, 1, b"")
        + record(5, 1, b""))
    with socket_module.socket(socket_module.AF_UNIX,
                              socket_module.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(socket_path)
        sock.sendall(request)
        data = b""
        while len(data) < 65536:
            chunk = sock.recv(8192)
            if not chunk:
                break
            data += chunk
            if len(data) >= 8 and data[1] == 3:  # FCGI_END_REQUEST
                break
    if len(data) < 8 or data[0] != 1:
        raise ManagerError(
            f"FPM socket {socket_path} did not answer FastCGI "
            f"probe ({len(data)} bytes)", 4)
    return True


def switch_site(m, site_name, version, pool=None, allow_missing=False,
                verify_url=None):
    m.preflight_mutating(need_nginx=True)
    row = m.find_installed(version)
    if not row:
        raise ManagerError(m.t("err_not_installed", version=version), 3)
    all_sites = m.parse_sites()
    # Exact server_name token wins; filename is only a fallback
    # (a file holding example.test + other.test must not match
    # both blocks for "example.test").
    sites = [s for s in all_sites
             if site_name in s["server_name"].split()]
    if not sites:
        sites = [s for s in all_sites
                 if site_name in (s["file"], Path(s["file"]).name)]
    if not sites:
        raise ManagerError(m.t("err_site_not_found", site=site_name), 3)
    site = sites[0]
    snippet = [item for entry in sites
               for item in entry.get("snippet_passes", [])]
    if snippet:
        raise ManagerError(
            f"Site {site_name} gets fastcgi_pass from included "
            f"snippet {snippet[0][0]} ({snippet[0][1]}); the "
            "snippet may be shared by other sites, so switch it "
            "manually (edit the snippet or inline the location "
            "into the site first)", 3)
    raw_all = [t for entry in sites
               for t in entry.get("raw_fastcgi_pass", [])]
    if any(not (t.startswith("unix:")
                or re.match(r"(?:127\.0\.0\.1|localhost):\d+$", t)
                or re.match(r"\[::1\]:\d+$", t))
           for t in raw_all):
        raise ManagerError(m.t("err_unsupported_site", site=site_name)
                           + " (upstream/variable fastcgi_pass; "
                           "switch it manually)", 3)
    passes_all = [t for entry in sites for t in entry["fastcgi_pass"]]
    direct = [t for t in passes_all
              if t.startswith("unix:")
              or re.match(r"(?:127\.0\.0\.1|localhost):\d+", t)
              or re.match(r"\[::1\]:\d+", t)]
    if not direct or len(direct) != len(passes_all):
        raise ManagerError(m.t("err_unsupported_site", site=site_name), 3)
    current_sockets = {t.replace("unix:", "") for t in direct}
    normalized = set()
    for sock in current_sockets:
        tcp = re.fullmatch(
            r"(?:127\.0\.0\.1|localhost|\[::1\]):(\d+)", sock)
        if tcp:
            normalized.add(f"tcp:{tcp.group(1)}")
        else:
            normalized.add(sock.replace("/var/run/", "/run/", 1))
    if len(normalized) > 1:
        raise ManagerError(
            f"Site {site_name} uses {len(current_sockets)} "
            f"different PHP sockets {sorted(current_sockets)} "
            "(e.g. /api/ on one version, /legacy/ on another); "
            "refusing to silently move all of them. Switch "
            "each location manually.", 3)
    _check_parity(m, version, current_sockets, allow_missing)
    # SEC-021: preserve the site's pool identity by default. The
    # source pool comes from the socket's real pool config; bulk
    # switches therefore keep per-site user/group isolation instead
    # of collapsing every site onto www-data.
    source_pools = [m.pool_for_socket(sock) for sock in current_sockets]
    source_pools = [entry for entry in source_pools if entry]
    explicit_pool = pool is not None
    if pool is None:
        names = {entry["name"] for entry in source_pools}
        if len(names) > 1:
            raise ManagerError(
                f"Site {site_name} uses multiple pools "
                f"{sorted(names)}; switch it manually with --pool", 3)
        pool = names.pop() if names else "www"
    source_identity = {(entry["user"], entry["group"])
                       for entry in source_pools
                       if entry["name"] == pool}
    target_entry = m.pool_entry(version, pool)
    if target_entry is None and not m.dry_run:
        # Migrate pools (same name/user/group) before switching.
        source_version = source_pools[0]["version"] \
            if source_pools else None
        setup_fpm(m, version, pools_from=source_version)
        target_entry = m.pool_entry(version, pool)
    if target_entry is None and not m.dry_run:
        raise ManagerError(
            f"Target pool {pool} for PHP {version} does not exist "
            "after setup; refusing to point nginx at a socket "
            "nothing serves", 3)
    if target_entry is not None and source_identity and (
            target_entry["user"],
                            target_entry["group"]) \
            not in source_identity:
        if not explicit_pool:
            raise ManagerError(
                f"Target pool {pool} for PHP {version} runs as "
                f"{target_entry['user']}:{target_entry['group']}, "
                f"source pool runs as {sorted(source_identity)}; "
                "refusing to break pool isolation", 3)
        print(f"WARNING: explicit --pool {pool} changes site "
              f"identity {sorted(source_identity)} -> "
              f"{target_entry['user']}:{target_entry['group']}")
    new_socket = m.socket_path(version, pool)
    if not new_socket.startswith("/"):
        raise ManagerError(
            f"Target pool {pool} for PHP {version} listens on "
            f"TCP ({new_socket}); php-manager cutover supports "
            "Unix sockets only. Refusing instead of writing an "
            "invalid fastcgi_pass.", 3)
    # Every matching block (80+443, multiple files) switches;
    # switching one and reporting success is a false PASS.
    writes = []
    for real_name in sorted({entry["real_file"] for entry in sites}):
        real_file = Path(real_name)
        text = read_capped(real_file, 16 * MIB)
        new_text = text
        for block in server_blocks(text):
            name = re.search(r"server_name\s+([^;]+);",
                             strip_nginx_comments(block))
            names = name.group(1).split() if name else []
            if site_name in names or (
                    site_name == real_file.name
                    and not any(site_name in entry["server_name"].split()
                                for entry in sites)):
                def _replace(match):
                    target = match.group(2).strip()
                    clean = target.replace("unix:", "")
                    if clean in current_sockets:
                        return (f"{match.group(1)}fastcgi_pass "
                                f"unix:{new_socket};")
                    return match.group(0)
                new_block = re.sub(
                    r"(?m)^(?!\s*#)(.*?)fastcgi_pass\s+([^;]+);",
                    _replace, block)
                new_text = new_text.replace(block, new_block, 1)
        if new_text == text:
            if current_sockets == {new_socket}:
                continue  # already switched: idempotent success
            raise ManagerError(
                "No fastcgi_pass replaced in "
                f"{real_file} (directive may live in an included "
                "snippet); refusing to report success", 3)
        writes.append((real_file, new_text))
    if not writes:
        print(f"Site {site['server_name']} already on PHP "
              f"{version} ({new_socket}); nothing to switch.")
        return None
    if not m.sandbox and not m.dry_run:
        # Prove the target FPM serves BEFORE nginx points at it;
        # probing after reload leaves a real 502 window.
        state = m.service_state(m.unit_name(version))
        if not state["active"]:
            raise ManagerError(
                f"Target FPM {m.unit_name(version)} is not active "
                f"({state['active_state']}); refusing cutover. "
                f"Start it first (setup-fpm {version}).", 3)
        fpm_socket_probe(new_socket)
    backup = Backup(m, "switch-site")
    for real_file, _text in writes:
        backup.snapshot(real_file)
    backup.snapshot_service("nginx.service")
    backup.save()
    if m.dry_run:
        print(m.t("dry_run"))
        for real_file, _text in writes:
            print(f"  {real_file}: fastcgi_pass -> unix:{new_socket}")
        return None
    try:
        for real_file, new_text in writes:
            mode = real_file.stat().st_mode & 0o7777
            m.write_system_file(real_file, new_text, mode)
        m.nginx_test_and_reload()
        if not m.sandbox:
            # Item 9: prove the target FPM actually answers, and
            # no included snippet still points at the old PHP.
            fpm_socket_probe(new_socket)
            for rescanned in m.parse_sites():
                if rescanned["server_name"] != site["server_name"]:
                    continue
                for target in rescanned["fastcgi_pass"]:
                    clean = target.replace("unix:", "")
                    if clean in current_sockets and \
                            clean != new_socket:
                        raise ManagerError(
                            "Site still references old socket "
                            f"{clean} via include/upstream after "
                            "switch; rolling back", 4)
                if rescanned.get("unknown"):
                    raise ManagerError(
                        "Site has unresolvable fastcgi_pass after "
                        f"switch: {rescanned['unknown']}; "
                        "rolling back", 4)
        if verify_url and not m.sandbox:
            # Nginx reload is graceful: old workers may serve briefly.
            deadline = time.time() + 10
            while True:
                result = m.run(["curl", "-fsS", "--max-time", "5",
                                "--proto", "=http,https",
                                "--max-redirs", "3",
                                "-o", "/dev/null", "-w",
                                "%{http_code}", "--", verify_url],
                               check=False, capture=True)
                if result.returncode == 0 and \
                        result.stdout.strip()[:1] != "5":
                    break
                if time.time() >= deadline:
                    raise ManagerError(
                        f"HTTP verify failed for {verify_url}: "
                        f"{result.stdout.strip()}")
                time.sleep(0.5)
    except Exception:
        backup.save()
        restore_backup(m, backup.id)
        raise
    backup_id = backup.save()
    print(m.t("backup_created", id=backup_id))
    print(m.t("info_site_switched", site=site["server_name"],
              version=version, socket=new_socket))
    m.log("switch-site", f"{site['server_name']}->{version}")
    return backup_id


def switch_all_sites(m, version, allow_missing=False):
    """SEC-021 + low-resource: switch websites one at a time,
    preserving each site's pool, verifying each before continuing.
    A failure stops the bulk run and reports exactly which sites
    already moved; remaining sites are untouched."""
    sites = m.parse_sites()
    if len(sites) > 20 and not m.dry_run:
        print(f"Bulk switch: {len(sites)} site(s), one at a "
              f"time, about {3 * len(sites)} backups will be "
              "created; the lock is held for the whole run.")
    seen = {}
    for site in sites:
        name = site["server_name"].split()[0] \
            if site["server_name"] else Path(site["file"]).name
        if name in seen and seen[name] != site["file"]:
            raise ManagerError(
                f"Duplicate server_name {name} in {seen[name]} and "
                f"{site['file']}; refusing bulk switch, switch "
                "sites individually", 3)
        seen[name] = site["file"]
    done = []
    for name in seen:
        try:
            # One transaction per site: a later failure must not
            # flip already-verified sites back to the old PHP.
            with journaled_mutation(m, "switch-site"):
                switch_site(m, name, version,
                            allow_missing=allow_missing)
        except Exception as exc:
            raise ManagerError(
                f"Bulk switch stopped at site {name}: {exc}. "
                f"Already switched and verified: "
                f"{', '.join(done) or 'none'}. Remaining sites "
                "were not touched.", 4) from exc
        done.append(name)
        print(f"Site {name} switched and verified "
              f"({len(done)}/{len(seen)}).")
    return done


def create_site(m, name, docroot, port, version):
    m.preflight_mutating(need_nginx=True)
    if not SITE_RE.fullmatch(name) or ".." in name:
        raise ManagerError("Invalid site name", 2)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ManagerError("Invalid port", 2)
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", docroot) \
            or ".." in Path(docroot).parts:
        raise ManagerError("Invalid docroot", 2)
    if not (docroot.startswith("/var/www/")
            or docroot.startswith("/srv/")):
        raise ManagerError(
            "Refusing docroot outside /var/www or /srv: "
            f"{docroot} (create-site must never write into a "
            "live application or system directory)", 3)
    validate_version(version)
    if not m.find_installed(version):
        raise ManagerError(m.t("err_not_installed", version=version), 3)
    available = m.p(f"/etc/nginx/sites-available/{name}")
    enabled = m.p(f"/etc/nginx/sites-enabled/{name}")
    if available.exists():
        raise ManagerError(f"Site already exists: {available}", 3)
    backup = Backup(m, "create-site")
    backup.snapshot_service("nginx.service")
    backup.snapshot(available)
    backup.snapshot(enabled)
    root_path = m.p(docroot) if docroot.startswith("/") else Path(docroot)
    resolved = Path(os.path.realpath(root_path))
    allowed_roots = [Path(os.path.realpath(m.p(base)))
                     for base in ("/var/www", "/srv")]
    if not any(is_within(resolved, base) for base in allowed_roots):
        raise ManagerError(
            f"Refusing docroot resolving outside /var/www|/srv: "
            f"{docroot} -> {resolved}", 3)
    if root_path.is_symlink():
        raise ManagerError(
            f"Refusing symlinked docroot: {docroot}", 3)
    try:
        non_empty = root_path.is_dir() and any(root_path.iterdir())
    except OSError as exc:
        raise ManagerError(
            f"Cannot inspect docroot {docroot}: {exc}", 3) from exc
    if non_empty:
        raise ManagerError(
            f"Docroot {docroot} already exists and is not empty; "
            "refusing to write into a live application directory", 3)
    if not m.socket_path(version).startswith("/"):
        raise ManagerError(
            f"PHP {version} www pool listens on TCP "
            f"({m.socket_path(version)}); create-site supports "
            "Unix sockets only.", 3)
    if not m.sandbox and not m.dry_run:
        state = m.service_state(m.unit_name(version))
        if not state["active"]:
            raise ManagerError(
                f"FPM {m.unit_name(version)} is not active; "
                "refusing to create a site that would 502", 3)
        fpm_socket_probe(m.socket_path(version))
    index = root_path / "index.php"
    backup.snapshot(index)
    backup.save()
    vhost = f"""server {{
    listen 127.0.0.1:{port};
    server_name {name};
    root {docroot};
    index index.php;
    location / {{
        try_files $uri $uri/ /index.php?$query_string;
    }}
    location ~ \\.php$ {{
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        fastcgi_pass unix:{m.socket_path(version)};
    }}
    location ~ /\\.(?!well-known) {{
        deny all;
    }}
}}
"""
    if m.dry_run:
        print(m.t("dry_run"))
        print(vhost)
        return None
    try:
        docroot_existed = root_path.exists()
        if not index.exists():
            m.write_system_file(
                index,
                "<?php echo 'PHP ' . PHP_VERSION . PHP_EOL;\n", 0o644)
        if not docroot_existed and not m.dry_run:
            # Nginx/FPM workers must traverse a docroot we created;
            # never chmod a pre-existing application directory.
            root_path.chmod(0o755)
        m.write_system_file(available, vhost)
        enabled.parent.mkdir(parents=True, exist_ok=True)
        enabled.symlink_to(available)
        m.nginx_test_and_reload()
    except Exception:
        backup.save()
        restore_backup(m, backup.id)
        raise
    backup_id = backup.save()
    print(m.t("backup_created", id=backup_id))
    print(f"Site {name} on 127.0.0.1:{port} -> PHP {version}")
    if not m.sandbox:
        www = next((pool for pool in m.parse_pools()
                    if pool.get("version") == version
                    and pool["name"] == "www"), None)
        if www:
            try:
                uid = pwd.getpwnam(www["user"]).pw_uid
                gid = grp.getgrnam(www["group"]).gr_gid
                os.chown(root_path, uid, gid)
                index = root_path / "index.php"
                if index.exists() and not index.is_symlink():
                    os.chown(index, uid, gid)
            except (KeyError, OSError) as exc:
                print(f"Warning: could not chown docroot to "
                      f"{www['user']}:{www['group']}: {exc}; "
                      "chown it manually before deploying the "
                      "app", file=sys.stderr)
    m.log("create-site", name)
    return backup_id


def switch_worker(m, file_path, version, allow_missing=False):
    m.preflight_mutating(need_systemd=True)
    row = m.find_installed(version)
    if not row:
        raise ManagerError(m.t("err_not_installed", version=version), 3)
    validate_version(version)
    path = Path(file_path)
    if not path.is_absolute():
        path = m.p("/" + file_path)
    allowed_dirs = [m.p(d) for d in (
        "/etc/systemd/system", "/etc/supervisor", "/etc/cron.d",
        "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly",
        "/etc/cron.monthly", "/var/spool/cron/crontabs")]
    if path.is_symlink() or not (path == m.p("/etc/crontab")
            or any(is_within(path, d) for d in allowed_dirs)):
        raise ManagerError(
            f"Worker file outside managed locations: {file_path}", 3)
    if not path.exists() or not path.is_file():
        raise ManagerError(m.t("err_worker_not_found", file=file_path), 3)
    text = path.read_text(encoding="utf-8", errors="replace")
    refs = php_refs(text)
    if not allow_missing:
        for ref in refs:
            if ref == "default":
                if m.default_cli().get("unverified"):
                    raise ManagerError(
                        "Worker uses default php but the current "
                        "CLI is unverified; parity cannot be "
                        "checked. Refusing (pass "
                        "--allow-missing-extensions to override)", 3)
                continue
            old = m.find_installed(ref)
            if old is None and ref not in (version,
                                           branch_of(version)):
                raise ManagerError(
                    f"Worker references PHP {ref} which is not a "
                    "verified install; parity cannot be checked. "
                    "Refusing (pass --allow-missing-extensions "
                    "to override)", 3)
            if old and old["version"] != version:
                missing = m.missing_extensions(old["version"], version)
                if missing:
                    raise ManagerError(m.t("err_missing_ext_block",
                                           list=", ".join(missing)), 3)
    new_binary = row["binary"]
    new_fpm = (str(m.prefix(version) / "sbin" / "php-fpm")
               if row["kind"] == "managed"
               else f"/usr/sbin/php-fpm{branch_of(version)}")
    # php-fpm refs map to the FPM binary, never to CLI php.
    new_text = re.sub(
        r"/opt/php-\d+\.\d+\.\d+/sbin/php-fpm", new_fpm, text)
    new_text = re.sub(r"/opt/php-\d+\.\d+\.\d+/bin/php",
                      new_binary, new_text)
    new_text = re.sub(r"/usr/sbin/php-fpm\d+\.\d+\b",
                      new_fpm, new_text)
    new_text = re.sub(r"/usr/bin/php(?:-cgi)?\d+\.\d+\b",
                      new_binary, new_text)
    new_text = re.sub(r"(?<![\w/.-])php-fpm\d+\.\d+\b",
                      new_fpm, new_text)
    new_text = re.sub(r"(?<![\w/.-])php(?:-cgi)?\d+\.\d+\b",
                      new_binary, new_text)
    new_text = re.sub(
        r"/run/php(?:-src-\d+\.\d+\.\d+)?/php\d+\.\d+-fpm\.sock"
        r"|/run/php/php\d+\.\d+-fpm\.sock",
        m.socket_path(version), new_text)
    new_text = re.sub(r"php\d+\.\d+-fpm\.sock",
                      Path(m.socket_path(version)).name, new_text)
    if "default" in refs:
        new_text = re.sub(r"/usr/bin/php(?![\d.])", new_binary,
                          new_text)
        new_text = re.sub(r"(?<![\w/.-])php(?![\w.-])",
                          new_binary, new_text)
    if not refs or new_text == text:
        raise ManagerError(
            f"No PHP reference replaced in {path}; refusing", 3)
    remaining = [ref for ref in php_refs(new_text)
                 if ref not in (version, branch_of(version),
                                "default")]
    if remaining:
        raise ManagerError(
            f"Worker {path} still references PHP {remaining} "
            "after rewrite; refusing partial switch", 3)
    backup = Backup(m, "switch-worker")
    backup.snapshot(path)
    if path.suffix in (".service", ".timer", ".socket", ".path"):
        unit = path.name
    elif re.search(r"\.(?:service|timer|socket|path)\.d$",
                   path.parent.name):
        unit = path.parent.name[:-2]
    else:
        unit = None
    if unit:
        backup.snapshot_service(unit)
    supervisor_programs = re.findall(r"^\[program:([^\]]+)\]",
                                     text, re.M) \
        if "supervisor" in str(path) else []
    for program in supervisor_programs:
        backup.snapshot_supervisor(program)
    backup.save()
    if m.dry_run:
        print(m.t("dry_run"))
        print(f"  {path}: PHP -> {new_binary}")
        return None
    try:
        mode = path.stat().st_mode & 0o7777
        m.write_system_file(path, new_text, mode)
        if unit and not m.sandbox:
            result = m.run(["systemctl", "daemon-reload"],
                           privileged=True, check=False, capture=True)
            if result.returncode != 0:
                raise ManagerError("systemctl daemon-reload failed", 4)
            if unit.endswith(".service") \
                    and m.service_state(unit)["active"]:
                result = m.service("restart", unit)
                if result.returncode != 0 \
                        or not m.service_state(unit)["active"]:
                    raise ManagerError(
                        f"Worker {unit} failed to restart", 4)
        elif supervisor_programs and not m.sandbox:
            for cmd in (["supervisorctl", "reread"],
                        ["supervisorctl", "update"]):
                result = m.run(cmd, privileged=True, check=False,
                               capture=True)
                if result.returncode != 0:
                    raise ManagerError(f"{' '.join(cmd)} failed", 4)
            for program in supervisor_programs:
                was = next((e["state"] for e in backup.entries
                            if e.get("kind") == "supervisor"
                            and e.get("program") == program), "unknown")
                if was == "RUNNING":
                    result = m.run(
                        ["supervisorctl", "restart", program],
                        privileged=True, check=False, capture=True)
                    if result.returncode != 0 \
                            or supervisor_state(m, program) != "RUNNING":
                        raise ManagerError(
                            f"Supervisor program {program} failed "
                            "to restart", 4)
    except Exception:
        backup.save()
        restore_backup(m, backup.id)
        raise
    backup_id = backup.save()
    print(m.t("backup_created", id=backup_id))
    print(m.t("info_worker_switched", file=str(path), version=version))
    m.log("switch-worker", f"{path}->{version}")
    return backup_id


def extension_dir(m, version):
    path = _extension_dir_raw(m, version)
    if path is None:
        raise ManagerError(
            f"Cannot determine extension_dir for PHP {version} "
            "(binary did not report it)", 4)
    if not is_within(path, m.prefix(version)):
        raise ManagerError(
            f"Refusing extension_dir outside managed prefix: "
            f"{path} (prefix {m.prefix(version)})", 4)
    return path


def _extension_dir_raw(m, version):
    row = m.find_installed(version)
    if not row:
        raise ManagerError(m.t("err_not_installed", version=version), 3)
    out = m.capture([row["binary"], "-n", "-r",
                     "echo ini_get('extension_dir');"], check=False).strip()
    return Path(out) if out else None


def set_extension(m, version, extension, enable,
                  force_reload=False):
    m.preflight_mutating(need_systemd=True)
    if not EXT_RE.fullmatch(extension):
        raise ManagerError(f"Invalid extension name: {extension}", 2)
    row = m.find_installed(version)
    if not row or row["kind"] != "managed":
        raise ManagerError(
            "Extension enable/disable is for managed installs; "
            "use phpenmod/phpdismod for APT PHP.", 3)
    ext = extension.lower()
    conf = m.prefix(version) / "etc" / "conf.d" / f"20-{ext}.ini"
    backup = Backup(m, "extension")
    backup.snapshot_service(m.unit_name(version))
    backup.snapshot(conf)
    backup.save()
    if m.dry_run:
        print(m.t("dry_run"))
        print(f"  {'enable' if enable else 'disable'} {ext} for {version}")
        return None
    try:
        if enable:
            ext_dir = extension_dir(m, version)
            so = ext_dir / f"{ext}.so" if ext_dir else None
            if ext in m.extensions(version) and conf.exists() \
                    and not force_reload:
                print(f"{ext} already loaded in PHP {version}.")
                return None
            if not so or not so.exists():
                raise ManagerError(m.t("err_ext_not_found", version=version,
                                       extension=ext), 3)
            directive = "zend_extension" if ext in ZEND_EXTENSIONS \
                else "extension"
            if not conf.exists():
                m.write_system_file(conf, f"{directive}={ext}.so\n")
        else:
            if conf.exists():
                m.remove_system_path(conf)
            elif ext in m.extensions(version):
                raise ManagerError(
                    f"{ext} is loaded for PHP {version} but has no "
                    "managed ini (built-in or loaded via another "
                    "ini); it cannot be disabled here and claiming "
                    "success would be false", 3)
            else:
                print(f"{ext} is not loaded for PHP {version}.")
                return None
        loaded = ext in m.extensions(version)
        if enable and not loaded:
            raise ManagerError(f"Extension {ext} did not load")
        if not enable and loaded:
            raise ManagerError(
                f"Extension {ext} is still loaded after disable "
                "(built-in extensions cannot be disabled); "
                "desired state not reached", 4)
        restart_fpm(m, version)
        loaded = ext in m.extensions(version)
        if loaded != enable:
            raise ManagerError(
                f"Extension {ext} loaded={loaded} after FPM "
                f"restart, want {enable}", 4)
    except Exception:
        backup.save()
        restore_backup(m, backup.id)
        raise
    backup_id = backup.save()
    print(m.t("backup_created", id=backup_id))
    print(m.t("done"))
    m.log("extension", f"{version} {ext} enable={enable}")
    return backup_id


def _verify_pecl_package_xml(source, name, pin):
    """SEC-012: verify every file listed in package.xml against its
    recorded MD5, and the package name/version against the request."""
    # PECL tarballs put package.xml at the archive root, beside the
    # <name>-<version>/ source directory.
    package_xml = Path(source) / "package.xml"
    if not package_xml.is_file():
        package_xml = Path(source).parent / "package.xml"
    if not package_xml.is_file() or package_xml.is_symlink():
        raise ManagerError("PECL package.xml missing", 5)
    try:
        root = ET.parse(package_xml).getroot()
    except ET.ParseError:
        raise ManagerError("PECL package.xml invalid", 5)
    ns = {"p": "http://pear.php.net/dtd/package-2.0"}
    pkg_name = root.findtext("p:name", namespaces=ns) or \
        root.findtext("name")
    pkg_version = root.findtext("p:version/p:release", namespaces=ns) or \
        root.findtext("version/release")
    if not pkg_name or pkg_name.lower() != name.lower() \
            or pkg_version != pin:
        raise ManagerError("PECL package.xml name/version mismatch", 5)
    checked = 0
    for element in root.iter():
        if not element.tag.endswith("}file") and element.tag != "file":
            continue
        rel, md5 = element.get("name"), element.get("md5sum")
        if not rel or not md5:
            continue
        if rel.startswith("/") or ".." in Path(rel).parts \
                or len(rel) > 512:
            raise ManagerError(
                f"PECL package.xml path invalid: {rel[:80]}", 5)
        target = Path(source) / rel
        if target.is_symlink() or not target.is_file():
            raise ManagerError(f"PECL package file missing: {rel}", 5)
        _md5 = hashlib.md5()
        with open(target, "rb") as _fh:
            for _chunk in iter(lambda: _fh.read(1024 * 1024), b""):
                _md5.update(_chunk)
        actual = _md5.hexdigest()
        if actual != md5.lower():
            raise ManagerError(
                f"PECL package file checksum mismatch: {rel}", 5)
        checked += 1
    if checked == 0:
        raise ManagerError("PECL package.xml lists no verifiable files", 5)
    return checked


def install_artifact(m, source, target, digest):
    """SEC-012/014/015: one privileged artifact-install path for
    root and whole-process sudo alike -- verified copy beside the
    target, checksum, atomic rename, checksum the result. Never a
    privileged copy command reading a build-user-owned path."""
    source, target = Path(source), Path(target)
    m.require_root_for_mutation()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent),
                                    prefix=".artifact-")
    os.close(fd)
    Path(tmp_name).unlink()
    try:
        copy_stream_verified(source, tmp_name,
                             expected_sha256=digest)
        os.chmod(tmp_name, 0o755)
        os.replace(tmp_name, target)
        fsync_dir(target.parent)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    m._verify_privileged_file(target, digest)


def validate_pecl_request(extension, expected_sha256):
    name, _, pin = extension.partition(":")
    if not EXT_RE.fullmatch(name) or not pin or not re.fullmatch(
            r"[0-9][0-9A-Za-z.-]*", pin):
        raise ManagerError(
            "PECL install requires an exact version pin "
            f"(name:version), got {extension!r} (SEC-029)", 2)
    if not expected_sha256 or not SHA_RE.fullmatch(expected_sha256):
        raise ManagerError(
            "PECL install requires --sha256 <64-hex> pinned by "
            "the operator out-of-band (SEC-029). PECL publishes "
            "no tarball hash; TLS + size + package.xml MD5 are "
            "same-origin checks, not a trust anchor.", 2)
    return name, pin


def install_pecl(m, version, extension, expected_sha256=None):
    # SEC-029: exact version + operator-pinned SHA-256 are
    # mandatory, validated before any network or mutation.
    # PECL publishes no tarball hash, so a hash fetched from the
    # same origin would not be trustworthy; the pin must come
    # out-of-band (upstream release announcement / source tag).
    name, pin = validate_pecl_request(extension, expected_sha256)
    m.preflight_mutating(need_systemd=True)
    validate_version(version)
    row = m.find_installed(version)
    if not row or row["kind"] != "managed":
        raise ManagerError("PECL install is for managed installs.", 3)
    if m.dry_run:
        print(m.t("dry_run"))
        print(f"  install PECL {extension} for PHP {version} "
              "(unprivileged staged build)")
        return None
    # SEC-002: never run `pecl install` or third-party `make install`
    # as root. Always build the official tarball unprivileged into a
    # stage and install only the validated .so artifact.
    build_pecl_tarball(m, version, name, pin,
                       expected_sha256=expected_sha256)
    # The .so was just replaced: FPM must reload onto it now and
    # verify, not crash at the next restart/reboot.
    return set_extension(m, version, name, True, force_reload=True)


def build_pecl_tarball(m, version, name, pin, expected_sha256):
    _refuse_sandbox_build(m, "PECL build")
    if not pin or not expected_sha256 or \
            not SHA_RE.fullmatch(expected_sha256):
        raise ManagerError(
            "PECL build requires exact version + pinned SHA-256 "
            "(SEC-029)", 2)
    url = f"https://pecl.php.net/get/{name}-{pin}.tgz"
    budget = None
    if not m.sandbox:
        budget = resource_budget(peak_bytes=PECL_PEAK_BYTES)
        if not budget["ok"]:
            raise ManagerError(budget["reason"], 3)
    user, drop = build_user()
    if drop and not m.sandbox:
        work = Path(tempfile.mkdtemp(
            prefix="php-manager-pecl-",
            dir=str(choose_work_parent(m, 512 * 1024 * 1024,
                                       "PECL build tree"))))
        shutil.chown(work, user=user)
        work.chmod(0o700)
    else:
        work = Path(tempfile.mkdtemp(prefix="php-manager-pecl-"))
    try:
        require_space_many([(work, 512 * 1024 * 1024, "PECL build tree"),
                            (m.backup_root, 64 * 1024 * 1024,
                             "PECL backup")])
        # SEC-012 supply chain: release metadata from pecl.php.net REST
        # (exact size), optional operator-pinned SHA-256, and per-file
        # MD5 verification against the tarball's package.xml below.
        # PECL publishes no tarball hash in REST; without a pin the
        # trust anchor is TLS to pecl.php.net + size + package.xml.
        meta_request = urllib.request.Request(
            f"https://pecl.php.net/rest/r/{name.lower()}/{pin}.xml",
            headers={"User-Agent": "php-manager/1.0"})
        pecl_opener = _secure_opener(
            _AllowlistRedirect(("https://pecl.php.net/",)))
        with pecl_opener.open(meta_request, timeout=30) as response:
            if not response.geturl().startswith("https://pecl.php.net/"):
                raise ManagerError("Refusing PECL metadata redirect "
                                   "outside pecl.php.net", 5)
            meta_xml = response.read(1024 * 1024)
        try:
            meta_root = ET.fromstring(meta_xml)
            ns = {"r": "http://pear.php.net/dtd/rest.release"}
            meta_name = meta_root.findtext("r:p", namespaces=ns)
            meta_version = meta_root.findtext("r:v", namespaces=ns)
            meta_size = int(meta_root.findtext("r:f", namespaces=ns))
        except (ET.ParseError, TypeError, ValueError):
            raise ManagerError("PECL release metadata invalid", 5)
        if not meta_name or meta_name.lower() != name.lower() \
                or meta_version != pin \
                or meta_size <= 0 or meta_size > 256 * 1024 * 1024:
            raise ManagerError("PECL release metadata mismatch", 5)
        if expected_sha256 and not SHA_RE.fullmatch(expected_sha256):
            raise ManagerError("Invalid PECL SHA-256 pin", 2)
        tarball = work / f"{name}-{pin}.tgz"
        request = urllib.request.Request(
            url, headers={"User-Agent": "php-manager/1.0"})
        with pecl_opener.open(request, timeout=60) as response:
            if not response.geturl().startswith("https://pecl.php.net/"):
                raise ManagerError("Refusing PECL redirect outside "
                                   "pecl.php.net", 5)
            size, tarball_digest = copy_stream_verified(
                response, tarball, expected_sha256=expected_sha256,
                max_size=256 * 1024 * 1024,
                deadline_seconds=900,
                rate_limit_bps=20 * 1024 * 1024)
        if size != meta_size:
            raise ManagerError(
                f"PECL tarball size {size} != metadata {meta_size}", 5)
        if drop and not m.sandbox:
            shutil.chown(tarball, user=user)
        # Extract unprivileged: never unpack third-party archives as root.
        run_as_build_user(
            m, ["tar", "--no-same-owner", "--no-same-permissions",
                "-xzf", str(tarball), "-C", str(work)],
            cwd=work, env=_build_env(work), budget=budget,
            work_dir=work, quota_bytes=1024 ** 3,
            quota_inodes=200000, label="extract PECL")
        source = work / f"{name}-{pin}"
        if not source.is_dir() or source.is_symlink():
            candidates = [d for d in work.iterdir()
                          if d.is_dir() and not d.is_symlink()]
            if len(candidates) != 1:
                raise ManagerError("Unexpected PECL tarball layout")
            source = candidates[0]
        _verify_pecl_package_xml(source, name, pin)
        if drop and not m.sandbox:
            chown_tree_no_follow(work, user)
        env = _build_env(work)
        phpize = m.prefix(version) / "bin" / "phpize"
        php_config = m.prefix(version) / "bin" / "php-config"
        run_as_build_user(m, [str(phpize)], cwd=source, env=env,
                          budget=budget, work_dir=work,
                          quota_bytes=1024 ** 3, quota_inodes=200000,
                          label="phpize PECL", ro_paths=[m.prefix(version)])
        run_as_build_user(
            m, ["./configure", f"--with-php-config={php_config}"],
            cwd=source, env=env, budget=budget, work_dir=work,
            quota_bytes=1024 ** 3, quota_inodes=200000,
            label="configure PECL", ro_paths=[m.prefix(version)])
        # Low-resource default: one job, always.
        run_as_build_user(m, ["make", "-j1"], cwd=source, env=env,
                          budget=budget, work_dir=work,
                          quota_bytes=1024 ** 3, quota_inodes=200000,
                          label="build PECL", ro_paths=[m.prefix(version)])
        stage = work / "stage"
        run_as_build_user(m, ["make", "install", f"INSTALL_ROOT={stage}"],
                          cwd=source, env=env, budget=budget,
                          work_dir=work, quota_bytes=1024 ** 3,
                          quota_inodes=200000, label="stage PECL", ro_paths=[m.prefix(version)])
        # Validate the stage, then install only the expected .so.
        problems = scan_stage(stage, m.prefix(version))
        if problems:
            raise ManagerError("PECL stage rejected: "
                               + "; ".join(problems[:10]), 4)
        ext_dir = extension_dir(m, version)
        if not ext_dir:
            raise ManagerError("Cannot determine extension_dir", 4)
        staged_so = [f for f in stage.rglob(f"{name.lower()}.so")
                     if f.is_file() and not f.is_symlink()]
        if len(staged_so) != 1:
            raise ManagerError(
                f"PECL stage must contain exactly one {name.lower()}.so, "
                f"found {len(staged_so)}", 4)
        so = staged_so[0]
        info = so.lstat()
        if info.st_nlink > 1 or info.st_mode & 0o6000:
            raise ManagerError("PECL artifact rejected (hardlink/setuid)", 4)
        digest = file_digest(so)
        backup = Backup(m, "pecl")
        m.log("pecl-tarball", f"{name}-{pin} sha256={tarball_digest}")
        backup.snapshot_service(m.unit_name(version))
        target = ext_dir / f"{name.lower()}.so"
        backup.snapshot(target)
        backup_id = backup.save()  # persisted before any mutation
        require_space_many([(ext_dir, info.st_size,
                             "PECL artifact install"),
                            (m.backup_root, info.st_size,
                             "PECL pre-rollback backup")])
        try:
            install_artifact(m, so, target, digest)
        except Exception:
            restore_backup(m, backup_id)
            raise
    finally:
        shutil.rmtree(work, ignore_errors=True)

def _apt_target_package(name, branch):
    """SEC-004: only packages belonging to the exact target branch."""
    return bool(re.fullmatch(
        rf"(?:php{re.escape(branch)}(?:-[a-z0-9][a-z0-9+.-]*)?"
        rf"|libapache2-mod-php{re.escape(branch)})", name))


def _is_branch_metapackage(name, version, branch, depends):
    """Ubuntu unversioned php/php-<ext> metapackages bound to this
    branch: version carries the branch (e.g. 2:8.3+93ubuntu2) and
    it Depends on a target-branch package. Removing the branch
    necessarily removes these, so they belong in the exact scope
    (backup, .deb cache, rollback) rather than blocking retire."""
    if not re.fullmatch(r"php(?:-[a-z0-9][a-z0-9+.-]*)?", name):
        return False
    bare = version.split(":", 1)[-1]
    if not (bare == branch or bare.startswith(branch + "+")):
        return False
    return any(_apt_target_package(dep, branch) for dep in depends)


def apt_php_packages(m, branch):
    """Exact installed packages for one branch, with versions pinned."""
    if not BRANCH_RE.fullmatch(branch):
        raise ManagerError(f"Invalid PHP branch: {branch!r}", 2)
    if m.sandbox:
        return [{"name": f"php{branch}-{suffix}", "version": "1.0"}
                for suffix in ("cli", "fpm", "common")]
    result = m.run(
        ["dpkg-query", "-W",
         "-f=${Package} ${Version} ${Status}\n", f"php{branch}-*",
         f"php{branch}", f"libapache2-mod-php{branch}",
         "php", "php-*"], check=False, capture=True,
        env=_apt_env())
    if result.returncode not in (0, 1):
        raise ManagerError("dpkg-query failed; refusing APT retire", 3)
    packages, candidates = [], []
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[2:5] == ["install", "ok", "installed"]:
            name, version = parts[0], parts[1]
            if not PACKAGE_VERSION_RE.fullmatch(version):
                continue
            if _apt_target_package(name, branch):
                packages.append({"name": name, "version": version})
            elif re.fullmatch(r"php(?:-[a-z0-9][a-z0-9+.-]*)?", name):
                candidates.append((name, version))
    for name, version in candidates:
        dep_result = m.run(
            ["apt-cache", "depends", "--no-recommends",
             "--no-suggests", "--no-conflicts", "--no-breaks",
             "--no-replaces", "--no-enhances", name],
            check=False, capture=True, env=_apt_env())
        if dep_result.returncode != 0:
            raise ManagerError(
                "apt-cache depends failed; refusing APT retire", 3)
        depends = []
        for line in (dep_result.stdout or "").splitlines():
            match = re.match(r"\s*(?:Depends|PreDepends):\s*(\S+)",
                             line)
            if match:
                depends.append(match.group(1).strip("<>"))
        if _is_branch_metapackage(name, version, branch, depends):
            packages.append({"name": name, "version": version})
    return sorted(packages, key=lambda pkg: pkg["name"])


def apt_reverse_dependents(m, packages, branch):
    """Installed packages outside the target branch depending on it."""
    if m.sandbox:
        return []
    targets = {pkg["name"] for pkg in packages}
    outside = set()
    for pkg in packages:
        result = m.run(["apt-cache", "rdepends", "--installed",
                        "--no-recommends", "--no-suggests",
                        "--no-conflicts", "--no-breaks", "--no-replaces",
                        "--no-enhances", pkg["name"]], check=False,
                       capture=True, env=_apt_env())
        if result.returncode != 0:
            raise ManagerError(
                "apt-cache rdepends failed; refusing APT retire", 3)
        for line in (result.stdout or "").splitlines():
            name = line.strip().split()[0] if line.strip() else ""
            if name and name not in targets \
                    and not _apt_target_package(name, branch) \
                    and PACKAGE_RE.fullmatch(name) \
                    and not line.startswith(pkg["name"]):
                outside.add(name)
    return sorted(outside)


def simulate_apt_remove(m, packages, branch):
    """Simulated removal set; must stay inside the exact target set."""
    names = [pkg["name"] for pkg in packages]
    if m.sandbox:
        return list(packages)
    require_apt_trust(m, "APT removal")
    result = m.run(["apt-get", "-s", "--no-install-recommends"]
                   + APT_SECURITY_OPTIONS + ["remove", "-y", "--"]
                   + names,
                   check=False, capture=True, env=_apt_env())
    if result.returncode != 0:
        raise ManagerError("APT removal simulation failed; refusing", 3)
    out = result.stdout
    by_name = {pkg["name"]: pkg for pkg in packages}
    removed, outside = [], []
    for line in out.splitlines():
        if re.match(r"(?:Inst|Purg) ", line):
            raise ManagerError(
                "APT removal simulation contains install/purge; "
                "refusing", 3)
        match = re.match(r"Remv (\S+)(?: \[([^\]]+)\])?", line)
        if match:
            name = match.group(1)
            if name in by_name:
                removed.append(by_name[name])
            else:
                outside.append(name)
    if outside:
        raise ManagerError(m.t("err_apt_remove_blocked",
                               list=", ".join(sorted(outside))), 3)
    if {pkg["name"] for pkg in removed} != set(names):
        raise ManagerError(
            "APT simulation did not remove exactly the target set; "
            "refusing", 3)
    return removed

def retire_old(m, version, policy, confirm=None, allow_apt_remove=False,
               mask=False):
    row = m.find_installed(version)
    if not row:
        raise ManagerError(m.t("err_not_installed", version=version), 3)
    consumers = m.consumers_of(version)
    if policy == "keep":
        print(m.t("info_kept", version=version,
                  list=", ".join(consumers) or m.t("none")))
        return None
    if consumers:
        raise ManagerError(m.t("err_consumers",
                               list=", ".join(consumers)), 3)
    m.preflight_mutating(need_systemd=True)
    unit = m.unit_name(version)
    if policy == "disable":
        backup = Backup(m, "disable")
        backup.snapshot_service(unit)
        socket_unit = f"php{branch_of(version)}-fpm.socket" \
            if row["kind"] == "apt" else None
        if socket_unit and not m.sandbox and m.service_state(
                socket_unit)["load_state"] == "not-found":
            socket_unit = None
        if socket_unit:
            backup.snapshot_service(socket_unit)
        if m.dry_run:
            print(m.t("dry_run"))
            print(f"  systemctl disable --now {unit}"
                  + (" && systemctl mask " + unit if mask else ""))
            return None
        backup.save()
        try:
            # Socket first: otherwise socket activation can
            # restart the service between stop and socket stop.
            units = ([socket_unit] if socket_unit else []) + [unit]
            for target in units:
                for action in ("disable", "stop") + \
                        (("mask",) if mask else ()):
                    result = m.service(action, target)
                    if result.returncode != 0 and not m.sandbox:
                        raise ManagerError(
                            f"systemctl {action} {target} failed", 4)
            if not m.sandbox:
                state = m.service_state(unit)
                want = "masked" if mask else "disabled"
                if state["active"] \
                        or state["unit_file_state"] != want:
                    raise ManagerError(
                        f"{unit} state after disable: {state}, "
                        f"want {want}/inactive", 4)
        except Exception:
            restore_backup(m, backup.id)
            raise
        backup_id = backup.id
        print(m.t("backup_created", id=backup_id))
        print(m.t("info_disabled", version=version))
        m.log("disable", version)
        return backup_id
    if policy != "remove":
        raise ManagerError(f"Unknown policy: {policy}", 2)
    token = f"REMOVE-{version}"
    if confirm != token:
        raise ManagerError(m.t("err_confirm"), 3)
    backup = Backup(m, "remove")
    backup.snapshot_service(unit)
    if row["kind"] == "managed":
        prefix = m.prefix(version)
        if prefix.is_symlink() or not (prefix / ".php-manager.json").exists():
            raise ManagerError(m.t("err_not_managed", path=prefix), 3)
        unit_path = m.p(f"/etc/systemd/system/{unit}")
        logrotate_path = m.p(f"/etc/logrotate.d/php-src-{version}")
        backup.snapshot(prefix)
        backup.snapshot(unit_path)
        backup.snapshot(logrotate_path)
        if m.dry_run:
            print(m.t("dry_run"))
            print(f"  remove {prefix} and {unit_path}")
            return None
        backup.save()
        try:
            for action in ("disable", "stop"):
                result = m.service(action, unit)
                if result.returncode != 0 and not m.sandbox:
                    raise ManagerError(
                        f"systemctl {action} {unit} failed", 4)
            m.remove_system_path(unit_path)
            if logrotate_path.exists() \
                    or logrotate_path.is_symlink():
                m.remove_system_path(logrotate_path)
            if not m.sandbox:
                result = m.run(["systemctl", "daemon-reload"],
                               privileged=True, check=False,
                               capture=True)
                if result.returncode != 0:
                    raise ManagerError(
                        "systemctl daemon-reload failed", 4)
            m.remove_system_path(prefix)
            if prefix.exists() or prefix.is_symlink():
                raise ManagerError(f"Prefix still exists: {prefix}", 4)
            if not m.sandbox:
                state = m.service_state(unit)
                if state["active"] \
                        or state["load_state"] != "not-found":
                    raise ManagerError(
                        f"{unit} still loaded/active after remove: "
                        f"{state}", 4)
        except Exception:
            restore_backup(m, backup.id)
            raise
        backup_id = backup.id
        print(m.t("info_removed", version=version, id=backup_id))
        m.log("remove", version)
        return backup_id
    # APT PHP (SEC-004): exact branch packages only, reverse
    # dependencies outside the branch block, versions pinned in the
    # backup for rollback, simulate first, remove (never purge).
    branch = branch_of(version)
    packages = apt_php_packages(m, branch)
    if not packages:
        raise ManagerError(f"No APT packages found for PHP {branch}", 3)
    dependents = apt_reverse_dependents(m, packages, branch)
    if dependents:
        raise ManagerError(m.t("err_apt_remove_blocked",
                               list=", ".join(dependents)), 3)
    simulated = simulate_apt_remove(m, packages, branch)
    if not simulated:
        raise ManagerError("APT simulation removed nothing; refusing", 3)
    print("APT packages to remove (config kept, no purge): "
          + ", ".join(f"{pkg['name']}={pkg['version']}"
                      for pkg in simulated))
    if m.dry_run:
        print(m.t("dry_run"))
        return None
    if not allow_apt_remove:
        raise ManagerError(m.t("err_apt_remove_needs_flag"), 3)
    config_dir = m.p(f"/etc/php/{branch}")
    socket_unit = f"php{branch}-fpm.socket"
    backup.snapshot_service(socket_unit)
    backup.snapshot(config_dir)
    scope = [pkg["name"] for pkg in simulated]
    artifacts = _download_apt_artifacts(m, backup, simulated)
    backup.snapshot_apt_state(scope, artifacts=artifacts)
    backup.record_apt_removed(simulated)
    backup_id = backup.save()  # exact state + .deb cache before removal
    pre = Backup(m, "pre-rollback")
    pre.snapshot_service(unit)
    pre.snapshot_service(socket_unit)
    pre.snapshot(config_dir)
    pre.snapshot_apt_state(scope)
    pre_id = pre.save()

    def perform():
        for svc in (unit, socket_unit):
            # Ubuntu ships no php<branch>-fpm.socket unit; a
            # not-found unit is already inactive, not a failure.
            if not m.sandbox \
                    and m.service_state(svc)["load_state"] == "not-found":
                continue
            for action in ("disable", "stop"):
                result = m.service(action, svc)
                if result.returncode != 0 and not m.sandbox:
                    raise ManagerError(
                        f"systemctl {action} {svc} failed", 4)
        result = _apt_run(m, ["remove", "--"] + scope)
        if result.returncode != 0:
            raise ManagerError(
                "apt remove failed: " + (result.stderr or "")[-500:], 4)

    def verify():
        failures = []
        after = {pkg["name"]: pkg
                 for pkg in apt_state_snapshot(m, scope)}
        for name in scope:
            if after[name]["state"] == "installed":
                failures.append(f"package {name} still installed")
        for svc in (unit, socket_unit):
            state = m.service_state(svc)
            if state["active"]:
                failures.append(f"{svc} still active after remove")
        return failures

    if m.sandbox:
        perform()
    else:
        _run_apt_transaction(m, backup_id, pre_id, perform, verify)
    print(m.t("info_removed", version=version, id=backup_id))
    m.log("remove-apt", version)
    return backup_id


def health(m):
    report = {"ok": True, "checks": []}
    if not m.installed():
        return {"ok": False, "checks": [
            {"name": "php installs", "ok": False, "detail": "none found"}]}
    for row in m.installed():
        if not row["verified"]:
            report["checks"].append(
                {"name": f"php {row['version']}", "ok": False,
                 "detail": "unknown install, not executed"})
            continue
        version = m._php_version_of(row["binary"])
        ok = version == row["version"]
        report["checks"].append({"name": f"php {row['version']} CLI",
                                 "ok": ok, "detail": str(version)})
        report["ok"] = report["ok"] and ok
        if row["kind"] == "managed":
            fpm = m.prefix(row["version"]) / "sbin" / "php-fpm"
            conf = m.prefix(row["version"]) / "etc" / "php-fpm.conf"
            if not m.sandbox:
                if not fpm.exists() or not conf.exists():
                    report["checks"].append(
                        {"name": f"php {row['version']} FPM config",
                         "ok": False,
                         "detail": "php-fpm binary or php-fpm.conf "
                                   "missing"})
                    report["ok"] = False
                else:
                    result = m.run(
                        [str(fpm), "-tt", "--fpm-config", str(conf)],
                        check=False, capture=True)
                    ok = result.returncode == 0
                    report["checks"].append(
                        {"name": f"php {row['version']} FPM config",
                         "ok": ok,
                         "detail": (result.stderr or "")[-300:]})
                    report["ok"] = report["ok"] and ok
        if not m.systemd_running():
            report["checks"].append(
                {"name": f"php {row['version']} FPM runtime",
                 "ok": False,
                 "detail": "not checked: systemd not running"})
        if m.systemd_running():
            unit = m.unit_name(row["version"])
            state = m.service_state(unit)
            if state["unit_file_state"] in ("disabled", "masked",
                                            "not-found") \
                    and not state["active"]:
                failures = []  # retired/kept or FPM not installed
            else:
                failures = verify_fpm_sockets(m, unit) \
                    if state["active"] else [
                        f"{unit} not active "
                        f"({state['active_state']})"]
            ok = not failures
            detail = "; ".join(failures) or \
                m.socket_path(row["version"])
            if state["active"] and state["unit_file_state"] in (
                    "disabled", "masked", "masked-runtime"):
                detail += (f" (warning: unit is "
                           f"{state['unit_file_state']}; will "
                           "not start after reboot)")
            report["checks"].append(
                {"name": f"php {row['version']} FPM runtime",
                 "ok": ok, "detail": detail})
            report["ok"] = report["ok"] and ok
    if m.nginx_present() and not m.sandbox:
        result = m.run(["nginx", "-t"], check=False, capture=True)
        ok = result.returncode == 0
        report["checks"].append({"name": "nginx -t", "ok": ok,
                                 "detail": (result.stderr or "")[-300:]})
        report["ok"] = report["ok"] and ok
        if m.systemd_running():
            state = m.service_state("nginx.service")
            ok = bool(state["active"])
            report["checks"].append(
                {"name": "nginx runtime", "ok": ok,
                 "detail": state["active_state"]})
            report["ok"] = report["ok"] and ok
    report["ok"] = all(check["ok"] for check in report["checks"])
    return report


def make_plan(m, release):
    inventory = m.inventory()
    current = inventory["default_cli"]["version"]
    target = release["version"]
    missing = []
    if current and m.find_installed(target):
        missing = m.missing_extensions(current, target)
    elif current:
        have = set(m.extensions(current))
        planned = {ext for _f, _r, ext in CONFIGURE_FLAGS if ext}
        missing = sorted(have - planned - {
            "core", "standard", "spl", "reflection", "pcre", "date",
            "libxml", "random", "hash", "json", "filter", "ctype",
            "fileinfo", "tokenizer", "xml", "dom", "simplexml",
            "xmlreader", "xmlwriter", "phar", "posix", "session",
            "mysqlnd", "pdo", "opcache"})
    return {
        "current_cli": current, "target": target,
        "branch": release["branch"], "supported": release["supported"],
        "sha256": release["sha256"],
        "already_installed": bool(m.find_installed(target)),
        "sites": [{"server_name": s["server_name"],
                   "fastcgi_pass": s["fastcgi_pass"],
                   "composer_php": s["composer_php"]}
                  for s in inventory["sites"]],
        "workers": inventory["workers"],
        "missing_extensions_vs_current": missing,
        "actions": [
            f"install PHP {target} side-by-side into /opt/php-{target}",
            f"create FPM unit php-src-{target}-fpm.service and socket "
            f"/run/php-src-{target}/fpm.sock",
            "apply conservative security/performance profile",
            "switch CLI / websites / workers only when explicitly asked",
            "keep old PHP until consumers are gone, then disable/remove",
        ],
    }


def print_inventory(m, data):
    print(m.t("inventory_title"))
    cli = data["default_cli"]
    print(f"{m.t('current_cli')}: {cli['version'] or m.t('none')} "
          f"({cli['binary'] or '-'})")
    for row in data["installed"]:
        print(f"- PHP {row['version']} [{row['kind']}] {row['binary']}"
              + ("" if row["verified"] else " (unknown, not executed)"))
        if row["verified"]:
            print(f"    unit={row.get('unit')} socket={row.get('socket')}")
            print(f"    consumers={', '.join(row.get('consumers') or []) or '-'}")
            ext = row.get("extensions")
            print("    extensions=" + ("unknown" if ext is None
                                       else str(len(ext))))
    if data.get("apache_present_not_managed"):
        print("WARNING: Apache present (/etc/apache2) and NOT "
              "managed by php-manager; its PHP use blocks retire "
              "but is not switched by this tool.")
    print(m.t("sites") + ":")
    for site in data["sites"]:
        print(f"- {site['server_name']} root={site['root']} "
              f"fastcgi_pass={', '.join(site['fastcgi_pass']) or '-'}"
              + (f" composer php={site['composer_php']}"
                 if site["composer_php"] else ""))
    print(m.t("workers") + ":")
    for worker in data["workers"]:
        print(f"- [{worker['kind']}] {worker['file']} -> "
              f"{', '.join(worker['refs'])}")


def ask(m, key):
    return input(m.t(key)).strip()


def ask_yes(m, key):
    return ask(m, key).lower() in ("y", "yes")


def interactive(m):
    m.interactive = True
    if not saved_lang() and not getattr(m, "lang_explicit", False):
        choice = input(m.t("prompt_lang")).strip()
        if choice in ("1", "2"):
            m.lang = "vi" if choice == "2" else "en"
            if not m.dry_run:
                save_lang(m.lang)
        else:
            print("Invalid choice; language not saved "
                  "(menu 11 changes it later).")
    print(m.t("app_title"))
    if m.sandbox:
        print(m.t("warn_sandbox", root=m.root))
    while True:
        print("\n" + m.t("menu"))
        try:
            choice = input(m.t("prompt_choice")).strip()
            if choice == "0":
                return 0
            elif choice == "1":
                print_inventory(m, m.inventory())
            elif choice == "2":
                rows, queried = m.discover()
                print(m.t("discover_title", time=queried))
                installed = {r["version"] for r in m.installed()}
                for index, row in enumerate(rows, 1):
                    mark = m.t("installed") if row["version"] in installed \
                        else m.t("available")
                    print(f"{index}. PHP {row['version']} "
                          f"(branch {row['branch']}, {row['date']}) [{mark}]")
                selected = ask(m, "ask_target_branch")
                if not selected.isdecimal() \
                        or not 1 <= int(selected) <= len(rows):
                    print(m.t("cancelled"))
                    continue
                release = rows[int(selected) - 1]
                plan = make_plan(m, release)
                print(json.dumps(plan, indent=2, ensure_ascii=False))
                if not ask_yes(m, "confirm_yes"):
                    print(m.t("cancelled"))
                    continue
                if not m.find_installed(release["version"]):
                    install_php(m, release, install_deps=True,
                                with_nginx=not m.nginx_present())
                if ask_yes(m, "ask_switch_cli"):
                    with journaled_mutation(m, "switch-cli"):
                        switch_cli(m, release["version"])
                if ask_yes(m, "ask_switch_sites"):
                    switch_all_sites(m, release["version"])
            elif choice == "3":
                version = ask(m, "ask_version")
                with journaled_mutation(m, "switch-cli"):
                    switch_cli(m, version)
            elif choice == "4":
                site = ask(m, "ask_site")
                version = ask(m, "ask_version")
                with journaled_mutation(m, "switch-site"):
                    switch_site(m, site, version)
            elif choice == "5":
                worker = ask(m, "ask_worker_file")
                version = ask(m, "ask_version")
                with journaled_mutation(m, "switch-worker"):
                    switch_worker(m, worker, version)
            elif choice == "6":
                action = ask(m, "ask_ext_action")
                version = ask(m, "ask_version")
                if action == "1":
                    print(", ".join(m.extensions(version)))
                elif action == "2":
                    other = ask(m, "ask_old_version")
                    missing = m.missing_extensions(other, version)
                    print(m.t("missing_extensions",
                              list=", ".join(missing)) if missing
                          else m.t("no_missing_extensions"))
                elif action in ("3", "4"):
                    extension = ask(m, "ask_extension")
                    if action == "4" and not ask_yes(
                            m, "confirm_yes"):
                        print(m.t("cancelled"))
                        continue
                    with journaled_mutation(m, "extension"):
                        set_extension(m, version, extension,
                                      action == "3")
                elif action == "5":
                    extension = ask(m, "ask_extension")
                    sha = input(
                        "PECL SHA-256 pin (out-of-band, SEC-029): "
                    ).strip()
                    with journaled_mutation(m, "pecl"):
                        install_pecl(m, version, extension,
                                     expected_sha256=sha or None)
                else:
                    print(m.t("cancelled"))
            elif choice == "7":
                version = ask(m, "ask_version")
                with journaled_mutation(m, "tune"):
                    apply_tune(m, version)
            elif choice == "8":
                backup_id = ask(m, "ask_backup_id")
                if backup_id:
                    if input(m.t("confirm_type",
                                 token=f"ROLLBACK-{backup_id}")) \
                            == f"ROLLBACK-{backup_id}":
                        restore_backup(m, backup_id)
                        print(m.t("rollback_done", id=backup_id))
                    else:
                        print(m.t("cancelled"))
                else:
                    rows = list_backups(m)
                    if not rows:
                        print("(no backups)")
                    for row in rows:
                        print(row)
            elif choice == "9":
                version = ask(m, "ask_old_version")
                policy = ask(m, "ask_policy")
                if policy == "1":
                    retire_old(m, version, "keep")
                elif policy == "2":
                    confirm = input(m.t(
                        "confirm_type",
                        token=f"DISABLE-{version}"))
                    with journaled_mutation(m, "retire"):
                        retire_old(m, version, "disable",
                                   confirm=confirm)
                elif policy == "3":
                    token = f"REMOVE-{version}"
                    confirm = input(m.t("confirm_type", token=token))
                    extra = [str(m.prefix(version))] \
                        if m.is_managed(version) else []
                    if not m.is_managed(version):
                        print("APT remove needs the CLI flag "
                              "--allow-apt-remove; not done "
                              "from the menu.")
                        continue
                    with journaled_mutation(m, "retire",
                                            extra_paths=extra):
                        retire_old(m, version, "remove",
                                   confirm=confirm)
                else:
                    print(m.t("cancelled"))
            elif choice == "10":
                report = health(m)
                for check in report["checks"]:
                    print(("OK  " if check["ok"] else "FAIL")
                          + f" {check['name']} {check['detail']}")
                print(m.t("info_health_ok" if report["ok"]
                          else "info_health_warn"))
            elif choice == "11":
                selected = input(m.t("prompt_lang")).strip()
                if selected not in ("1", "2"):
                    print(m.t("cancelled"))
                    continue
                m.lang = "vi" if selected == "2" else "en"
                if not m.dry_run:
                    save_lang(m.lang)
                print(m.t("lang_saved", lang=m.lang))
            else:
                print(m.t("cancelled"))
        except ManagerError as exc:
            print(m.t("failed", error=str(exc)))
        except (EOFError, KeyboardInterrupt):
            print()
            return 0


def build_parser(lang):
    catalogs = load_catalogs()
    help_text = catalogs.get(lang, {}).get("help_main", "PHP manager")
    parser = argparse.ArgumentParser(prog="php-manager", description=help_text)
    parser.add_argument("--lang", choices=["en", "vi"], default=None, help="interface language en|vi (detailed errors are English)")
    parser.add_argument("--root", default=os.environ.get(
        "PHP_MANAGER_ROOT", "/"),
        help="sandbox root prefix (testing); default /")
    parser.add_argument("--dry-run", action="store_true", help="print what would happen, change nothing")
    parser.add_argument("--version", action="version",
                        version="php-manager 1.1 (Ubuntu+Nginx)")
    sub = parser.add_subparsers(dest="command")

    _help = {
        "inventory": "read-only: installed PHP, sites, pools, "
                     "workers, consumers",
        "discover": "read-only: supported PHP branches from "
                    "php.net (or cache with --offline)",
        "plan": "read-only: what install/switch would do",
        "dependencies": "install build dependencies via APT",
        "install": "build+install a PHP version side by side",
        "upgrade": "alias of install for a newer patch release",
        "setup-fpm": "create/repair FPM pools+unit for a version",
        "switch-cli": "point the default php CLI at a version",
        "switch-site": "switch one website to a PHP version",
        "create-site": "create a new Nginx site on a version",
        "switch-worker": "switch one worker/cron/supervisor file",
        "extensions": "list/check/enable/disable/PECL extensions",
        "tune": "apply security/performance tuning to a version",
        "backup": "snapshot managed config now",
        "backups": "read-only: list backups and disk usage",
        "prune-backups": "delete old backups (dry-run unless "
                         "--confirm PRUNE)",
        "rollback": "restore a backup (needs --confirm "
                    "ROLLBACK-<id>)",
        "recover": "recover an interrupted transaction journal",
        "retire": "keep/disable/remove an old PHP version",
        "health": "read-only: CLI/FPM/Nginx health checks",
    }

    def add(name, **kw):
        kw.setdefault("help", _help.get(name, ""))
        kw.setdefault("description", _help.get(name, ""))
        return sub.add_parser(name, **kw)

    p = add("inventory"); p.add_argument("--json", action="store_true")
    p = add("discover"); p.add_argument("--json", action="store_true")
    p.add_argument("--offline", action="store_true")
    p = add("plan"); p.add_argument("--version"); p.add_argument("--branch")
    p.add_argument("--json", action="store_true")
    p.add_argument("--offline", action="store_true",
                   help="use discovery cache only")
    p = add("dependencies"); p.add_argument("--with-nginx", action="store_true")
    p.add_argument("--confirm-third-party-apt",
                   help="TRUST-APT-<digest> confirming exact "
                        "unverified APT sources/hooks (SEC-028)")
    for name in ("install", "upgrade"):
        p = add(name)
        p.add_argument("--version"); p.add_argument("--branch")
        p.add_argument("--jobs", type=int)
        p.add_argument("--run-tests", action="store_true")
        p.add_argument("--install-deps", action="store_true")
        p.add_argument("--with-nginx", action="store_true")
        p.add_argument("--gpg-keyring")
        p.add_argument("--allow-unsupported", action="store_true")
        p.add_argument("--expected-sha256")
        p.add_argument("--switch-cli", action="store_true")
        p.add_argument("--switch-sites", action="store_true",
                       help="switch every direct-socket website")
        p.add_argument("--allow-missing-extensions", action="store_true")
        p.add_argument("--confirm-third-party-apt",
                       help="confirm exact unverified APT "
                            "sources/hooks (SEC-028)")
        p.add_argument("--allow-unconfined-build", action="store_true",
                       help="accept polling-only build limits when "
                            "cgroup enforcement is unavailable "
                            "(SEC-026)")
    p = add("setup-fpm"); p.add_argument("version")
    p.add_argument("--pools-from")
    p = add("switch-cli"); p.add_argument("version")
    p.add_argument("--allow-missing-extensions", action="store_true")
    p = add("switch-site"); p.add_argument("site"); p.add_argument("version")
    p.add_argument("--pool", default=None,
                   help="target pool (default: preserve the "
                        "site's current pool user/group)")
    p.add_argument("--verify-url")
    p.add_argument("--allow-missing-extensions", action="store_true")
    p = add("create-site"); p.add_argument("name")
    p.add_argument("--root-dir", required=True)
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--version", required=True)
    p = add("switch-worker"); p.add_argument("file"); p.add_argument("version")
    p.add_argument("--allow-missing-extensions", action="store_true")
    p = add("extensions"); p.add_argument("action",
                                          choices=["list", "check", "enable",
                                                   "disable", "pecl"])
    p.add_argument("version"); p.add_argument("extension", nargs="?")
    p.add_argument("--from-version")
    p.add_argument("--confirm",
                   help="disable requires DISABLE-EXT-<name>")
    p.add_argument("--sha256", required=False,
                   help="operator-pinned PECL tarball SHA-256 "
                        "(mandatory for pecl, SEC-029)")
    p.add_argument("--allow-unconfined-build", action="store_true",
                   help="accept polling-only build limits when "
                        "cgroup enforcement is unavailable (SEC-026)")
    p = add("tune"); p.add_argument("version")
    p.add_argument("--max-children", type=int)
    p = add("backup"); p.add_argument("--json", action="store_true")
    p = add("backups"); p.add_argument("--json", action="store_true")
    p = add("prune-backups")
    p.add_argument("--keep", type=int, default=10)
    p.add_argument("--confirm", help="confirm token, e.g. DISABLE-<version> / REMOVE-<version> / PRUNE / ROLLBACK-<backup-id> / DISABLE-EXT-<name>")
    p = add("rollback"); p.add_argument("backup_id")
    p.add_argument("--confirm", required=True,
                   help="must be ROLLBACK-<backup-id>")
    p.add_argument("--allow-legacy-backup", action="store_true",
                   help="accept a pre-schema-3 manifest (no host/"
                        "integrity binding)")
    p.add_argument("--confirm-third-party-apt")
    p = add("recover")
    p.add_argument("--confirm-third-party-apt")
    p.add_argument("--abandon", action="store_true",
                   help="give up recovery of a wedged journal "
                        "(backups kept); needs --confirm "
                        "ABANDON-<tx12>")
    p.add_argument("--confirm", help="confirm token, e.g. DISABLE-<version> / REMOVE-<version> / PRUNE / ROLLBACK-<backup-id> / DISABLE-EXT-<name>")
    p = add("retire"); p.add_argument("version")
    p.add_argument("--policy", choices=["keep", "disable", "remove"],
                   required=True)
    p.add_argument("--confirm", help="confirm token, e.g. DISABLE-<version> / REMOVE-<version> / PRUNE / ROLLBACK-<backup-id> / DISABLE-EXT-<name>")
    p.add_argument("--allow-apt-remove", action="store_true")
    p.add_argument("--mask", action="store_true")
    p.add_argument("--confirm-third-party-apt")
    p = add("health"); p.add_argument("--json", action="store_true")
    return parser


def main(argv=None):
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["_verify-scope"]:
        return _verify_scope_main(argv[1:])
    # Language precedence: --lang > saved user config > en.
    lang = saved_lang() or "en"
    lang_explicit = False
    for index, arg in enumerate(argv):
        if arg == "--lang" and index + 1 < len(argv):
            lang, lang_explicit = argv[index + 1], True
        elif arg.startswith("--lang="):
            lang, lang_explicit = arg.split("=", 1)[1], True
    if lang not in ("en", "vi"):
        print("Invalid --lang: use en or vi", file=sys.stderr)
        return 2
    parser = build_parser(lang)
    args = parser.parse_args(argv)
    if os.environ.get("PHP_MANAGER_ROOT") and args.root != "/":
        print("Warning: sandbox root active "
              f"({args.root}); PHP_MANAGER_ROOT is set in the "
              "environment", file=sys.stderr)
    read_only = args.command in ("inventory", "discover", "plan",
                                 "backups", "health") or (
        args.command == "extensions"
        and getattr(args, "action", None) in ("list", "check"))
    if args.lang and not args.dry_run and not read_only:
        save_lang(args.lang)
    m = Manager(root=args.root, lang=lang, dry_run=args.dry_run)
    m.lang_explicit = lang_explicit
    if getattr(args, "confirm_third_party_apt", None):
        m.apt_trust_token = args.confirm_third_party_apt
    m.allow_unconfined_build = getattr(
        args, "allow_unconfined_build", False)
    mutating = args.command in {
        "dependencies", "install", "upgrade", "setup-fpm", "switch-cli",
        "switch-site", "create-site", "switch-worker",
        "tune", "rollback", "retire", "backup", "recover",
        "prune-backups"} or (
        args.command == "extensions"
        and getattr(args, "action", None) in ("enable", "disable", "pecl"))
    if read_only and (m.journal_path.exists()
                      or m.journal_path.is_symlink()):
        print("Warning: an unfinished transaction journal "
              "exists; this read-only view may show a "
              "half-mutated state. Run 'recover' before "
              "mutating.", file=sys.stderr)
    try:
        if mutating and not args.dry_run:
            m.require_root_for_mutation()
            m.acquire_lock()
        if args.command is None:
            if not args.dry_run and (m.sandbox
                                     or os.geteuid() == 0):
                m.require_root_for_mutation()
                m.acquire_lock()
                m.preflight_mutating()
            else:
                print("Read-only menu (not root): inventory/health "
                      "work; mutating actions will refuse. Run "
                      "with sudo for changes.")
            return interactive(m)
        if args.command == "inventory":
            data = m.inventory()
            print(json.dumps(data, indent=2, ensure_ascii=False)
                  if args.json else "", end="")
            if not args.json:
                print_inventory(m, data)
        elif args.command == "discover":
            rows, queried = m.discover(offline=args.offline)
            installed = {r["version"] for r in m.installed()}
            if args.json:
                print(json.dumps({"queried_at": queried, "releases": rows},
                                 indent=2))
            else:
                print(m.t("discover_title", time=queried))
                for row in rows:
                    mark = m.t("installed") if row["version"] in installed \
                        else m.t("available")
                    print(f"PHP {row['version']} branch={row['branch']} "
                          f"date={row['date']} [{mark}] "
                          f"sha256={row['sha256']}")
        elif args.command == "plan":
            release, _ = m.find_release(args.version, args.branch,
                                        offline=args.offline)
            plan = make_plan(m, release)
            if args.json:
                print(json.dumps(plan, indent=2, ensure_ascii=False))
            else:
                print(m.t("plan_title"))
                print(json.dumps(plan, indent=2, ensure_ascii=False))
        elif args.command == "dependencies":
            install_dependencies(m, with_nginx=args.with_nginx)
        elif args.command in ("install", "upgrade"):
            if args.install_deps:
                require_apt_trust(m, "dependency install")
            release, _ = m.find_release(args.version, args.branch)
            if m.find_installed(release["version"]):
                print(f"PHP {release['version']} already installed.")
                with journaled_mutation(m, "setup-fpm"):
                    setup_fpm(m, release["version"])
            else:
                install_php(m, release, jobs=args.jobs,
                            run_tests=args.run_tests,
                            install_deps=args.install_deps,
                            with_nginx=args.with_nginx,
                            gpg_keyring=args.gpg_keyring,
                            allow_unsupported=args.allow_unsupported,
                            expected_sha256=args.expected_sha256)
            if args.switch_cli and not args.dry_run:
                with journaled_mutation(m, "switch-cli"):
                    switch_cli(m, release["version"],
                               allow_missing=args.allow_missing_extensions)
            if args.switch_sites:
                if args.dry_run:
                    for site in m.parse_sites():
                        print(f"  [dry-run] switch site "
                              f"{site['server_name']} to "
                              f"{release['version']} preserving pool")
                else:
                    switch_all_sites(
                        m, release["version"],
                        allow_missing=args.allow_missing_extensions)
        elif args.command == "setup-fpm":
            m.preflight_mutating()
            with journaled_mutation(m, "setup-fpm"):
                setup_fpm(m, args.version, pools_from=args.pools_from)
        elif args.command == "switch-cli":
            m.preflight_mutating()
            with journaled_mutation(m, "switch-cli"):
                switch_cli(m, args.version,
                           allow_missing=args.allow_missing_extensions)
        elif args.command == "switch-site":
            _extra = tuple(
                site["real_file"] for site in m.parse_sites()
                if args.site in site["server_name"].split())
            with journaled_mutation(m, "switch-site",
                                    extra_paths=_extra):
                switch_site(m, args.site, args.version, pool=args.pool,
                            allow_missing=args.allow_missing_extensions,
                            verify_url=args.verify_url)
        elif args.command == "create-site":
            _docroot = m.p(args.root_dir)
            if _docroot.is_dir() and any(_docroot.iterdir()):
                raise ManagerError(
                    f"Docroot {args.root_dir} already exists "
                    "and is not empty; refusing before any "
                    "snapshot", 3)
            with journaled_mutation(
                    m, "create-site",
                    extra_paths=(args.root_dir,
                                 args.root_dir.rstrip("/")
                                 + "/index.php")):
                create_site(m, args.name, args.root_dir, args.port,
                            args.version)
        elif args.command == "switch-worker":
            with journaled_mutation(m, "switch-worker"):
                switch_worker(m, args.file, args.version,
                              allow_missing=args.allow_missing_extensions)
        elif args.command == "extensions":
            if args.action == "list":
                print(", ".join(m.extensions(args.version)))
            elif args.action == "check":
                if not args.from_version:
                    parser.error("extensions check needs --from-version")
                missing = m.missing_extensions(args.from_version, args.version)
                print(m.t("missing_extensions", list=", ".join(missing))
                      if missing else m.t("no_missing_extensions"))
                return 3 if missing else 0
            elif args.action in ("enable", "disable"):
                if not args.extension:
                    parser.error("extension name required")
                if args.action == "disable" and not args.dry_run \
                        and args.confirm != \
                        f"DISABLE-EXT-{args.extension.lower()}":
                    raise ManagerError(
                        "Disabling an extension restarts FPM and "
                        "can break sites using it; confirm with "
                        f"--confirm DISABLE-EXT-"
                        f"{args.extension.lower()}", 3)
                m.preflight_mutating()
                with journaled_mutation(m, "extension"):
                    set_extension(m, args.version, args.extension,
                                  args.action == "enable")
            elif args.action == "pecl":
                if not args.extension:
                    parser.error("extension name required")
                validate_pecl_request(args.extension, args.sha256)
                m.preflight_mutating()
                with journaled_mutation(m, "pecl"):
                    install_pecl(m, args.version, args.extension,
                                 expected_sha256=args.sha256)
        elif args.command == "tune":
            m.preflight_mutating()
            with journaled_mutation(m, "tune"):
                apply_tune(m, args.version,
                           max_children=args.max_children)
        elif args.command == "backup":
            if not args.dry_run and (m.journal_path.exists()
                                     or m.journal_path.is_symlink()):
                raise ManagerError(
                    "Unfinished transaction journal exists; run "
                    "'php-manager recover' before taking a manual "
                    "backup of a half-mutated state", 3)
            backup = Backup(m, "manual")
            for path in ("/etc/nginx", "/etc/php", "/etc/systemd/system",
                         "/etc/supervisor", "/etc/cron.d"):
                target = m.p(path)
                if target.exists():
                    backup.snapshot(target)
            backup.snapshot_alternatives()
            if not m.sandbox and not m.dry_run:
                backup.snapshot_service("nginx.service")
                for row in m.installed():
                    if row["verified"]:
                        backup.snapshot_service(m.unit_name(row["version"]))
                scope = sorted({
                    pkg["name"] for branch in {
                        branch_of(row["version"])
                        for row in m.installed() if row["verified"]}
                    for pkg in apt_php_packages(m, branch)})
                if scope:
                    backup.snapshot_apt_state(scope)
            backup_id = backup.save()
            if args.dry_run:
                print(json.dumps({"id": None, "dry_run": True})
                      if args.json else
                      "[dry-run] no backup created")
            else:
                print(json.dumps({"id": backup_id}) if args.json
                      else m.t("backup_created", id=backup_id))
        elif args.command == "backups":
            rows = list_backups(m)
            if args.json:
                print(json.dumps(rows, indent=2))
            else:
                for row in rows:
                    print(row["id"], row.get("created_at", ""),
                          f"{row.get('size_bytes', 0) // MIB} MiB")
                usage = backup_usage(m)
                print(f"Total: {usage['count']} backup(s), "
                      f"{usage['total_bytes'] // MIB} MiB"
                      + (" (WARNING: over half of free disk; "
                         "consider prune-backups)" if usage["warn"]
                         else ""))
        elif args.command == "prune-backups":
            prune_backups(m, keep=args.keep, confirm=args.confirm)
        elif args.command == "rollback":
            if args.confirm != f"ROLLBACK-{args.backup_id}":
                raise ManagerError(m.t("err_confirm"), 3)
            restore_backup(m, args.backup_id,
                           allow_legacy=args.allow_legacy_backup)
            print(m.t("rollback_done", id=args.backup_id))
        elif args.command == "recover":
            if args.abandon:
                abandon_journal(m, confirm=args.confirm)
            else:
                recover_transaction(m)
        elif args.command == "retire":
            if args.policy == "disable" and not args.dry_run \
                    and args.confirm != f"DISABLE-{args.version}":
                raise ManagerError(
                    "retire disable stops the FPM service; "
                    f"confirm with --confirm DISABLE-{args.version}",
                    3)
            if args.policy == "keep":
                retire_old(m, args.version, "keep")
            elif args.policy == "remove" and not m.is_managed(
                    args.version):
                # APT remove journals itself (APT transaction).
                retire_old(m, args.version, args.policy,
                           confirm=args.confirm,
                           allow_apt_remove=args.allow_apt_remove,
                           mask=args.mask)
            else:
                extra = [str(m.prefix(args.version))] \
                    if m.is_managed(args.version) else []
                with journaled_mutation(m, "retire",
                                        extra_paths=extra):
                    retire_old(m, args.version, args.policy,
                               confirm=args.confirm,
                               allow_apt_remove=args.allow_apt_remove,
                               mask=args.mask)
        elif args.command == "health":
            report = health(m)
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                for check in report["checks"]:
                    print(("OK  " if check["ok"] else "FAIL")
                          + f" {check['name']} {check['detail']}")
                print(m.t("info_health_ok" if report["ok"]
                          else "info_health_warn"))
            return 0 if report["ok"] else 4
        if mutating and not args.dry_run and not m.sandbox:
            try:
                usage = backup_usage(m)
            except Exception:
                usage = {"warn": False}
            if usage["warn"]:
                print(f"Warning: backups total "
                      f"{usage['total_bytes'] // MIB} MiB "
                      f"({usage['count']} backups), over half the "
                      "free disk. Consider: prune-backups "
                      "--keep 10 (dry-run first).", file=sys.stderr)
        return 0
    except ManagerError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"error": str(exc),
                              "code": exc.code}))
        print(m.t("failed", error=str(exc)), file=sys.stderr)
        return exc.code
    except OSError as exc:
        # Disk full / permission errors are the common real-host
        # failure class; never a bare traceback.
        message = (f"{exc}. Check disk space and permissions; "
                   "if a transaction journal exists, run "
                   "'recover' before mutating again.")
        if getattr(args, "json", False):
            print(json.dumps({"error": message, "code": 4}))
        print(m.t("failed", error=message), file=sys.stderr)
        return 4
    except (EOFError, KeyboardInterrupt):
        print(m.t("cancelled"), file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
