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
import base64
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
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
    "libldap2-dev", "libffi-dev", "libtidy-dev", "libpq-dev",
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
    ("--with-freetype", False, None),
    ("--with-readline", False, "readline"),
    ("--with-sodium", False, "sodium"),
    ("--with-password-argon2", False, None), ("--with-bz2", False, "bz2"),
    ("--with-gmp", False, "gmp"), ("--with-xsl", False, "xsl"),
    ("--with-ldap", False, "ldap"), ("--with-ffi", False, "ffi"),
    ("--with-tidy", False, "tidy"), ("--enable-opcache", False, "opcache"),
    ("--enable-ftp", False, "ftp"), ("--with-iconv", False, "iconv"),
]
PANEL_MARKERS = ["/usr/local/cpanel", "/etc/psa", "/usr/local/directadmin",
                 "/usr/local/hestia", "/www/server/panel", "/usr/local/CyberCP",
                 "/etc/cloudpanel", "/usr/local/ispconfig",
                 "/etc/webmin", "/usr/local/runcloud", "/etc/gridpane"]
SERVICE_COMMANDS = {"systemctl", "nginx", "apt-get", "update-alternatives",
                    "supervisorctl", "dpkg-query", "dpkg", "apt-cache"}
BACKUP_ID_RE = re.compile(r"\d{8}T\d{6}-[a-z][a-z-]*-\d+\Z")
UNIT_RE = re.compile(r"[A-Za-z0-9_.@-]+\.(?:service|socket|timer|target)\Z")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9+.-]*\Z")
PACKAGE_VERSION_RE = re.compile(r"[0-9][0-9A-Za-z.+:~-]*\Z")
SITE_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?\Z")
POOL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")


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
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "php-manager" / "config.json"


def saved_lang():
    try:
        data = json.loads(user_config_path().read_text(encoding="utf-8"))
        if data.get("lang") in ("en", "vi"):
            return data["lang"]
    except (OSError, ValueError):
        pass
    return None


def save_lang(lang):
    path = user_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"lang": lang}) + "\n", encoding="utf-8")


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


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://www.php.net/"):
            raise ManagerError(f"Refusing redirect outside php.net: {newurl}", 5)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_json(url, timeout=20):
    if not url.startswith("https://www.php.net/"):
        raise ManagerError(f"Refusing non-php.net URL: {url}", 5)
    opener = urllib.request.build_opener(_HttpsOnlyRedirect)
    request = urllib.request.Request(url, headers={"User-Agent": "php-manager/1.0"})
    with opener.open(request, timeout=timeout) as response:
        raw = response.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ManagerError("php.net response too large", 5)
    return json.loads(raw.decode("utf-8"))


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
                         max_size=None):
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
    try:
        with os.fdopen(fd, "wb") as out:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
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
    for path, needed, label in items:
        if not needed:
            continue
        probe = _space_probe(path)
        device = probe.stat().st_dev
        slot = by_device.setdefault(
            device, {"probe": probe, "needed": 0, "labels": []})
        slot["needed"] += int(needed)
        slot["labels"].append(label)
    reserve = 64 * 1024 * 1024
    for slot in by_device.values():
        free = shutil.disk_usage(slot["probe"]).free
        if free < slot["needed"] + reserve:
            raise ManagerError(
                "Insufficient disk space for "
                + ", ".join(slot["labels"])
                + f": need {(slot['needed'] + reserve) / 1024 ** 3:.2f} "
                f"GiB free on {slot['probe']}, have "
                f"{free / 1024 ** 3:.2f} GiB", 3)
    return by_device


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
        return bytes.fromhex(key_path.read_text().strip())
    if not create:
        return None
    manager.ensure_state_dirs()
    key = secrets.token_bytes(32)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | os.O_NOFOLLOW, 0o600)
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
        self.id = f"{stamp}-{operation}-{os.getpid()}"
        self.operation = operation
        self.dir = manager.backup_root / self.id
        self.entries = []
        self._seen = set()
        self._space_items = []  # SEC-013 aggregate per device

    def _ensure(self):
        if self.m.dry_run:
            return
        self.m.ensure_state_dirs()
        for directory in (self.dir, self.dir / "files"):
            if directory.is_symlink():
                raise ManagerError(f"Refusing symlinked backup dir: {directory}", 4)
            directory.mkdir(parents=True, exist_ok=True)
            directory.chmod(0o700)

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
                try:
                    # SEC-014: verified copy, checksum after copy.
                    copy_stream_verified(path, copy,
                                         expected_sha256=file_digest(path))
                except PermissionError:
                    self.m.run(["cp", "-a", "--", str(path), str(copy)],
                               privileged=True)
                    self.m.run(["chown", f"{os.getuid()}:{os.getgid()}",
                                str(copy)], privileged=True)
                    if file_digest(copy) != file_digest(path):
                        copy.unlink(missing_ok=True)
                        raise ManagerError(
                            f"Backup copy checksum mismatch for {path}", 4)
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
        if not any(e.get("kind") == "service" and e.get("unit") == unit
                   for e in self.entries):
            self.entries.append({"kind": "service", "unit": unit,
                                 **self.m.service_state(unit)})

    def snapshot_alternatives(self):
        if not any(e.get("kind") == "alternatives" for e in self.entries):
            self.entries.append({"kind": "alternatives",
                                 "target": self.m.alternatives_target()})

    def record_apt_removed(self, packages):
        # packages: [{"name": ..., "version": ...}] exact pins (SEC-004).
        self.entries.append({"kind": "apt_removed", "packages": packages})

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
        tmp = self.dir / ".manifest.json.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | os.O_NOFOLLOW, 0o600)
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

def _is_mutating_command(cmd):
    """Commands that must never execute under --dry-run (SEC-005)."""
    if not cmd:
        return False
    name = Path(cmd[0]).name
    args = cmd[1:]
    if name == "systemctl":
        return bool(args) and args[0] not in (
            "is-active", "is-enabled", "is-system-running", "show",
            "status", "cat")
    if name == "apt-get":
        return any(a in ("install", "remove", "purge", "update", "upgrade",
                         "dist-upgrade", "autoremove") for a in args) \
            and "-s" not in args and "--simulate" not in args
    if name == "update-alternatives":
        return any(a in ("--install", "--set", "--remove", "--auto")
                   for a in args)
    if name in ("rm", "cp", "mv", "ln", "install", "chown", "chmod",
                "mkdir", "rmdir", "touch", "tee", "supervisorctl"):
        return True
    if name == "nginx":
        return "-t" not in args and "-T" not in args
    return False


class Manager:
    def __init__(self, root="/", lang="en", dry_run=False):
        self.root = Path(root)
        self.sandbox = str(self.root) != "/"
        self.lang = lang
        self.catalogs = load_catalogs()
        self.dry_run = dry_run
        self._lock_handle = None
        self.commands_run = []  # for tests / audit, argv only, no secrets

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
        if self.is_managed(version):
            if pool == "www":
                return f"/run/php-src-{version}/fpm.sock"
            return f"/run/php-src-{version}/{pool}.sock"
        return f"/run/php/php{branch_of(version)}-fpm.sock"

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
        if self.sandbox and Path(cmd[0]).name in SERVICE_COMMANDS:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        argv = cmd
        if privileged and not self.sandbox and os.geteuid() != 0:
            argv = ["sudo", "--"] + cmd
        if env is None and privileged and not self.sandbox:
            env = {k: v for k, v in os.environ.items()
                   if k not in ("LD_PRELOAD", "LD_LIBRARY_PATH",
                                "APT_CONFIG", "PHP_INI_SCAN_DIR", "PHPRC")}
            env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:" \
                          "/usr/bin:/sbin:/bin"
        result = subprocess.run(
            argv, cwd=cwd, env=env,
            timeout=timeout if timeout is not None else 3600,
            input=input_text, text=True, capture_output=capture)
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
        path = Path(path)
        if mode & 0o7000:
            raise ManagerError(f"Refusing setuid/setgid mode for {path}", 4)
        if self.dry_run:
            print(f"  [dry-run] write {path}")
            return
        if self.sandbox or os.geteuid() == 0:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.parent.is_symlink() and not self.sandbox:
                # Writing through a symlinked system dir is how a planted
                # link redirects a privileged write; refuse on real hosts.
                raise ManagerError(
                    f"Refusing write through symlinked dir: {path.parent}", 4)
            fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                            prefix=".php-manager-")
            try:
                with os.fdopen(fd, "wb") as handle:
                    write_all(handle.fileno(), content.encode("utf-8"))
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(tmp_name, mode)
                # SEC-014: verify bytes before the atomic replace.
                if Path(tmp_name).read_bytes() != content.encode("utf-8"):
                    raise ManagerError(
                        f"Partial write detected for {path}", 4)
                os.replace(tmp_name, path)  # atomic; never follows symlink
                fsync_dir(path.parent)
            except BaseException:
                Path(tmp_name).unlink(missing_ok=True)
                raise
            return
        # SEC-012: sudo path gets the same verification as root:
        # install to a temp name beside the target, checksum it, then
        # rename atomically and checksum the result.
        with tempfile.NamedTemporaryFile("wb", delete=False) as tmp:
            write_all(tmp.fileno(), content.encode("utf-8"))
            tmp.flush()
            os.fsync(tmp.fileno())
            tmp_path = tmp.name
        staged = path.parent / f".{path.name}.php-manager-{os.getpid()}"
        try:
            digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
            self.run(["install", "-D", "-m", oct(mode)[2:], tmp_path,
                      str(staged)], privileged=True)
            self._verify_privileged_file(staged, digest)
            self.run(["mv", "--", str(staged), str(path)],
                     privileged=True)
            self._verify_privileged_file(path, digest)
        except BaseException:
            self.run(["rm", "-f", "--", str(staged)], privileged=True,
                     check=False, capture=True)
            raise
        finally:
            os.unlink(tmp_path)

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
        path = Path(path)
        if not is_within(path, self.root) \
                or path.resolve(strict=False) == Path(self.root).resolve(
                    strict=False) \
                or len(path.resolve(strict=False).relative_to(
                    Path(self.root).resolve(strict=False)).parts) < 2:
            raise ManagerError(f"Refusing to remove unsafe path: {path}", 4)
        if self.dry_run:
            print(f"  [dry-run] remove {path}")
            return
        if self.sandbox or os.geteuid() == 0:
            if path.is_symlink() or path.is_file():
                path.unlink()
            elif path.is_dir():
                shutil.rmtree(path)
        else:
            self.run(["rm", "-rf", "--", str(path)], privileged=True)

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
                if info.st_mode & 0o022 and not self.sandbox:
                    raise ManagerError(
                        f"State dir is group/world-writable: {directory}", 4)
                continue
            if self.sandbox or os.geteuid() == 0:
                directory.mkdir(parents=True, exist_ok=True)
                directory.chmod(0o700)
            else:
                self.run(["install", "-d", "-m", "0700", "-o",
                          os.environ.get("USER", str(os.getuid())),
                          str(directory)], privileged=True)

    def acquire_lock(self):
        if self.dry_run:
            return
        self.ensure_state_dirs()
        fd = os.open(self.state_dir / "lock",
                     os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        handle = os.fdopen(fd, "a+")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            handle.close()
            raise ManagerError(self.t("err_lock"), 3)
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
            fd = os.open(log_path, os.O_WRONLY | os.O_CREAT
                         | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(line)
        except OSError:
            pass

    # -- transaction journal (SEC-010 kill recovery) -------------------
    @property
    def journal_path(self):
        return self.state_dir / "rollback-journal.json"

    def write_journal(self, data):
        if self.dry_run:
            return
        self.ensure_state_dirs()
        tmp = self.state_dir / ".rollback-journal.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                     | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as handle:
            write_all(handle.fileno(),
                      (json.dumps(data, indent=2) + "\n").encode())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.journal_path)
        fsync_dir(self.state_dir)

    def read_journal(self):
        if self.journal_path.is_symlink() or not self.journal_path.exists():
            return None
        info = self.journal_path.lstat()
        if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o077:
            raise ManagerError("Rollback journal has unsafe owner/mode", 4)
        try:
            data = json.loads(self.journal_path.read_text())
        except ValueError as exc:
            raise ManagerError(f"Corrupt rollback journal: {exc}", 4)
        if not isinstance(data, dict) or data.get("host_id") != \
                host_identity(self):
            raise ManagerError("Rollback journal is for a different host", 4)
        return data

    def clear_journal(self):
        if self.dry_run:
            return
        self.journal_path.unlink(missing_ok=True)
        fsync_dir(self.state_dir)

    # -- preflight ------------------------------------------------------
    def os_release(self):
        data = {}
        try:
            for line in self.p("/etc/os-release").read_text().splitlines():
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
                          check=False, capture=True)
        return result.stdout.strip() in ("running", "degraded")

    def preflight_mutating(self, need_nginx=False):
        self.check_ubuntu()
        self.check_no_panel()
        # SEC-010: an unfinished rollback transaction must be recovered
        # before any new mutation, never silently layered over.
        if not self.dry_run and self.journal_path.exists() \
                and not getattr(self, "_recovering", False):
            raise ManagerError(
                "Unfinished rollback transaction found; run "
                "'php-manager recover' before mutating anything", 3)
        if need_nginx and not self.nginx_present():
            raise ManagerError(self.t("err_nginx_missing"), 3)
        if not self.systemd_running():
            print(self.t("warn_no_systemd"))

    def nginx_present(self):
        return (self.p("/etc/nginx/nginx.conf").exists()
                or shutil.which("nginx") is not None and not self.sandbox)

    # -- discovery ------------------------------------------------------
    def discover(self, offline=False):
        cache = self.state_dir / "discovery-cache.json"
        if offline:
            try:
                if cache.is_symlink():
                    raise ValueError("cache is a symlink")
                data = json.loads(cache.read_text(encoding="utf-8"))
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
                return rows, str(data["queried_at"]) + " (cache)"
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise ManagerError(
                    self.t("err_discovery", error=f"no cache: {exc}"), 5)
        try:
            rows = parse_active(fetch_json(ACTIVE_URL))
        except ManagerError:
            raise
        except Exception as exc:  # network / schema: fail closed
            raise ManagerError(self.t("err_discovery", error=str(exc)), 5)
        queried = datetime.now(timezone.utc).isoformat()
        if not self.dry_run:
            try:
                self.ensure_state_dirs()
                if not cache.is_symlink():
                    fd, tmp_name = tempfile.mkstemp(
                        dir=str(cache.parent), prefix=".discovery-")
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        handle.write(json.dumps(
                            {"queried_at": queried, "releases": rows},
                            indent=2))
                    os.replace(tmp_name, cache)
            except OSError:
                pass
        return rows, queried

    def find_release(self, version=None, branch=None):
        rows, queried = self.discover()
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
                        meta = json.loads(marker.read_text(encoding="utf-8"))
                        version = meta["version"]
                        # Marker must agree with the directory name and
                        # be owned by root/the invoker, not planted.
                        if not VERSION_RE.fullmatch(str(version)) \
                                or prefix.name != f"php-{version}" \
                                or marker.lstat().st_uid not in (0, os.geteuid()) \
                                or binary.lstat().st_uid not in (0, os.geteuid()) \
                                or binary.lstat().st_mode & 0o022:
                            raise ValueError("untrusted marker")
                    except (OSError, ValueError, KeyError):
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
                if not self._dpkg_owned(binary):
                    continue
                version = self._php_version_of(binary)
                if version:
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
                          check=False, capture=True)
        for line in result.stdout.splitlines():
            if line.startswith("Value:"):
                return line.split(":", 1)[1].strip()
        return None

    def default_cli(self):
        target = self.alternatives_target()
        binary = target or (str(self.p("/usr/bin/php"))
                            if self.p("/usr/bin/php").exists() else None)
        version = None
        if binary:
            for row in self.installed():
                if row["binary"] == binary or (
                        row["kind"] == "managed"
                        and binary.startswith(row["prefix"])):
                    version = row["version"]
            if version is None and Path(binary).exists():
                version = self._php_version_of(binary)
        return {"binary": binary, "version": version}

    def extensions(self, version):
        row = self.find_installed(version)
        if not row:
            raise ManagerError(self.t("err_not_installed", version=version), 3)
        # List with the version's own ini scan dir so enabled shared
        # extensions (PECL) are visible; -n would hide them and make
        # enable-verification always fail. Env is pinned to the
        # managed/APT config tree, never inherited PHPRC.
        env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:"
               "/usr/bin:/sbin:/bin"}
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
        pools = []
        candidates = []
        etc_php = self.p("/etc/php")
        if etc_php.is_dir():
            candidates += list(etc_php.glob("*/fpm/pool.d/*.conf"))
        opt = self.p("/opt")
        if opt.is_dir():
            candidates += list(opt.glob("php-*/etc/pool.d/*.conf"))
        for conf in sorted(candidates):
            text = conf.read_text(encoding="utf-8", errors="replace")
            name = re.search(r"^\[([^\]]+)\]", text, re.M)
            listen = re.search(r"^listen\s*=\s*(\S+)", text, re.M)
            user = re.search(r"^user\s*=\s*(\S+)", text, re.M)
            # Attribute the pool to its PHP version from the config
            # path, so custom socket names still map to a consumer.
            pool_version = None
            match = re.search(r"/opt/php-(\d+\.\d+\.\d+)/", str(conf)) \
                or re.search(r"/etc/php/(\d+\.\d+)/", str(conf))
            if match:
                pool_version = match.group(1)
            pools.append({"file": str(conf),
                          "name": name.group(1) if name else conf.stem,
                          "listen": listen.group(1) if listen else None,
                          "user": user.group(1) if user else None,
                          "version": pool_version})
        return pools

    def parse_sites(self):
        sites = []
        enabled = self.p("/etc/nginx/sites-enabled")
        files = []
        if enabled.is_dir():
            files = [f for f in sorted(enabled.iterdir())
                     if f.is_file() or f.is_symlink()]
        confd = self.p("/etc/nginx/conf.d")
        if confd.is_dir():
            files += sorted(confd.glob("*.conf"))
        for entry in files:
            real = Path(os.path.realpath(entry))
            if not is_within(real, self.p("/etc/nginx")):
                continue  # symlinked site escaping nginx config tree
            try:
                text = real.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for block in server_blocks(strip_nginx_comments(text)):
                name = re.search(r"server_name\s+([^;]+);", block)
                root = re.search(r"^\s*root\s+([^;]+);", block, re.M)
                passes = re.findall(r"fastcgi_pass\s+([^;]+);", block)
                passes += ["unix:" + sock for sock in re.findall(
                    r"server\s+unix:([^;\s]+)", text)]
                server_name = name.group(1).strip() if name else entry.name
                docroot = root.group(1).strip() if root else None
                composer_php = None
                if docroot and re.fullmatch(r"/[A-Za-z0-9_./-]+", docroot) \
                        and ".." not in Path(docroot).parts:
                    composer = self.p(docroot) / "composer.json"
                    try:
                        data = json.loads(composer.read_text(encoding="utf-8"))
                        composer_php = (data.get("require") or {}).get("php")
                    except (OSError, ValueError):
                        pass
                sites.append({"file": str(entry), "real_file": str(real),
                              "server_name": server_name, "root": docroot,
                              "fastcgi_pass": passes,
                              "composer_php": composer_php})
        return sites

    def parse_workers(self):
        workers = []
        locations = []
        systemd_dir = self.p("/etc/systemd/system")
        if systemd_dir.is_dir():
            locations += [(f, "systemd") for f in sorted(
                systemd_dir.glob("*.service"))
                if not re.match(r"php(-src)?[\d.]*-fpm\.service", f.name)
                and f.name != "nginx.service"]
        supervisor = self.p("/etc/supervisor")
        if supervisor.is_dir():
            locations += [(f, "supervisor")
                          for f in sorted(supervisor.rglob("*.conf"))]
        cron_d = self.p("/etc/cron.d")
        if cron_d.is_dir():
            locations += [(f, "cron") for f in sorted(cron_d.iterdir())
                          if f.is_file()]
        for extra, kind in ((self.p("/etc/crontab"), "cron"),):
            if extra.exists():
                locations.append((extra, kind))
        spool = self.p("/var/spool/cron/crontabs")
        if spool.is_dir():
            locations += [(f, "cron") for f in sorted(spool.iterdir())
                          if f.is_file()]
        for path, kind in locations:
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            refs = php_refs(text)
            if refs:
                workers.append({"file": str(path), "kind": kind,
                                "refs": refs})
        return workers

    def consumers_of(self, version):
        """Everything still pointing at this PHP version."""
        consumers = []
        row = self.find_installed(version)
        branch = branch_of(version)
        sockets = {self.socket_path(version)}
        for pool in self.parse_pools():
            if pool["listen"] and (
                    pool.get("version") in (version, branch)
                    or f"php{branch}" in pool["listen"]
                    or f"php-src-{version}" in pool["listen"]):
                sockets.add(pool["listen"])
        for site in self.parse_sites():
            for target in site["fastcgi_pass"]:
                clean = target.replace("unix:", "")
                if clean in sockets or f"php{branch}-fpm" in clean \
                        or f"php-src-{version}" in clean:
                    consumers.append(f"site:{site['server_name']}")
        for worker in self.parse_workers():
            for ref in worker["refs"]:
                if ref == version or ref == branch or (
                        ref == "default"
                        and self.default_cli()["version"] == version):
                    consumers.append(f"{worker['kind']}:{worker['file']}")
                    break
        if self.default_cli()["version"] == version:
            consumers.append("cli:default")
        return sorted(set(consumers))

    def inventory(self):
        installed = []
        for row in self.installed():
            entry = dict(row)
            if row["verified"]:
                try:
                    entry["extensions"] = self.extensions(row["version"])
                except ManagerError:
                    entry["extensions"] = []
                entry["unit"] = self.unit_name(row["version"])
                entry["socket"] = self.socket_path(row["version"])
                entry["consumers"] = self.consumers_of(row["version"])
            installed.append(entry)
        return {"os": self.os_release(), "default_cli": self.default_cli(),
                "installed": installed, "pools": self.parse_pools(),
                "sites": self.parse_sites(), "workers": self.parse_workers(),
                "nginx": self.nginx_present()}

    def service_state(self, unit):
        if self.sandbox or not self.systemd_running():
            return {"active": None, "enabled": None, "masked": False}
        active = self.run(["systemctl", "is-active", unit], check=False,
                          capture=True).stdout.strip()
        enabled = self.run(["systemctl", "is-enabled", unit], check=False,
                           capture=True).stdout.strip()
        return {"active": active == "active",
                "enabled": enabled in ("enabled", "static"),
                "masked": enabled == "masked"}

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

    def nginx_test_and_reload(self):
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
        result = self.run(["systemctl", "reload", "nginx"],
                          privileged=True, check=False, capture=True)
        if result.returncode != 0:
            raise ManagerError(
                "nginx reload failed: "
                + (result.stderr or result.stdout or "")[-1000:])


def strip_nginx_comments(text):
    lines = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        # Inline comments after a directive terminator.
        lines.append(re.sub(r";\s*#.*$", ";", line))
    return "\n".join(lines)


def server_blocks(text):
    """Split nginx config into server { ... } blocks (brace aware)."""
    blocks = []
    for match in re.finditer(r"\bserver\s*\{", text):
        depth, index = 1, match.end()
        while index < len(text) and depth:
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
            index += 1
        blocks.append(text[match.start():index])
    return blocks


def php_refs(text):
    """PHP versions referenced by a worker/cron/supervisor file."""
    refs = []
    for match in re.finditer(r"/opt/php-(\d+\.\d+\.\d+)/bin/php", text):
        refs.append(match.group(1))
    for match in re.finditer(r"/usr/bin/php(\d+\.\d+)\b", text):
        refs.append(match.group(1))
    if re.search(r"(?<![\w/.-])(?:/usr/bin/php|php)(?![\w.-])", text) \
            and not refs:
        refs.append("default")
    elif re.search(r"/usr/bin/php(?![\d.])", text):
        refs.append("default")
    return sorted(set(refs))


# ---------------------------------------------------------------------------
# Operations (methods added to Manager below via subclass-free assignment is
# avoided; these are plain functions taking the manager for testability).
# ---------------------------------------------------------------------------

def _validate_metadata_fields(meta, label):
    """SEC-009/011: structural validation of captured metadata."""
    if not isinstance(meta, dict):
        raise ManagerError(f"Backup metadata invalid: {label}", 4)
    mode = meta.get("mode")
    if not isinstance(mode, str) or not re.fullmatch(r"0o[0-7]{3,4}", mode) \
            or int(mode, 8) & 0o7000:
        raise ManagerError(f"Backup mode invalid: {label}", 4)
    for field in ("uid", "gid"):
        if not isinstance(meta.get(field), int) or meta[field] < 0 \
                or meta[field] > 2 ** 32 - 1:
            raise ManagerError(f"Backup ownership invalid: {label}", 4)
    if not isinstance(meta.get("mtime_ns"), int) or meta["mtime_ns"] < 0:
        raise ManagerError(f"Backup mtime invalid: {label}", 4)
    xattrs = meta.get("xattrs") or {}
    if not isinstance(xattrs, dict) or len(xattrs) > 64:
        raise ManagerError(f"Backup xattrs invalid: {label}", 4)
    for name, encoded in xattrs.items():
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", name) \
                or name.startswith(("security.", "trusted.")) \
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
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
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
            f"Unsupported backup schema {schema!r}; legacy backups "
            "need --allow-legacy-backup", 4)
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
            rel = "/" + str(path.resolve(strict=False).relative_to(root)) \
                if m.sandbox else str(path)
            allowed = ("/etc/nginx/", "/etc/php/", "/etc/supervisor/",
                       "/etc/cron.d/", "/var/www/", "/opt/php-")
            if not (rel.startswith(allowed)
                    or rel in ("/etc/crontab", "/usr/local/bin/php",
                               "/etc/nginx", "/etc/php",
                               "/etc/systemd/system", "/etc/supervisor",
                               "/etc/cron.d")
                    or re.fullmatch(
                        r"/etc/systemd/system/[A-Za-z0-9_.@-]+\.service",
                        rel)):
                raise ManagerError(
                    f"Backup path not in restore allowlist: {raw}", 4)
            if rel in ("/etc/passwd", "/etc/shadow", "/etc/sudoers") \
                    or "/.ssh/" in rel:
                raise ManagerError(f"Backup path forbidden: {raw}", 4)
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
                    _validate_metadata_fields(entry, raw)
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
                        or int(mode, 8) & 0o7000:
                    raise ManagerError("Backup mode invalid", 4)
                for field in ("uid", "gid"):
                    if field in entry and (not isinstance(entry[field], int)
                                           or entry[field] < 0):
                        raise ManagerError("Backup ownership invalid", 4)
                if schema == 3:
                    _validate_metadata_fields(entry, raw)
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
            prepared.append((entry, None, None))
        elif kind == "apt_removed":
            if "apt_removed" in seen_kinds:
                raise ManagerError("Duplicate backup apt entry", 4)
            seen_kinds.add("apt_removed")
            packages = entry.get("packages")
            if not isinstance(packages, list) or len(packages) > 1000:
                raise ManagerError("Backup apt packages invalid", 4)
            for pkg in packages:
                if isinstance(pkg, dict):
                    name, version = pkg.get("name"), pkg.get("version")
                else:  # legacy V1 manifests: names only, still validated
                    name, version = pkg, None
                if not isinstance(name, str) or not PACKAGE_RE.fullmatch(name) \
                        or not name.startswith("php"):
                    raise ManagerError(f"Backup apt package invalid: {name!r}", 4)
                if version is not None and (not isinstance(version, str)
                        or not PACKAGE_VERSION_RE.fullmatch(version)):
                    raise ManagerError("Backup apt version invalid", 4)
            prepared.append((entry, None, None))
        else:
            raise ManagerError(f"Unknown backup entry kind: {kind!r}", 4)
    return backup_dir, manifest, prepared


def restore_backup(m, backup_id, allow_legacy=False, _inject_failure=None,
                   _is_recovery=False):
    """SEC-001/003/007/008/009/010/011/013: validate everything first,
    snapshot the pre-rollback state, journal the transaction (kill
    recovery), stage beside destinations, swap atomically, restore
    full metadata, verify services/nginx/apt, and on any failure after
    swaps began automatically recover the pre-rollback state. Never
    report success when a step failed."""
    _backup_dir, manifest, prepared = _validate_backup(
        m, backup_id, allow_legacy=allow_legacy)
    if m.dry_run:
        for entry, path, _copy in prepared:
            print(f"  [dry-run] restore {entry.get('kind')} "
                  f"{path or entry.get('unit') or ''}")
        print(m.t("dry_run"))
        return backup_id
    # SEC-013: staging + pre-rollback backup aggregated per device.
    space_items = []
    for entry, path, copy in prepared:
        if copy is not None:
            space_items.append((path.parent, tree_size(copy),
                                f"rollback staging for {path}"))
            space_items.append((m.backup_root, tree_size(copy),
                                f"pre-rollback backup of {path}"))
    require_space_many(space_items)
    # SEC-010: snapshot current state before touching anything, so a
    # failed rollback can itself be rolled back.
    pre_id = None
    if not _is_recovery:
        pre = Backup(m, "pre-rollback")
        for entry, path, _copy in prepared:
            if entry.get("kind") == "path":
                pre.snapshot(path)
            elif entry.get("kind") == "service":
                pre.snapshot_service(entry["unit"])
            elif entry.get("kind") == "alternatives":
                pre.snapshot_alternatives()
        pre_id = pre.save()
    tx = uuid.uuid4().hex[:12]
    journal = {"backup_id": backup_id, "pre_rollback_id": pre_id,
               "host_id": host_identity(m), "phase": "prepared",
               "pid": os.getpid(), "records": []}
    if not _is_recovery:
        m.write_journal(journal)
    touched_nginx = touched_unit = False
    staged = []   # [path, stage_or_None, trash_or_None, entry]
    failures = []
    swapped = False
    try:
        # Phase 1: stage all content beside its destination with full
        # metadata. Nothing current is removed yet.
        for entry, path, copy in reversed(prepared):
            if entry.get("kind") != "path":
                continue
            if "/nginx/" in str(path):
                touched_nginx = True
            if path.suffix == ".service":
                touched_unit = True
            stage = None
            if entry["type"] in ("file", "dir"):
                path.parent.mkdir(parents=True, exist_ok=True)
                stage = path.parent / f".{path.name}.restore-{tx}"
                if stage.exists() or stage.is_symlink():
                    m.remove_system_path(stage)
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
                stage = path.parent / f".{path.name}.restore-{tx}"
                if stage.exists() or stage.is_symlink():
                    m.remove_system_path(stage)
                stage.symlink_to(entry["target"])
                if manifest.get("schema") == 3:
                    apply_metadata(stage, entry, m)
            staged.append([path, stage, None, entry])
        journal["phase"] = "staged"
        journal["records"] = [
            {"path": str(p), "stage": str(s) if s else None,
             "trash": None} for p, s, _t, _e in staged]
        if not _is_recovery:
            m.write_journal(journal)
        if _inject_failure == "after_stage":
            raise ManagerError("Injected failure after staging", 4)
        # Phase 2: atomic swaps; replaced data moves to trash, kept
        # until every later phase verifies.
        for record in staged:
            path, stage, _trash, entry = record
            if entry["type"] == "missing" and not (
                    any(part in str(path) for part in
                        ("/opt/php-", "/etc/systemd/system/php",
                         "/etc/nginx/", "/usr/local/bin/php"))
                    or path.suffix in (".ini", ".conf", ".service")):
                continue
            trash = None
            if path.exists() or path.is_symlink():
                trash = path.parent / f".{path.name}.pre-rollback-{tx}"
                if trash.exists() or trash.is_symlink():
                    m.remove_system_path(trash)
                os.rename(path, trash)
                fsync_dir(path.parent)
            record[2] = trash
            swapped = True
            if stage is not None:
                os.rename(stage, path)
                fsync_dir(path.parent)
                record[1] = None
        journal["phase"] = "swapped"
        journal["records"] = [
            {"path": str(p), "stage": str(s) if s else None,
             "trash": str(t) if t else None} for p, s, t, _e in staged]
        if not _is_recovery:
            m.write_journal(journal)
        if _inject_failure == "after_swap":
            raise ManagerError("Injected failure after swap", 4)
        # Phase 3: services, alternatives, apt. Collect every failure.
        if touched_unit and not m.sandbox and m.systemd_running():
            result = m.run(["systemctl", "daemon-reload"], privileged=True,
                           check=False, capture=True)
            if result.returncode != 0:
                failures.append("systemctl daemon-reload failed")
        for entry, _path, _copy in reversed(prepared):
            kind = entry.get("kind")
            try:
                if _inject_failure == "during_services" \
                        and kind == "service":
                    raise ManagerError("Injected failure during services", 4)
                if kind == "service":
                    unit = entry["unit"]
                    if entry.get("masked"):
                        actions = ["mask"]
                    else:
                        actions = ["unmask",
                                   "enable" if entry.get("enabled")
                                   else "disable"]
                        if entry.get("active"):
                            actions.append("start")
                        elif entry.get("active") is False:
                            actions.append("stop")
                    for action in actions:
                        result = m.service(action, unit)
                        if result.returncode != 0 and not m.sandbox \
                                and m.systemd_running():
                            failures.append(
                                f"systemctl {action} {unit} failed")
                    if not m.sandbox and m.systemd_running() \
                            and entry.get("active"):
                        if m.service_state(unit).get("active") is not True:
                            failures.append(
                                f"{unit} is not active after restore")
                elif kind == "alternatives":
                    target = entry.get("target")
                    if target:
                        switch_cli(m, target, record_backup=False)
                    elif not m.sandbox:
                        current = m.alternatives_target()
                        if current:
                            result = m.run(
                                ["update-alternatives", "--remove", "php",
                                 current], privileged=True, check=False,
                                capture=True)
                            if result.returncode != 0:
                                failures.append("alternatives remove failed")
                elif kind == "apt_removed" and entry.get("packages"):
                    pins = []
                    for pkg in entry["packages"]:
                        if isinstance(pkg, dict) and pkg.get("version"):
                            pins.append(f"{pkg['name']}={pkg['version']}")
                        else:
                            pins.append(pkg["name"] if isinstance(pkg, dict)
                                        else pkg)
                    result = m.run(
                        ["apt-get", "install", "-y"] + pins,
                        privileged=True, check=False, capture=True,
                        env=_build_env("/tmp"))
                    if result.returncode != 0 and not m.sandbox:
                        failures.append("apt reinstall failed: "
                                        + (result.stderr or "")[-500:])
            except Exception as exc:  # keep restoring the rest, report all
                failures.append(f"{kind}: {exc}")
        if touched_nginx:
            try:
                m.nginx_test_and_reload()
            except Exception as exc:
                if _is_recovery:
                    # Files/services are back to the pre-rollback
                    # state; a reload failure here must not strand the
                    # transaction journal. The original rollback error
                    # is still reported to the operator.
                    print(f"Warning: nginx reload failed during "
                          f"recovery: {exc}")
                else:
                    failures.append(f"nginx: {exc}")
        if failures:
            raise ManagerError(
                "Rollback incomplete. Failures: " + "; ".join(failures), 4)
    except BaseException as exc:
        for _path, stage, _trash, _entry in staged:
            if stage is not None and (stage.exists() or stage.is_symlink()):
                m.remove_system_path(stage)
        if swapped and pre_id and not _is_recovery:
            # SEC-010: recover the exact pre-rollback state.
            try:
                restore_backup(m, pre_id, _is_recovery=True)
            except Exception as recovery_exc:
                journal["phase"] = "recovery-failed"
                m.write_journal(journal)
                raise ManagerError(
                    f"Rollback failed ({exc}) and pre-rollback recovery "
                    f"also failed ({recovery_exc}); journal and "
                    f".pre-rollback-* data kept, run 'php-manager "
                    f"recover' after fixing the cause", 4) from exc
            for _path, _stage, trash, _entry in staged:
                if trash is not None and (trash.exists()
                                          or trash.is_symlink()):
                    m.remove_system_path(trash)
            m.clear_journal()
            raise ManagerError(
                f"Rollback failed ({exc}); pre-rollback state "
                f"({pre_id}) was restored", 4) from exc
        if not _is_recovery:
            m.clear_journal()
        raise
    for _path, _stage, trash, _entry in staged:
        if trash is not None and (trash.exists() or trash.is_symlink()):
            m.remove_system_path(trash)
    if not _is_recovery:
        m.clear_journal()
    m.log("rollback", backup_id)
    return backup_id


def recover_transaction(m):
    """SEC-010: recover an interrupted (killed) rollback transaction
    from its journal by restoring the pre-rollback snapshot, then
    cleaning staged/trash paths recorded in the journal."""
    journal = m.read_journal()
    if journal is None:
        print("No unfinished rollback transaction.")
        return None
    pre_id = journal.get("pre_rollback_id")
    if not pre_id or not BACKUP_ID_RE.fullmatch(str(pre_id)):
        raise ManagerError("Rollback journal has no valid pre-rollback "
                           "backup; manual recovery required", 4)
    m._recovering = True
    try:
        restore_backup(m, pre_id, _is_recovery=True)
    finally:
        m._recovering = False
    for record in journal.get("records") or []:
        for key in ("stage", "trash"):
            value = record.get(key)
            if value:
                path = Path(value)
                if (path.exists() or path.is_symlink()) \
                        and is_within(path, m.root):
                    m.remove_system_path(path)
    m.clear_journal()
    m.log("recover", pre_id)
    print(f"Recovered pre-rollback state {pre_id}; "
          "transaction journal cleared.")
    return pre_id


def list_backups(m):
    rows = []
    if m.backup_root.is_dir():
        for entry in sorted(m.backup_root.iterdir(), reverse=True):
            manifest = entry / "manifest.json"
            if manifest.exists():
                try:
                    data = json.loads(manifest.read_text(encoding="utf-8"))
                    rows.append({"id": entry.name,
                                 "created_at": data.get("created_at"),
                                 "entries": len(data.get("entries", []))})
                except ValueError:
                    rows.append({"id": entry.name})
    return rows


def install_dependencies(m, with_nginx=False):
    m.preflight_mutating()
    packages = list(BUILD_PACKAGES) + (["nginx"] if with_nginx else [])
    if m.dry_run:
        print(m.t("dry_run"))
        print("apt-get install -y " + " ".join(packages))
        return
    print(m.t("info_deps"))
    env = {**os.environ, "DEBIAN_FRONTEND": "noninteractive"}
    apt = ["apt-get", "-o", "Acquire::Retries=2",
           "-o", "Acquire::http::Timeout=30",
           "-o", "Acquire::https::Timeout=30"]
    m.run(apt + ["update"], privileged=True, env=env)
    m.run(apt + ["install", "-y", "--no-install-recommends"] + packages,
          privileged=True, env=env)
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


def _build_env(work):
    return {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:"
                    "/sbin:/bin",
            "HOME": str(work), "TMPDIR": str(work),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "DEBIAN_FRONTEND": "noninteractive"}


def build_user():
    if os.geteuid() != 0:
        return os.environ.get("USER") or str(os.getuid()), False
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        try:
            import pwd
            if pwd.getpwnam(sudo_user).pw_uid >= 1000:
                return sudo_user, True
        except Exception:
            pass
    return "nobody", True


def run_as_build_user(m, cmd, cwd, env):
    user, need_drop = build_user()
    argv = [str(c) for c in cmd]
    if need_drop and not m.sandbox:
        argv = ["runuser", "-u", user, "--"] + argv
    return m.run(argv, cwd=cwd, env=env)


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
    """Build umask can leave prefix dirs 0700/0770; FPM pool and worker
    users must traverse the prefix. Directories become 0755."""
    for item in [Path(stage)] + [d for d in Path(stage).rglob("*")
                                 if d.is_dir() and not d.is_symlink()]:
        item.chmod(0o755)

def tune_ini_content(m, version, opcache_so=None):
    mem_kb = 0
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem_kb = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    mem_mb = mem_kb // 1024 or 2048
    opcache_mb = max(64, min(256, mem_mb // 16))
    lines = [
        "; Managed by php-manager. Edit via: php-manager tune",
        "expose_php=Off", "display_errors=Off",
        "display_startup_errors=Off", "log_errors=On",
        "allow_url_include=Off", "cgi.fix_pathinfo=0",
        "session.use_strict_mode=1", "session.cookie_httponly=1",
        "session.cookie_samesite=Lax",
        "opcache.enable=1", "opcache.enable_cli=0",
        f"opcache.memory_consumption={opcache_mb}",
        "opcache.interned_strings_buffer=16",
        "opcache.max_accelerated_files=50000",
        "opcache.validate_timestamps=1", "opcache.revalidate_freq=2",
        "realpath_cache_size=4M", "realpath_cache_ttl=600",
    ]
    if opcache_so:
        lines.insert(1, f"zend_extension={opcache_so}")
    return "\n".join(lines) + "\n", opcache_mb


def pool_content(m, version, name="www", user="www-data", group="www-data",
                 max_children=None):
    if max_children is None:
        mem_kb = 0
        try:
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemTotal:"):
                    mem_kb = int(line.split()[1])
        except (OSError, ValueError, IndexError):
            pass
        # Conservative estimate: half of RAM, ~64 MiB per child, capped.
        max_children = max(5, min(50, (mem_kb // 1024 // 2) // 64 or 5))
    socket = m.socket_path(version, name)
    return f"""[{name}]
user = {user}
group = {group}
listen = {socket}
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = {max_children}
pm.process_idle_timeout = 10s
pm.max_requests = 500
clear_env = yes
security.limit_extensions = .php
request_slowlog_timeout = 5s
slowlog = /var/log/php-src-{version}-{name}-slow.log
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

[Service]
Type=simple
RuntimeDirectory=php-src-{version}
RuntimeDirectoryMode=0755
ExecStart={prefix}/sbin/php-fpm --nodaemonize --fpm-config {prefix}/etc/php-fpm.conf
ExecReload=/bin/kill -USR2 $MAINPID
Restart=on-failure
PrivateTmp=true
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"""


def setup_fpm(m, version, backup=None, pools_from=None, start=True):
    """Create per-version FPM config, pools and systemd unit; start it."""
    m.preflight_mutating()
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
    pool_dir.mkdir(parents=True, exist_ok=True)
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
                    text = conf.read_text(encoding="utf-8", errors="replace")
                    name_match = re.search(r"^\[([^\]]+)\]", text, re.M)
                    name = name_match.group(1) if name_match else conf.stem
                    if not POOL_RE.fullmatch(name) \
                            or not POOL_RE.fullmatch(conf.stem):
                        continue
                    # Preserve user/group/pm settings; only the socket
                    # (and slowlog path) moves to the new version.
                    text = re.sub(r"^listen\s*=.*$",
                                  f"listen = {m.socket_path(version, name)}",
                                  text, flags=re.M)
                    text = re.sub(r"^slowlog\s*=.*$",
                                  f"slowlog = /var/log/php-src-{version}-{name}-slow.log",
                                  text, flags=re.M)
                    if not re.search(r"^security\.limit_extensions\s*=",
                                     text, re.M):
                        text += "\nsecurity.limit_extensions = .php\n"
                    text = re.sub(r"^clear_env\s*=.*$", "clear_env = yes",
                                  text, flags=re.M)
                    if not re.search(r"^clear_env\s*=", text, re.M):
                        text += "clear_env = yes\n"
                    text = re.sub(
                        r"^security\.limit_extensions\s*=.*$",
                        "security.limit_extensions = .php", text, flags=re.M)
                    text = re.sub(r"^listen\.mode\s*=.*$",
                                  "listen.mode = 0660", text, flags=re.M)
                    if re.search(r"^user\s*=\s*root\s*$", text, re.M):
                        raise ManagerError(
                            f"Refusing FPM pool running as root: {conf}", 4)
                    mode = min(conf.stat().st_mode & 0o777, 0o640)
                    m.write_system_file(pool_dir / conf.name, text, mode)
                    copied.append(name)
    if "www" not in copied and not (pool_dir / "www.conf").exists():
        m.write_system_file(pool_dir / "www.conf",
                            pool_content(m, version))
    m.write_system_file(prefix / "etc" / "php-fpm.conf",
                        fpm_config_content(m, version))
    m.write_system_file(unit_path, unit_content(m, version))
    # Runtime + log locations for the config test and the service.
    run_dir = m.p(f"/run/php-src-{version}")
    if m.sandbox or os.geteuid() == 0:
        run_dir.mkdir(parents=True, exist_ok=True)
    else:
        m.run(["install", "-d", "-m", "0755", str(run_dir)], privileged=True)
    fpm_binary = prefix / "sbin" / "php-fpm"
    if fpm_binary.exists() and not m.sandbox:
        m.run([str(fpm_binary), "-tt", "--fpm-config",
               str(prefix / "etc" / "php-fpm.conf")], capture=True)
    if start:
        if not m.sandbox:
            m.run(["systemctl", "daemon-reload"], privileged=True,
                  check=False)
        m.service("enable", m.unit_name(version))
        m.service("restart", m.unit_name(version))
        if m.systemd_running():
            socket = Path(m.socket_path(version))
            for _ in range(50):
                if socket.exists():
                    break
                time.sleep(0.1)
            if not socket.exists():
                raise ManagerError(
                    f"FPM socket did not appear: {socket} "
                    f"(check: journalctl -u {m.unit_name(version)})")
    if own_backup:
        backup_id = backup.save()
        print(m.t("backup_created", id=backup_id))
    print(m.t("info_fpm_ready", version=version,
              unit=m.unit_name(version), socket=m.socket_path(version)))
    m.log("setup-fpm", version)
    return backup


def restart_fpm(m, version):
    """Graceful FPM reload when running (avoids a 502 window)."""
    unit = m.unit_name(version)
    if m.systemd_running() and m.service_state(unit).get("active"):
        m.service("reload", unit)
    else:
        m.service("restart", unit)
    if m.systemd_running():
        socket = Path(m.socket_path(version))
        for _ in range(50):
            if socket.exists():
                break
            time.sleep(0.1)

def apply_tune(m, version, max_children=None):
    validate_version(version, branch_ok=True)
    if max_children is not None and not 1 <= max_children <= 1000:
        raise ManagerError("max_children must be between 1 and 1000", 2)
    row = m.find_installed(version)
    if not row:
        raise ManagerError(m.t("err_not_installed", version=version), 3)
    backup = Backup(m, "tune")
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
    content, _ = tune_ini_content(m, version, opcache_so)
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
        if max_children and row["kind"] == "managed":
            for conf in sorted((m.prefix(version) / "etc" / "pool.d")
                               .glob("*.conf")):
                backup.snapshot(conf)
                backup.save()
                text = conf.read_text(encoding="utf-8", errors="replace")
                text = re.sub(r"^pm\.max_children\s*=.*$",
                              f"pm.max_children = {max_children}",
                              text, flags=re.M)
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


def choose_work_parent(manager, needed, label):
    """SEC-013: pick a work filesystem that can actually hold the
    build/stage tree (e.g. /var/tmp is often a small tmpfs), instead
    of failing on a fixed path. Falls back to a root-owned 0711
    directory whose per-build subdirs are chowned to the build user."""
    if manager.sandbox:
        return manager.state_dir
    candidates = [Path("/var/tmp"), Path("/var/lib/php-manager-build")]
    for candidate in candidates:
        probe = _space_probe(candidate)
        if shutil.disk_usage(probe).free >= needed + 64 * 1024 * 1024:
            if candidate == candidates[1] and not candidate.exists():
                candidate.mkdir(parents=True, exist_ok=True)
                candidate.chmod(0o711)
            return candidate
    raise ManagerError(
        f"Insufficient disk space for {label} on every work "
        f"filesystem ({', '.join(str(c) for c in candidates)})", 3)


def install_php(m, release, jobs=None, run_tests=False, install_deps=False,
                with_nginx=False, gpg_keyring=None, allow_unsupported=False,
                expected_sha256=None):
    version = release["version"]
    if expected_sha256 and expected_sha256.lower() != release["sha256"]:
        raise ManagerError(m.t("err_sha"), 4)
    if not release.get("supported") and not allow_unsupported:
        raise ManagerError(
            f"PHP {version} is {m.t('unsupported')}; "
            "pass --allow-unsupported to install it anyway.", 3)
    m.preflight_mutating()
    prefix = m.prefix(version)
    if prefix.exists() or prefix.is_symlink():
        raise ManagerError(m.t("err_prefix_exists", path=prefix), 3)
    opt_parent = prefix.parent
    # SEC-008: build tree + staged tree + installed prefix can coexist;
    # require headroom on both the work and install filesystems.
    # SEC-013: build tree, staged prefix, installed prefix and backup
    # can coexist; aggregate per filesystem/device before mutation.
    work_parent = choose_work_parent(m, 2 * 1024 ** 3, "PHP build tree")
    require_space_many([
        (opt_parent, 2 * 1024 ** 3, "PHP install prefix"),
        (work_parent, 2 * 1024 ** 3, "PHP build tree"),
        (m.backup_root, 256 * 1024 * 1024, "PHP install backup")])
    missing = missing_packages(m, BUILD_PACKAGES)
    if missing and not m.sandbox:
        if install_deps:
            install_dependencies(m, with_nginx=with_nginx)
        else:
            raise ManagerError(
                "Missing build packages: " + ", ".join(missing)
                + ". Run: php-manager dependencies", 3)
    if m.dry_run:
        print(m.t("dry_run"))
        print(f"  Download {DOWNLOAD_URL.format(version=version)}")
        print(f"  SHA-256 {release['sha256']}")
        print(f"  Build side-by-side into {prefix}; no service switch.")
        return None
    user, drop = build_user()
    if m.sandbox:
        work = Path(tempfile.mkdtemp(prefix="php-manager-build-",
                                     dir=str(m.state_dir)))
    elif drop:
        work = Path(tempfile.mkdtemp(prefix="php-manager-build-",
                                     dir=str(work_parent)))
        shutil.chown(work, user=user)
        work.chmod(0o700)
    else:
        cache = Path.home() / ".cache" / "php-manager"
        cache.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="build-", dir=str(cache)))
    backup = Backup(m, "install")
    backup.snapshot(prefix)
    backup.snapshot(m.p(f"/etc/systemd/system/php-src-{version}-fpm.service"))
    backup.save()  # persisted before download/build/install
    tmp_prefix = prefix.parent / f".php-{version}.tmp-{os.getpid()}"
    try:
        print(m.t("info_downloading", version=version))
        tarball = work / f"php-{version}.tar.xz"
        url = DOWNLOAD_URL.format(version=version)
        opener = urllib.request.build_opener(_HttpsOnlyRedirect)
        request = urllib.request.Request(
            url, headers={"User-Agent": "php-manager/1.0"})
        with opener.open(request, timeout=120) as response:
            # SEC-014: partial-write-safe, size-capped, SHA-256 verified
            # during and after the copy.
            copy_stream_verified(response, tarball,
                                 expected_sha256=release["sha256"],
                                 max_size=512 * 1024 * 1024)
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
            cwd=work, env=_build_env(work))
        if drop and not m.sandbox:
            m.run(["chown", "-R", f"{user}:", str(work)], privileged=True)
        help_out = m.capture(
            (["runuser", "-u", user, "--"] if drop and not m.sandbox else [])
            + ["./configure", "--help"], cwd=source_dir,
            env=_build_env(work))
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
        if jobs is None:
            jobs = max(1, min(4, os.cpu_count() or 2))
        if not 1 <= jobs <= 16:
            raise ManagerError("jobs must be between 1 and 16", 2)
        print(m.t("info_building", version=version, jobs=jobs, user=user))
        env = _build_env(work)
        run_as_build_user(m, ["./configure", f"--prefix={prefix}",
                              f"--with-config-file-path={prefix}/etc",
                              f"--with-config-file-scan-dir={prefix}/etc/conf.d"]
                          + flags, cwd=source_dir, env=env)
        run_as_build_user(m, ["make", f"-j{jobs}"], cwd=source_dir, env=env)
        if run_tests:
            run_as_build_user(
                m, ["make", "test"], cwd=source_dir,
                env={**env, "NO_INTERACTION": "1", "REPORT_EXIT_STATUS": "1"})
        stage = work / "stage"
        run_as_build_user(m, ["make", "install", f"INSTALL_ROOT={stage}"],
                          cwd=source_dir, env=env)
        staged_prefix = stage / str(prefix).lstrip("/")
        (staged_prefix / "etc" / "conf.d").mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_dir / "php.ini-production",
                     staged_prefix / "etc" / "php.ini")
        marker = {"version": version, "sha256": release["sha256"],
                  "source": url, "supported": release.get("supported"),
                  "installed_at": datetime.now(timezone.utc).isoformat(),
                  "skipped_flags": skipped}
        (staged_prefix / ".php-manager.json").write_text(
            json.dumps(marker, indent=2) + "\n", encoding="utf-8")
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
        if m.sandbox or os.geteuid() == 0:
            # SEC-006: fd-relative validated copy, no TOCTOU window
            # between scan_stage and the privileged rename.
            secure_copy_tree(staged_prefix, tmp_prefix, prefix)
            problems = scan_stage(tmp_prefix, prefix)
            if problems:
                m.remove_system_path(tmp_prefix)
                raise ManagerError("Installed stage rejected: "
                                   + "; ".join(problems[:10]), 4)
            os.rename(tmp_prefix, prefix)
        else:
            # Non-root invoker: stage under state dir (user-owned), then
            # one privileged copy of the already-validated tree; the
            # destination name is pid-unique and re-scanned via marker
            # version check below. Root invocation is the supported
            # path for the strict fd-relative guarantee.
            m.run(["cp", "-a", "--", str(staged_prefix), str(tmp_prefix)],
                  privileged=True)
            m.run(["chown", "-R", "root:root", str(tmp_prefix)],
                  privileged=True)
            # SEC-012: sudo path verifies the privileged copy too.
            m._verify_privileged_file(
                tmp_prefix / "bin" / "php",
                file_digest(staged_prefix / "bin" / "php"))
            m.run(["mv", str(tmp_prefix), str(prefix)], privileged=True)
            m._verify_privileged_file(
                prefix / "bin" / "php",
                file_digest(staged_prefix / "bin" / "php"))
        actual = m._php_version_of(prefix / "bin" / "php")
        if actual != version:
            raise ManagerError(
                f"Installed binary reports {actual}, expected {version}")
        setup_fpm(m, version, backup=backup)
        apply_tune(m, version)
    except Exception:
        if tmp_prefix.exists():
            m.remove_system_path(tmp_prefix)
        if prefix.exists() or prefix.is_symlink():
            # This run created the prefix (it did not exist at entry):
            # roll back so no half-installed version stays.
            backup.save()
            restore_backup(m, backup.id)
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)
    backup_id = backup.save()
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


def _check_parity(m, target_version, current_sockets, allow_missing):
    if allow_missing:
        return
    for row in m.installed():
        if row["version"] == target_version or not row["verified"]:
            continue
        if m.socket_path(row["version"]) in current_sockets:
            missing = m.missing_extensions(row["version"], target_version)
            if missing:
                raise ManagerError(m.t("err_missing_ext_block",
                                       list=", ".join(missing)), 3)


def switch_site(m, site_name, version, pool="www", allow_missing=False,
                verify_url=None):
    m.preflight_mutating(need_nginx=True)
    row = m.find_installed(version)
    if not row:
        raise ManagerError(m.t("err_not_installed", version=version), 3)
    sites = [s for s in m.parse_sites()
             if site_name in (s["server_name"], s["file"],
                              Path(s["file"]).name)
             or site_name in s["server_name"].split()]
    if not sites:
        raise ManagerError(m.t("err_site_not_found", site=site_name), 3)
    site = sites[0]
    direct = [t for t in site["fastcgi_pass"]
              if t.startswith("unix:") or re.match(r"127\.0\.0\.1:\d+", t)]
    if not direct or len(direct) != len(site["fastcgi_pass"]):
        raise ManagerError(m.t("err_unsupported_site", site=site_name), 3)
    _check_parity(m, version,
                  {t.replace("unix:", "") for t in direct}, allow_missing)
    new_socket = m.socket_path(version, pool)
    real_file = Path(site["real_file"])
    text = real_file.read_text(encoding="utf-8", errors="replace")
    # Replace only inside the matching server block.
    blocks = server_blocks(text)
    new_text = text
    for block in blocks:
        name = re.search(r"server_name\s+([^;]+);",
                         strip_nginx_comments(block))
        names = name.group(1).split() if name else []
        if site_name in names or site_name == Path(site["file"]).name \
                or site["server_name"] in " ".join(names):
            new_block = re.sub(
                r"(?m)^(?!\s*#)(.*?)fastcgi_pass\s+[^;]+;",
                rf"\g<1>fastcgi_pass unix:{new_socket};", block)
            new_text = text.replace(block, new_block, 1)
            break
    if new_text == text:
        raise ManagerError(
            "No fastcgi_pass replaced (directive may live in an "
            "included snippet); refusing to report success", 3)
    backup = Backup(m, "switch-site")
    backup.snapshot(real_file)
    backup.save()
    if m.dry_run:
        print(m.t("dry_run"))
        print(f"  {real_file}: fastcgi_pass -> unix:{new_socket}")
        return None
    try:
        mode = real_file.stat().st_mode & 0o7777
        m.write_system_file(real_file, new_text, mode)
        m.nginx_test_and_reload()
        if verify_url and not m.sandbox:
            # Nginx reload is graceful: old workers may serve briefly.
            deadline = time.time() + 10
            while True:
                result = m.run(["curl", "-fsS", "-o", "/dev/null", "-w",
                                "%{http_code}", verify_url],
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


def create_site(m, name, docroot, port, version):
    m.preflight_mutating(need_nginx=True)
    if not SITE_RE.fullmatch(name) or ".." in name:
        raise ManagerError("Invalid site name", 2)
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ManagerError("Invalid port", 2)
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", docroot) \
            or ".." in Path(docroot).parts:
        raise ManagerError("Invalid docroot", 2)
    validate_version(version)
    if not m.find_installed(version):
        raise ManagerError(m.t("err_not_installed", version=version), 3)
    available = m.p(f"/etc/nginx/sites-available/{name}")
    enabled = m.p(f"/etc/nginx/sites-enabled/{name}")
    if available.exists():
        raise ManagerError(f"Site already exists: {available}", 3)
    backup = Backup(m, "create-site")
    backup.snapshot(available)
    backup.snapshot(enabled)
    root_path = m.p(docroot) if docroot.startswith("/") else Path(docroot)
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
            if m.sandbox or os.geteuid() == 0:
                root_path.chmod(0o755)
            else:
                m.run(["chmod", "0755", str(root_path)], privileged=True)
        m.write_system_file(available, vhost)
        if m.sandbox or os.geteuid() == 0:
            enabled.parent.mkdir(parents=True, exist_ok=True)
            enabled.symlink_to(available)
        else:
            m.run(["ln", "-s", str(available), str(enabled)],
                  privileged=True)
        m.nginx_test_and_reload()
    except Exception:
        backup.save()
        restore_backup(m, backup.id)
        raise
    backup_id = backup.save()
    print(m.t("backup_created", id=backup_id))
    print(f"Site {name} on 127.0.0.1:{port} -> PHP {version}")
    m.log("create-site", name)
    return backup_id


def switch_worker(m, file_path, version, allow_missing=False):
    m.preflight_mutating()
    row = m.find_installed(version)
    if not row:
        raise ManagerError(m.t("err_not_installed", version=version), 3)
    validate_version(version)
    path = Path(file_path)
    if not path.is_absolute():
        path = m.p("/" + file_path)
    allowed_dirs = [m.p(d) for d in ("/etc/systemd/system",
                                     "/etc/supervisor", "/etc/cron.d",
                                     "/var/spool/cron/crontabs")]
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
            old = m.find_installed(ref) if ref != "default" else None
            if old and old["version"] != version:
                missing = m.missing_extensions(old["version"], version)
                if missing:
                    raise ManagerError(m.t("err_missing_ext_block",
                                           list=", ".join(missing)), 3)
    new_binary = row["binary"]
    new_text = re.sub(r"/opt/php-\d+\.\d+\.\d+/bin/php", new_binary, text)
    new_text = re.sub(r"/usr/bin/php\d+\.\d+\b", new_binary, new_text)
    if "default" in refs:
        new_text = re.sub(r"/usr/bin/php(?![\d.])", new_binary, new_text)
    if not refs or new_text == text:
        raise ManagerError(
            f"No PHP reference replaced in {path}; refusing", 3)
    backup = Backup(m, "switch-worker")
    backup.snapshot(path)
    unit = path.name if path.suffix == ".service" else None
    if unit:
        backup.snapshot_service(unit)
    backup.save()
    if m.dry_run:
        print(m.t("dry_run"))
        print(f"  {path}: PHP -> {new_binary}")
        return None
    try:
        mode = path.stat().st_mode & 0o7777
        m.write_system_file(path, new_text, mode)
        if unit:
            if not m.sandbox:
                m.run(["systemctl", "daemon-reload"], privileged=True,
                      check=False)
            state = m.service_state(unit)
            if state.get("active"):
                m.service("restart", unit)
                if m.systemd_running() and \
                        m.service_state(unit).get("active") is False:
                    raise ManagerError(f"Worker {unit} failed to restart")
        elif "supervisor" in str(path) and not m.sandbox:
            m.run(["supervisorctl", "reread"], privileged=True, check=False)
            m.run(["supervisorctl", "update"], privileged=True, check=False)
            for program in re.findall(r"^\[program:([^\]]+)\]",
                                      new_text, re.M):
                m.run(["supervisorctl", "restart", program],
                      privileged=True, check=False)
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
    row = m.find_installed(version)
    if not row:
        raise ManagerError(m.t("err_not_installed", version=version), 3)
    out = m.capture([row["binary"], "-n", "-r",
                     "echo ini_get('extension_dir');"], check=False).strip()
    return Path(out) if out else None


def set_extension(m, version, extension, enable):
    m.preflight_mutating()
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
            if ext in m.extensions(version):
                print(f"{ext} already loaded in PHP {version}.")
                return None
            if not so or not so.exists():
                raise ManagerError(m.t("err_ext_not_found", version=version,
                                       extension=ext), 3)
            directive = "zend_extension" if ext in ("opcache", "xdebug") \
                else "extension"
            m.write_system_file(conf, f"{directive}={ext}.so\n")
        else:
            if conf.exists():
                m.remove_system_path(conf)
            else:
                print(f"{ext} has no managed ini for PHP {version}; "
                      "it may be built-in and cannot be disabled.")
                return None
        loaded = ext in m.extensions(version)
        if enable and not loaded:
            raise ManagerError(f"Extension {ext} did not load")
        if not enable and loaded and ext not in ("opcache",):
            # Built-in extensions stay loaded; report honestly.
            print(f"Warning: {ext} is still loaded (built-in?).")
        restart_fpm(m, version)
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
        if rel.startswith("/") or ".." in Path(rel).parts:
            raise ManagerError(f"PECL package.xml path invalid: {rel}", 5)
        target = Path(source) / rel
        if target.is_symlink() or not target.is_file():
            raise ManagerError(f"PECL package file missing: {rel}", 5)
        actual = hashlib.md5(target.read_bytes()).hexdigest()
        if actual != md5.lower():
            raise ManagerError(
                f"PECL package file checksum mismatch: {rel}", 5)
        checked += 1
    if checked == 0:
        raise ManagerError("PECL package.xml lists no verifiable files", 5)
    return checked


def install_artifact(m, source, target, digest):
    """SEC-012/014: one privileged artifact-install path for root and
    sudo alike -- stage beside the target, checksum the staged file,
    atomic rename, checksum the result. A sudo install is never a
    direct unverified copy from a build-user-owned path."""
    source, target = Path(source), Path(target)
    if m.sandbox or os.geteuid() == 0:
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
    else:
        staged = target.parent / f".{target.name}.artifact-{os.getpid()}"
        try:
            m.run(["install", "-D", "-m", "0755", "--", str(source),
                   str(staged)], privileged=True)
            m._verify_privileged_file(staged, digest)
            m.run(["mv", "--", str(staged), str(target)],
                  privileged=True)
        except BaseException:
            m.run(["rm", "-f", "--", str(staged)], privileged=True,
                  check=False, capture=True)
            raise
    m._verify_privileged_file(target, digest)


def install_pecl(m, version, extension, expected_sha256=None):
    m.preflight_mutating()
    name, _, pin = extension.partition(":")
    if not EXT_RE.fullmatch(name) or (pin and not re.fullmatch(
            r"[0-9][0-9A-Za-z.-]*", pin)):
        raise ManagerError(f"Invalid PECL extension: {extension}", 2)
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
    return set_extension(m, version, name, True)


def build_pecl_tarball(m, version, name, pin, expected_sha256=None):
    if not pin:
        request = urllib.request.Request(
            f"https://pecl.php.net/rest/r/{name.lower()}/stable.txt",
            headers={"User-Agent": "php-manager/1.0"})
        with urllib.request.urlopen(request, timeout=30) as response:
            pin = response.read(100).decode().strip()
        if not re.fullmatch(r"[0-9][0-9A-Za-z.-]*", pin):
            raise ManagerError(f"PECL stable version lookup failed: {pin}")
    url = f"https://pecl.php.net/get/{name}-{pin}.tgz"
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
        with urllib.request.urlopen(meta_request, timeout=30) as response:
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
        if meta_name.lower() != name.lower() or meta_version != pin \
                or meta_size <= 0 or meta_size > 256 * 1024 * 1024:
            raise ManagerError("PECL release metadata mismatch", 5)
        if expected_sha256 and not SHA_RE.fullmatch(expected_sha256):
            raise ManagerError("Invalid PECL SHA-256 pin", 2)
        tarball = work / f"{name}-{pin}.tgz"
        request = urllib.request.Request(
            url, headers={"User-Agent": "php-manager/1.0"})
        with urllib.request.urlopen(request, timeout=60) as response:
            if not response.geturl().startswith("https://pecl.php.net/"):
                raise ManagerError("Refusing PECL redirect outside "
                                   "pecl.php.net", 5)
            size, _digest = copy_stream_verified(
                response, tarball, expected_sha256=expected_sha256,
                max_size=256 * 1024 * 1024)
        if size != meta_size:
            raise ManagerError(
                f"PECL tarball size {size} != metadata {meta_size}", 5)
        if drop and not m.sandbox:
            shutil.chown(tarball, user=user)
        # Extract unprivileged: never unpack third-party archives as root.
        run_as_build_user(
            m, ["tar", "--no-same-owner", "--no-same-permissions",
                "-xzf", str(tarball), "-C", str(work)],
            cwd=work, env=_build_env(work))
        source = work / f"{name}-{pin}"
        if not source.is_dir() or source.is_symlink():
            candidates = [d for d in work.iterdir()
                          if d.is_dir() and not d.is_symlink()]
            if len(candidates) != 1:
                raise ManagerError("Unexpected PECL tarball layout")
            source = candidates[0]
        _verify_pecl_package_xml(source, name, pin)
        if drop and not m.sandbox:
            m.run(["chown", "-R", f"{user}:", str(work)], privileged=True)
        env = _build_env(work)
        phpize = m.prefix(version) / "bin" / "phpize"
        php_config = m.prefix(version) / "bin" / "php-config"
        run_as_build_user(m, [str(phpize)], cwd=source, env=env)
        run_as_build_user(
            m, ["./configure", f"--with-php-config={php_config}"],
            cwd=source, env=env)
        jobs = max(1, min(4, os.cpu_count() or 2))
        run_as_build_user(m, ["make", f"-j{jobs}"], cwd=source, env=env)
        stage = work / "stage"
        run_as_build_user(m, ["make", "install", f"INSTALL_ROOT={stage}"],
                          cwd=source, env=env)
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


def apt_php_packages(m, branch):
    """Exact installed packages for one branch, with versions pinned."""
    if not BRANCH_RE.fullmatch(branch):
        raise ManagerError(f"Invalid PHP branch: {branch!r}", 2)
    if m.sandbox:
        return [{"name": f"php{branch}-{suffix}", "version": "1.0"}
                for suffix in ("cli", "fpm", "common")]
    out = m.capture(
        ["dpkg-query", "-W",
         "-f=${Package} ${Version} ${Status}\n", f"php{branch}-*",
         f"libapache2-mod-php{branch}"], check=False)
    packages = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[2:5] == ["install", "ok", "installed"]:
            name, version = parts[0], parts[1]
            if _apt_target_package(name, branch) \
                    and PACKAGE_VERSION_RE.fullmatch(version):
                packages.append({"name": name, "version": version})
    return sorted(packages, key=lambda pkg: pkg["name"])


def apt_reverse_dependents(m, packages, branch):
    """Installed packages outside the target branch depending on it."""
    if m.sandbox:
        return []
    targets = {pkg["name"] for pkg in packages}
    outside = set()
    for pkg in packages:
        out = m.capture(["apt-cache", "rdepends", "--installed",
                         "--no-recommends", "--no-suggests",
                         "--no-conflicts", "--no-breaks", "--no-replaces",
                         "--no-enhances", pkg["name"]], check=False)
        for line in out.splitlines():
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
    result = m.run(["apt-get", "-s", "remove", "-y", "--"] + names,
                   check=False, capture=True)
    if result.returncode != 0:
        raise ManagerError("APT removal simulation failed; refusing", 3)
    out = result.stdout
    by_name = {pkg["name"]: pkg for pkg in packages}
    removed, outside = [], []
    for line in out.splitlines():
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
    m.preflight_mutating()
    unit = m.unit_name(version)
    if policy == "disable":
        backup = Backup(m, "disable")
        backup.snapshot_service(unit)
        if m.dry_run:
            print(m.t("dry_run"))
            print(f"  systemctl disable --now {unit}"
                  + (" && systemctl mask " + unit if mask else ""))
            return None
        backup.save()
        for action in ("disable", "stop") + (("mask",) if mask else ()):
            result = m.service(action, unit)
            if result.returncode != 0 and not m.sandbox \
                    and m.systemd_running():
                raise ManagerError(f"systemctl {action} {unit} failed", 4)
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
        backup.snapshot(prefix)
        backup.snapshot(unit_path)
        if m.dry_run:
            print(m.t("dry_run"))
            print(f"  remove {prefix} and {unit_path}")
            return None
        backup.save()
        for action in ("disable", "stop"):
            result = m.service(action, unit)
            if result.returncode != 0 and not m.sandbox \
                    and m.systemd_running():
                raise ManagerError(f"systemctl {action} {unit} failed", 4)
        m.remove_system_path(unit_path)
        if not m.sandbox:
            m.run(["systemctl", "daemon-reload"], privileged=True,
                  check=False)
        m.remove_system_path(prefix)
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
    backup.snapshot(config_dir)
    backup.record_apt_removed(simulated)
    backup.save()  # manifest with exact pins exists before removal
    for action in ("disable", "stop"):
        result = m.service(action, unit)
        if result.returncode != 0 and not m.sandbox and m.systemd_running():
            raise ManagerError(f"systemctl {action} {unit} failed", 4)
    socket_unit = f"php{branch}-fpm.socket"
    m.service("disable", socket_unit)
    m.service("stop", socket_unit)
    m.run(["apt-get", "remove", "-y", "--"]
          + [pkg["name"] for pkg in simulated],
          privileged=True,
          env=_build_env("/tmp"))
    backup_id = backup.id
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
            if fpm.exists() and conf.exists() and not m.sandbox:
                result = m.run([str(fpm), "-tt", "--fpm-config", str(conf)],
                               check=False, capture=True)
                ok = result.returncode == 0
                report["checks"].append(
                    {"name": f"php {row['version']} FPM config", "ok": ok,
                     "detail": (result.stderr or "")[-300:]})
                report["ok"] = report["ok"] and ok
            socket = Path(m.socket_path(row["version"]))
            if m.systemd_running():
                ok = socket.exists()
                report["checks"].append(
                    {"name": f"php {row['version']} socket", "ok": ok,
                     "detail": str(socket)})
                report["ok"] = report["ok"] and ok
    if m.nginx_present() and not m.sandbox:
        result = m.run(["nginx", "-t"], check=False, capture=True)
        ok = result.returncode == 0
        report["checks"].append({"name": "nginx -t", "ok": ok,
                                 "detail": (result.stderr or "")[-300:]})
        report["ok"] = report["ok"] and ok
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
            print(f"    extensions={len(row.get('extensions') or [])}")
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
    if not saved_lang() and not getattr(m, "lang_explicit", False):
        choice = input(m.t("prompt_lang")).strip()
        m.lang = "vi" if choice == "2" else "en"
        save_lang(m.lang)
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
                    switch_cli(m, release["version"])
                if ask_yes(m, "ask_switch_sites"):
                    for site in m.parse_sites():
                        name = site["server_name"].split()[0]
                        switch_site(m, name, release["version"])
            elif choice == "3":
                switch_cli(m, ask(m, "ask_version"))
            elif choice == "4":
                site = ask(m, "ask_site")
                switch_site(m, site, ask(m, "ask_version"))
            elif choice == "5":
                worker = ask(m, "ask_worker_file")
                switch_worker(m, worker, ask(m, "ask_version"))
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
                    set_extension(m, version, ask(m, "ask_extension"),
                                  action == "3")
                elif action == "5":
                    install_pecl(m, version, ask(m, "ask_extension"))
            elif choice == "7":
                apply_tune(m, ask(m, "ask_version"))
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
                    for row in list_backups(m):
                        print(row)
            elif choice == "9":
                version = ask(m, "ask_old_version")
                policy = ask(m, "ask_policy")
                if policy == "1":
                    retire_old(m, version, "keep")
                elif policy == "2":
                    retire_old(m, version, "disable")
                elif policy == "3":
                    token = f"REMOVE-{version}"
                    confirm = input(m.t("confirm_type", token=token))
                    retire_old(m, version, "remove", confirm=confirm,
                               allow_apt_remove=True)
            elif choice == "10":
                report = health(m)
                for check in report["checks"]:
                    print(("OK  " if check["ok"] else "FAIL")
                          + f" {check['name']} {check['detail']}")
                print(m.t("info_health_ok" if report["ok"]
                          else "info_health_warn"))
            elif choice == "11":
                selected = input(m.t("prompt_lang")).strip()
                m.lang = "vi" if selected == "2" else "en"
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
    parser.add_argument("--lang", choices=["en", "vi"], default=None)
    parser.add_argument("--root", default=os.environ.get(
        "PHP_MANAGER_ROOT", "/"),
        help="sandbox root prefix (testing); default /")
    parser.add_argument("--dry-run", action="store_true")
    sub = parser.add_subparsers(dest="command")

    def add(name, **kw):
        return sub.add_parser(name, **kw)

    p = add("inventory"); p.add_argument("--json", action="store_true")
    p = add("discover"); p.add_argument("--json", action="store_true")
    p.add_argument("--offline", action="store_true")
    p = add("plan"); p.add_argument("--version"); p.add_argument("--branch")
    p.add_argument("--json", action="store_true")
    p = add("dependencies"); p.add_argument("--with-nginx", action="store_true")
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
    p = add("setup-fpm"); p.add_argument("version")
    p.add_argument("--pools-from")
    p = add("switch-cli"); p.add_argument("version")
    p.add_argument("--allow-missing-extensions", action="store_true")
    p = add("switch-site"); p.add_argument("site"); p.add_argument("version")
    p.add_argument("--pool", default="www")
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
    p.add_argument("--sha256", help="operator-pinned PECL tarball SHA-256")
    p = add("tune"); p.add_argument("version")
    p.add_argument("--max-children", type=int)
    p = add("backup"); p.add_argument("--json", action="store_true")
    p = add("backups"); p.add_argument("--json", action="store_true")
    p = add("rollback"); p.add_argument("backup_id")
    p.add_argument("--confirm", required=True,
                   help="must be ROLLBACK-<backup-id>")
    p.add_argument("--allow-legacy-backup", action="store_true",
                   help="accept a pre-schema-3 manifest (no host/"
                        "integrity binding)")
    p = add("recover")
    p = add("retire"); p.add_argument("version")
    p.add_argument("--policy", choices=["keep", "disable", "remove"],
                   required=True)
    p.add_argument("--confirm")
    p.add_argument("--allow-apt-remove", action="store_true")
    p.add_argument("--mask", action="store_true")
    p = add("health"); p.add_argument("--json", action="store_true")
    return parser


def main(argv=None):
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    argv = list(sys.argv[1:] if argv is None else argv)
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
    if args.lang and not args.dry_run:
        save_lang(args.lang)
    m = Manager(root=args.root, lang=lang, dry_run=args.dry_run)
    m.lang_explicit = lang_explicit
    mutating = args.command in {
        "dependencies", "install", "upgrade", "setup-fpm", "switch-cli",
        "switch-site", "create-site", "switch-worker",
        "tune", "rollback", "retire", "backup", "recover"} or (
        args.command == "extensions"
        and getattr(args, "action", None) in ("enable", "disable", "pecl"))
    try:
        if (mutating or args.command is None) and not args.dry_run:
            m.acquire_lock()
        if args.command is None:
            m.preflight_mutating()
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
            release, _ = m.find_release(args.version, args.branch)
            plan = make_plan(m, release)
            if args.json:
                print(json.dumps(plan, indent=2, ensure_ascii=False))
            else:
                print(m.t("plan_title"))
                print(json.dumps(plan, indent=2, ensure_ascii=False))
        elif args.command == "dependencies":
            install_dependencies(m, with_nginx=args.with_nginx)
        elif args.command in ("install", "upgrade"):
            release, _ = m.find_release(args.version, args.branch)
            if m.find_installed(release["version"]):
                print(f"PHP {release['version']} already installed.")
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
                switch_cli(m, release["version"],
                           allow_missing=args.allow_missing_extensions)
            if args.switch_sites and not args.dry_run:
                for site in m.parse_sites():
                    switch_site(m, site["server_name"].split()[0],
                                release["version"],
                                allow_missing=args.allow_missing_extensions)
        elif args.command == "setup-fpm":
            m.preflight_mutating()
            setup_fpm(m, args.version, pools_from=args.pools_from)
        elif args.command == "switch-cli":
            m.preflight_mutating()
            switch_cli(m, args.version,
                       allow_missing=args.allow_missing_extensions)
        elif args.command == "switch-site":
            switch_site(m, args.site, args.version, pool=args.pool,
                        allow_missing=args.allow_missing_extensions,
                        verify_url=args.verify_url)
        elif args.command == "create-site":
            create_site(m, args.name, args.root_dir, args.port, args.version)
        elif args.command == "switch-worker":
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
                m.preflight_mutating()
                set_extension(m, args.version, args.extension,
                              args.action == "enable")
            elif args.action == "pecl":
                if not args.extension:
                    parser.error("extension name required")
                m.preflight_mutating()
                install_pecl(m, args.version, args.extension,
                             expected_sha256=args.sha256)
        elif args.command == "tune":
            m.preflight_mutating()
            apply_tune(m, args.version, max_children=args.max_children)
        elif args.command == "backup":
            backup = Backup(m, "manual")
            for path in ("/etc/nginx", "/etc/php", "/etc/systemd/system",
                         "/etc/supervisor", "/etc/cron.d"):
                target = m.p(path)
                if target.exists():
                    backup.snapshot(target)
            backup.snapshot_alternatives()
            backup_id = backup.save()
            print(json.dumps({"id": backup_id}) if args.json
                  else m.t("backup_created", id=backup_id))
        elif args.command == "backups":
            rows = list_backups(m)
            if args.json:
                print(json.dumps(rows, indent=2))
            else:
                for row in rows:
                    print(row["id"], row.get("created_at", ""))
        elif args.command == "rollback":
            if args.confirm != f"ROLLBACK-{args.backup_id}":
                raise ManagerError(m.t("err_confirm"), 3)
            restore_backup(m, args.backup_id,
                           allow_legacy=args.allow_legacy_backup)
            print(m.t("rollback_done", id=args.backup_id))
        elif args.command == "recover":
            recover_transaction(m)
        elif args.command == "retire":
            retire_old(m, args.version, args.policy, confirm=args.confirm,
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
        return 0
    except ManagerError as exc:
        print(m.t("failed", error=str(exc)), file=sys.stderr)
        return exc.code
    except (EOFError, KeyboardInterrupt):
        print(m.t("cancelled"), file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
