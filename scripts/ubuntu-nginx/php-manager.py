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
import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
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
        self.dir = manager.backup_root / self.id
        self.entries = []
        self._seen = set()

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
        entry = {"kind": "path", "path": str(path)}
        if path.is_symlink():
            entry.update(type="symlink", target=os.readlink(path))
        elif path.is_dir():
            info = path.lstat()
            entry.update(type="dir", mode=oct(stat.S_IMODE(info.st_mode)),
                         uid=info.st_uid, gid=info.st_gid)
            if not self.m.dry_run:
                require_space(self.m.backup_root, tree_size(path),
                              f"backup of {path}")
                self._ensure()
                copy = self.dir / "files" / str(len(self.entries))
                shutil.copytree(path, copy, symlinks=True)
                entry.update(copy=str(copy.relative_to(self.dir)),
                             sha256=tree_digest(copy))
        elif path.exists():
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise ManagerError(f"Refusing to snapshot special file: {path}", 4)
            entry.update(type="file", mode=oct(stat.S_IMODE(info.st_mode)),
                         uid=info.st_uid, gid=info.st_gid)
            if not self.m.dry_run:
                require_space(self.m.backup_root, info.st_size,
                              f"backup of {path}")
                self._ensure()
                copy = self.dir / "files" / str(len(self.entries))
                try:
                    shutil.copy2(path, copy)
                except PermissionError:
                    self.m.run(["cp", "-a", "--", str(path), str(copy)],
                               privileged=True)
                    self.m.run(["chown", f"{os.getuid()}:{os.getgid()}",
                                str(copy)], privileged=True)
                copy.chmod(0o600)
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
        manifest = {"id": self.id, "schema": 2,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "root": str(self.m.root), "entries": self.entries}
        tmp = self.dir / ".manifest.json.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(manifest, indent=2) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.dir / "manifest.json")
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
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(content)
                os.chmod(tmp_name, mode)
                os.replace(tmp_name, path)  # atomic; never follows symlink
            except BaseException:
                Path(tmp_name).unlink(missing_ok=True)
                raise
            return
        with tempfile.NamedTemporaryFile("w", delete=False,
                                         encoding="utf-8") as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        try:
            self.run(["install", "-D", "-m", oct(mode)[2:], tmp_path,
                      str(path)], privileged=True)
        finally:
            os.unlink(tmp_path)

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
        result = self.run([row["binary"], "-n", "-m"], check=False,
                          capture=True, timeout=30)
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
            pools.append({"file": str(conf),
                          "name": name.group(1) if name else conf.stem,
                          "listen": listen.group(1) if listen else None,
                          "user": user.group(1) if user else None})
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
            if pool["listen"] and (f"php{branch}" in pool["listen"]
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

def _validate_backup(m, backup_id):
    """SEC-001/003: fully validate a backup before any mutation.

    Returns (backup_dir, manifest, prepared entries). Raises on any
    schema, containment, ownership, permission or checksum problem.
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
            if info.st_mode & 0o022:
                raise ManagerError(
                    f"Backup directory is group/world-writable: {directory}", 4)
    manifest_path = backup_dir / "manifest.json"
    info = manifest_path.lstat() if manifest_path.exists() else None
    if info is None or not stat.S_ISREG(info.st_mode) \
            or info.st_uid not in trusted_uids or info.st_mode & 0o022:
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
    entries = manifest.get("entries")
    if not isinstance(entries, list) or len(entries) > 10000:
        raise ManagerError("Backup manifest entries invalid", 4)
    root = Path(m.root).resolve(strict=False)
    prepared = []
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
            prepared.append((entry, None, None))
        elif kind == "alternatives":
            target = entry.get("target")
            if target is not None:
                if not isinstance(target, str) or not re.fullmatch(
                        r"(?:/opt/php-\d+\.\d+\.\d+/bin/php|/usr/bin/php\d+\.\d+)",
                        target.replace(str(m.root), "", 1)
                        if m.sandbox else target):
                    raise ManagerError("Backup alternatives target invalid", 4)
            prepared.append((entry, None, None))
        elif kind == "apt_removed":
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


def restore_backup(m, backup_id):
    """SEC-001/003/007/008: validate everything first, stage beside the
    destination, swap atomically, keep the replaced data until the whole
    restore (files + services + nginx + apt) verifies, and never report
    success when a step failed."""
    _backup_dir, _manifest, prepared = _validate_backup(m, backup_id)
    if m.dry_run:
        for entry, path, _copy in prepared:
            print(f"  [dry-run] restore {entry.get('kind')} "
                  f"{path or entry.get('unit') or ''}")
        print(m.t("dry_run"))
        return backup_id
    # Disk space for staging every restored tree (SEC-008).
    needed = {}
    for entry, path, copy in prepared:
        if copy is not None:
            probe = path.parent
            while not probe.exists() and probe.parent != probe:
                probe = probe.parent
            needed[probe] = needed.get(probe, 0) + tree_size(copy)
    for probe, size in needed.items():
        require_space(probe, size, f"rollback staging on {probe}")
    touched_nginx = touched_unit = False
    staged = []   # (path, staged_path_or_None, trash_path_or_None)
    failures = []
    try:
        # Phase 1: stage all content beside its destination. Nothing
        # current is removed yet.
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
                stage = path.parent / f".{path.name}.restore-{os.getpid()}"
                if stage.exists() or stage.is_symlink():
                    m.remove_system_path(stage)
                if entry["type"] == "dir":
                    shutil.copytree(copy, stage, symlinks=True)
                else:
                    shutil.copy2(copy, stage)
                os.chmod(stage, int(entry["mode"], 8))
                if not m.sandbox and os.geteuid() == 0 \
                        and "uid" in entry:
                    os.chown(stage, entry["uid"], entry["gid"])
            elif entry["type"] == "symlink":
                path.parent.mkdir(parents=True, exist_ok=True)
                stage = path.parent / f".{path.name}.restore-{os.getpid()}"
                if stage.exists() or stage.is_symlink():
                    m.remove_system_path(stage)
                stage.symlink_to(entry["target"])
            staged.append([path, stage, None, entry])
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
                trash = path.parent / f".{path.name}.pre-rollback-{os.getpid()}"
                if trash.exists() or trash.is_symlink():
                    m.remove_system_path(trash)
                os.rename(path, trash)
            record[2] = trash
            if stage is not None:
                os.rename(stage, path)
                record[1] = None
        # Phase 3: services, alternatives, apt. Collect every failure.
        if touched_unit and not m.sandbox and m.systemd_running():
            result = m.run(["systemctl", "daemon-reload"], privileged=True,
                           check=False, capture=True)
            if result.returncode != 0:
                failures.append("systemctl daemon-reload failed")
        for entry, _path, _copy in reversed(prepared):
            kind = entry.get("kind")
            try:
                if kind == "service":
                    unit = entry["unit"]
                    actions = []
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
                            failures.append(f"{unit} is not active after restore")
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
                failures.append(f"nginx: {exc}")
        if failures:
            raise ManagerError(
                "Rollback incomplete; replaced data kept beside the "
                "destinations as .pre-rollback-* for manual recovery. "
                "Failures: " + "; ".join(failures), 4)
    except BaseException:
        # Remove unswapped stages; trash (pre-rollback data) is kept
        # whenever a swap already happened so nothing is lost.
        for _path, stage, _trash, _entry in staged:
            if stage is not None and (stage.exists() or stage.is_symlink()):
                m.remove_system_path(stage)
        raise
    for _path, _stage, trash, _entry in staged:
        if trash is not None and (trash.exists() or trash.is_symlink()):
            m.remove_system_path(trash)
    m.log("rollback", backup_id)
    return backup_id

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
                    try:
                        while True:
                            chunk = os.read(src, 1024 * 1024)
                            if not chunk:
                                break
                            os.write(dst, chunk)
                    finally:
                        os.close(dst)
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
            if m.dry_run:
                print(m.t("dry_run"))
                print(content)
            else:
                m.write_system_file(target, content)
        if max_children and row["kind"] == "managed":
            for conf in sorted((m.prefix(version) / "etc" / "pool.d")
                               .glob("*.conf")):
                backup.snapshot(conf)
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
    require_space(opt_parent, 2 * 1024 ** 3, "PHP install prefix")
    require_space("/var/tmp" if not m.sandbox else m.state_dir,
                  2 * 1024 ** 3, "PHP build tree")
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
                                     dir="/var/tmp"))
        shutil.chown(work, user=user)
        work.chmod(0o700)
    else:
        cache = Path.home() / ".cache" / "php-manager"
        cache.mkdir(parents=True, exist_ok=True)
        work = Path(tempfile.mkdtemp(prefix="build-", dir=str(cache)))
    backup = Backup(m, "install")
    backup.snapshot(prefix)
    backup.snapshot(m.p(f"/etc/systemd/system/php-src-{version}-fpm.service"))
    tmp_prefix = prefix.parent / f".php-{version}.tmp-{os.getpid()}"
    try:
        print(m.t("info_downloading", version=version))
        tarball = work / f"php-{version}.tar.xz"
        url = DOWNLOAD_URL.format(version=version)
        opener = urllib.request.build_opener(_HttpsOnlyRedirect)
        request = urllib.request.Request(
            url, headers={"User-Agent": "php-manager/1.0"})
        with opener.open(request, timeout=120) as response, \
                open(tarball, "wb") as out:
            shutil.copyfileobj(response, out, 1024 * 1024)
        if tarball.stat().st_size > 512 * 1024 * 1024:
            raise ManagerError("PHP tarball too large", 5)
        if file_digest(tarball) != release["sha256"]:
            raise ManagerError(m.t("err_sha"), 4)
        if gpg_keyring:
            signature = work / f"php-{version}.tar.xz.asc"
            sig_request = urllib.request.Request(
                url + ".asc", headers={"User-Agent": "php-manager/1.0"})
            with opener.open(sig_request, timeout=60) as response, \
                    open(signature, "wb") as out:
                shutil.copyfileobj(response, out)
            result = m.run(["gpg", "--no-default-keyring", "--homedir",
                            str(work), "--keyring", gpg_keyring, "--verify",
                            str(signature), str(tarball)],
                           check=False, capture=True)
            if result.returncode != 0:
                raise ManagerError(m.t("err_gpg"), 4)
        if drop and not m.sandbox:
            shutil.chown(tarball, user=user)
        source_dir = work / f"php-{version}"
        with tarfile.open(tarball) as archive:
            archive.extractall(work, filter="data")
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
        require_space(opt_parent, tree_size(staged_prefix),
                      "staged PHP prefix")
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
            m.run(["mv", str(tmp_prefix), str(prefix)], privileged=True)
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


def install_pecl(m, version, extension):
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
    build_pecl_tarball(m, version, name, pin)
    return set_extension(m, version, name, True)


def build_pecl_tarball(m, version, name, pin):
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
        work = Path(tempfile.mkdtemp(prefix="php-manager-pecl-",
                                     dir="/var/tmp"))
        shutil.chown(work, user=user)
        work.chmod(0o700)
    else:
        work = Path(tempfile.mkdtemp(prefix="php-manager-pecl-"))
    try:
        require_space(work, 512 * 1024 * 1024, "PECL build tree")
        tarball = work / f"{name}-{pin}.tgz"
        request = urllib.request.Request(
            url, headers={"User-Agent": "php-manager/1.0"})
        with urllib.request.urlopen(request, timeout=60) as response:
            if not response.geturl().startswith("https://pecl.php.net/"):
                raise ManagerError("Refusing PECL redirect outside "
                                   "pecl.php.net", 5)
            with open(tarball, "wb") as out:
                shutil.copyfileobj(response, out)
        if tarball.stat().st_size > 256 * 1024 * 1024:
            raise ManagerError("PECL tarball too large", 5)
        with tarfile.open(tarball) as archive:
            archive.extractall(work, filter="data")
        source = work / f"{name}-{pin}"
        if not source.is_dir() or source.is_symlink():
            candidates = [d for d in work.iterdir()
                          if d.is_dir() and not d.is_symlink()]
            if len(candidates) != 1:
                raise ManagerError("Unexpected PECL tarball layout")
            source = candidates[0]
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
        require_space(ext_dir, info.st_size, "PECL artifact install")
        if m.sandbox or os.geteuid() == 0:
            ext_dir.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(dir=str(ext_dir),
                                            prefix=".pecl-")
            try:
                with open(so, "rb") as src, os.fdopen(fd, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                os.chmod(tmp_name, 0o755)
                if file_digest(tmp_name) != digest:
                    raise ManagerError("PECL artifact changed during install", 4)
                os.replace(tmp_name, target)
            except BaseException:
                Path(tmp_name).unlink(missing_ok=True)
                raise
        else:
            m.run(["install", "-m", "0755", "--", str(so), str(target)],
                  privileged=True)
        backup.save()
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
    p = add("tune"); p.add_argument("version")
    p.add_argument("--max-children", type=int)
    p = add("backup"); p.add_argument("--json", action="store_true")
    p = add("backups"); p.add_argument("--json", action="store_true")
    p = add("rollback"); p.add_argument("backup_id")
    p.add_argument("--confirm", required=True,
                   help="must be ROLLBACK-<backup-id>")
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
        "tune", "rollback", "retire", "backup"} or (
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
                install_pecl(m, args.version, args.extension)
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
            restore_backup(m, args.backup_id)
            print(m.t("rollback_done", id=args.backup_id))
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
