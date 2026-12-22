#!/usr/bin/env bash
# SEC-030..034: host filesystem permission/owner invariance
# around isolated build steps: success, failure, abort
# (SIGTERM to the tree), and recovery cleanup after SIGKILL.
# Disposable host only (root + marker), like the other
# integration scripts. This tests isolation, not cgroup
# enforcement, so it drives the bootstrap directly.
set -u
cd "$(dirname "$0")/.." || exit 2
if [ "$(id -u)" != 0 ] || [ "${PHP_MANAGER_INTEGRATION:-}" != 1 ] \
    || [ ! -f /etc/php-manager-integration-host ]; then
    echo "BLOCKED: needs root, PHP_MANAGER_INTEGRATION=1 and" \
        "/etc/php-manager-integration-host (disposable host)"
    exit 2
fi
python3 - <<'PY'
import importlib.util, os, signal, subprocess, sys, time
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
m = pm.Manager()
work = "/var/lib/php-manager-build/invariance"
os.makedirs(work, exist_ok=True)
os.chown(work, 65534, 65534); os.chmod(work, 0o700)
WATCH = ["/", "/tmp", "/var/tmp", "/run", "/usr", "/etc", "/opt",
         "/var", "/var/www", "/var/lib/php-manager-build", work]
def snap():
    out = {}
    for path in WATCH:
        st = os.lstat(path)
        out[path] = (oct(st.st_mode & 0o7777), st.st_uid, st.st_gid)
    return out
def run_isolated(cmd, **kw):
    rootfs = pm.create_rootfs_dir()
    argv, _ = pm.isolated_argv(m, cmd, work, work,
                               ro_paths=["/opt/php-8.6.1"]
                               if os.path.isdir("/opt/php-8.6.1")
                               else [], rootfs=rootfs)
    # Same supervisor wrap as run_as_build_user: SIGTERM to the
    # tree must kill it (pid-ns init ignores bare SIGTERM).
    argv = [sys.executable, "-c", pm.BUILD_SUPERVISOR,
            str(os.getpid()), pm._proc_starttime(os.getpid()),
            "--"] + argv
    return rootfs, argv
failures = []
def check(label, before):
    after = snap()
    if after != before:
        failures.append(label)
        print(f"FAIL {label}: host stat changed")
        for k in before:
            if before[k] != after[k]:
                print(f"  {k}: {before[k]} -> {after[k]}")
    else:
        print(f"PASS {label}: host mode/uid/gid invariant")

# success
before = snap()
rootfs, argv = run_isolated(["sh", "-c",
    "echo ok >/dev/null; echo x > probe.txt; "
    "touch /usr/evil 2>/dev/null && exit 9; "
    "grep -q 'NoNewPrivs:.1' /proc/self/status"])
r = subprocess.run(argv, capture_output=True, text=True, timeout=60)
pm.remove_rootfs_dir(rootfs)
assert r.returncode == 0, (r.returncode, r.stderr)
assert not os.path.exists(rootfs)
check("success", before)

# failure
before = snap()
rootfs, argv = run_isolated(["sh", "-c", "exit 3"])
r = subprocess.run(argv, capture_output=True, text=True, timeout=60)
pm.remove_rootfs_dir(rootfs)
assert r.returncode == 3, r.returncode
check("failure", before)

# abort: SIGTERM the whole tree mid-sleep
before = snap()
rootfs, argv = run_isolated(["sleep", "30"])
proc = subprocess.Popen(argv, start_new_session=True)
time.sleep(2)
os.killpg(proc.pid, signal.SIGTERM)
proc.wait(timeout=15)
pm.remove_rootfs_dir(rootfs)
check("abort", before)

# recovery: SIGKILL wrapper, rootfs left behind, cleanup after
before = snap()
rootfs, argv = run_isolated(["sleep", "30"])
proc = subprocess.Popen(argv, start_new_session=True)
time.sleep(2)
os.killpg(proc.pid, signal.SIGKILL)
proc.wait(timeout=15)
time.sleep(1)
pm.remove_rootfs_dir(rootfs)
assert not os.path.exists(rootfs), "rootfs residue after recovery"
check("recovery-cleanup", before)

# symlink / unsafe rootfs must be refused, host untouched
before = snap()
link = "/run/php-manager-rootfs-attack"
try: os.unlink(link)
except OSError: pass
os.symlink("/tmp", link)
argv, _ = pm.isolated_argv(m, ["true"], work, work, rootfs=link)
r = subprocess.run(argv, capture_output=True, text=True, timeout=60)
os.unlink(link)
assert r.returncode != 0, "symlinked rootfs was accepted"
check("symlink-rootfs-refused", before)

# recover with no journal is a no-op for host permissions
journal = m.journal_path
if not journal.exists():
    before = snap()
    r = subprocess.run(
        [sys.executable, "scripts/ubuntu-nginx/php-manager.py",
         "recover"], capture_output=True, text=True, timeout=60)
    print("recover rc", r.returncode, r.stdout.strip())
    check("recover-no-journal", before)
else:
    print("NOT_RUN recover: journal present on this host")

print("FAILURES:", failures if failures else "none")
sys.exit(1 if failures else 0)
PY
