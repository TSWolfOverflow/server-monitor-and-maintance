#!/usr/bin/env bash
# SEC-015..018 real-host integration. Disposable Ubuntu + Nginx only.
# Preconditions: sites sec-a/sec-b/sec-c (18080/18081/18082) on managed
# PHP $NEW with pool-a/pool-b/www pools, APT PHP $OLD still installed.
set -euo pipefail
[ "${PHP_MANAGER_INTEGRATION:-}" = "1" ] || {
  echo "Refusing: set PHP_MANAGER_INTEGRATION=1 on a disposable host"; exit 2; }
[ "$(id -u)" = "0" ] || { echo "Must run as root"; exit 2; }
[ -f /etc/php-manager-integration-host ] || {
  echo "Refusing: missing disposable-host marker /etc/php-manager-integration-host"
  echo "Create it only on a throwaway test machine, never production."
  exit 2; }
OLD="${OLD:-8.3.6}"; NEW="${NEW:?set NEW=<managed php version>}"
cd "$(dirname "$0")/.."
# SEC-024: test copy lives in a temp dir, test user is removed by
# trap, and no sudoers entry is ever created. Nothing this script
# creates may survive it, pass or fail.
TMP_INSTALL="$(mktemp -d)"
CREATED_USER=0
cleanup() {
  rm -rf "$TMP_INSTALL"
  rm -f /tmp/sec-apt-before.json
  if [ "$CREATED_USER" = "1" ]; then
    userdel -r sec-sudo >/dev/null 2>&1 || true
  fi
  rm -f /etc/sudoers.d/sec-sudo
}
trap cleanup EXIT
install -d -m 0755 "$TMP_INSTALL/locales"
install -m 0755 scripts/ubuntu-nginx/php-manager.py \
  "$TMP_INSTALL/php-manager.py"
install -m 0644 scripts/ubuntu-nginx/locales/en.json \
  scripts/ubuntu-nginx/locales/vi.json \
  "$TMP_INSTALL/locales/"
chmod 0755 "$TMP_INSTALL"
M="python3 $TMP_INSTALL/php-manager.py --lang en"
PASS=0
# SEC-028 operator confirmation for this disposable host's
# third-party APT sources/hooks (exact finding-set token).
APT_TOKEN="$($M --dry-run dependencies 2>&1 | grep -oE 'TRUST-APT-[a-f0-9]+' | head -1 || true)"
[ -n "$APT_TOKEN" ] && export PHP_MANAGER_APT_TRUST_TOKEN="$APT_TOKEN"
ok() { PASS=$((PASS+1)); echo "PASS $PASS: $1"; }
site() { for _ in $(seq 1 20); do out="$(curl -s "http://127.0.0.1:$1/")"; \
  case "$out" in *"$2"*) echo "$out"; return 0;; esac; sleep 0.5; done; \
  echo "FAIL site $1 expected '$2' got '$out'"; exit 1; }
[ ! -e /var/lib/php-manager/rollback-journal.json ] || {
  echo "journal already present; recover first"; exit 1; }

site 18080 "$NEW pool-a" >/dev/null; site 18081 "$NEW pool-b" >/dev/null
site 18082 "$NEW www-data" >/dev/null
for sock in pool-a pool-b fpm; do
  [ "$(stat -c '%U:%G %a' "/run/php-src-$NEW/$sock.sock")" = "www-data:www-data 660" ]
done
$M health >/dev/null
ok "baseline multi-pool sites/sockets/health on managed PHP"

# SEC-015: direct non-root mutation refused; whole-process sudo works.
if id sec-sudo >/dev/null 2>&1; then
  echo "Refusing: sec-sudo already exists; not touching it"; exit 1
fi
useradd -m -s /bin/bash sec-sudo
CREATED_USER=1
# No sudoers entry: the sudo-mode check below simulates euid0 +
# SUDO_USER directly, so a passwordless-sudo grant is unnecessary residue.
if runuser -u sec-sudo -- $M tune "$NEW" >/dev/null 2>&1; then
  echo "FAIL non-root mutation accepted"; exit 1; fi
# This container sets NoNewPrivileges, so the sudo binary itself
# cannot elevate here (verified: sudo refuses). Simulate exactly
# what sudo produces -- euid 0 with SUDO_USER set -- which is the
# supported whole-process sudo code path; build_user must pick
# SUDO_USER, and the mutation must verify end to end.
SUDO_USER=sec-sudo python3 -c '
import importlib.util
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
assert pm.build_user() == ("sec-sudo", True), pm.build_user()
print("sudo-mode build user = sec-sudo")'
SUDO_USER=sec-sudo $M tune "$NEW" >/dev/null
site 18080 "$NEW pool-a" >/dev/null
ok "SEC-015 non-root refused, sudo-mode (euid0+SUDO_USER) verified"

# Dry-run invariance incl. package state and journal absence.
$M switch-cli "$NEW" >/dev/null
BEFORE="$(find /etc/nginx /var/backups/php-manager /var/lib/php-manager \
  -type f -exec sha256sum {} + 2>/dev/null | sha256sum)"
DPKG_BEFORE="$(dpkg-query -W -f='${Package} ${Version} ${Status}\n' | sha256sum)"
runuser -u sec-sudo -- $M --dry-run tune "$NEW" >/dev/null
$M --dry-run retire "$OLD" --policy remove --confirm "REMOVE-$OLD" \
  --allow-apt-remove >/dev/null
AFTER="$(find /etc/nginx /var/backups/php-manager /var/lib/php-manager \
  -type f -exec sha256sum {} + 2>/dev/null | sha256sum)"
DPKG_AFTER="$(dpkg-query -W -f='${Package} ${Version} ${Status}\n' | sha256sum)"
[ "$BEFORE" = "$AFTER" ] && [ "$DPKG_BEFORE" = "$DPKG_AFTER" ]
[ ! -e /var/lib/php-manager/rollback-journal.json ]
ok "dry-run invariance (files/state/packages/journal)"

# SEC-016: malicious unsigned journal cannot delete a sentinel.
echo keep > /etc/nginx/sec-sentinel.conf
python3 - <<'PY'
import json, hashlib, pathlib
machine = pathlib.Path("/etc/machine-id").read_text().strip()
host = hashlib.sha256(("php-manager:" + machine).encode()).hexdigest()
journal = {"backup_id": "20261222T000000-manual-1",
           "pre_rollback_id": "20261222T000000-pre-rollback-1",
           "host_id": host, "phase": "swapped", "pid": 1,
           "records": [{"stage": "/etc/nginx/sec-sentinel.conf",
                        "trash": "/etc/nginx"}]}
path = pathlib.Path("/var/lib/php-manager/rollback-journal.json")
path.write_text(json.dumps(journal)); path.chmod(0o600)
PY
if $M recover >/dev/null 2>&1; then
  echo "FAIL malicious journal accepted"; exit 1; fi
[ "$(cat /etc/nginx/sec-sentinel.conf)" = "keep" ]
rm -f /var/lib/php-manager/rollback-journal.json /etc/nginx/sec-sentinel.conf
ok "SEC-016 malicious journal rejected, sentinel intact"

# SEC-017: nginx failure during recovery keeps journal; recover retries.
python3 - <<'PY'
import importlib.util
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
m = pm.Manager(root="/", lang="en")
site = m.p("/etc/nginx/sites-available/sec-a")
backup = pm.Backup(m, "manual")
backup.snapshot(site); backup.snapshot_service("nginx.service")
bid = backup.save()
current = site.read_text()
m.nginx_test_and_reload = lambda expected_active=None: (_ for _ in ()).throw(
    pm.ManagerError("nginx broken"))
try:
    pm.restore_backup(m, bid)
    raise SystemExit("rollback unexpectedly succeeded")
except pm.ManagerError:
    pass
assert site.read_text() == current
assert m.journal_path.exists(), "journal must survive failed recovery"
print("journal kept after failed recovery")
PY
$M recover >/dev/null
[ ! -e /var/lib/php-manager/rollback-journal.json ]
site 18080 "$NEW pool-a" >/dev/null
ok "SEC-017 failed recovery keeps journal, recover verifies+clears"

# SIGKILL mid-rollback (after swap, during nginx phase), then recover.
set +e
python3 - <<'PY'
import importlib.util, os, signal
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
m = pm.Manager(root="/", lang="en")
site = m.p("/etc/nginx/sites-available/sec-a")
backup = pm.Backup(m, "manual")
backup.snapshot(site); backup.snapshot_service("nginx.service")
bid = backup.save()
site.write_text(site.read_text() + "# sigkill-marker\n")
def kill(expected_active=None):
    os.kill(os.getpid(), signal.SIGKILL)
m.nginx_test_and_reload = kill
pm.restore_backup(m, bid)
PY
RC=$?
set -e
[ "$RC" = "137" ]
[ -e /var/lib/php-manager/rollback-journal.json ]
grep -q "sigkill-marker" /etc/nginx/sites-available/sec-a || true
$M recover >/dev/null
grep -q "sigkill-marker" /etc/nginx/sites-available/sec-a
[ ! -e /var/lib/php-manager/rollback-journal.json ]
python3 - <<'PY'
from pathlib import Path
site = Path("/etc/nginx/sites-available/sec-a")
site.write_text(site.read_text().replace("# sigkill-marker\n", ""))
PY
systemctl reload nginx
site 18080 "$NEW pool-a" >/dev/null
ok "SIGKILL mid-rollback journaled, recover restored pre-state"

# SEC-018: SIGKILL inside an APT transaction; recover exact pre-state.
PKG="php${OLD%.*}-xsl"
BEFORE_STATE="$(dpkg-query -W -f='${Status}' "$PKG" 2>/dev/null || echo absent)"
set +e
python3 - "$PKG" <<'PY'
import importlib.util, os, signal, sys
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
m = pm.Manager(root="/", lang="en")
pkg = sys.argv[1]
backup = pm.Backup(m, "dependencies")
backup.snapshot_apt_state([pkg]); backup_id = backup.save()
pre = pm.Backup(m, "pre-rollback")
pre.snapshot_apt_state([pkg]); pre_id = pre.save()
candidate = pm._apt_simulate(m, ["install", pkg])[0][pkg]
def perform():
    result = pm._apt_run(m, ["install", "--", f"{pkg}={candidate}"])
    assert result.returncode == 0, result.stderr
    os.kill(os.getpid(), signal.SIGKILL)
pm._run_apt_transaction(m, backup_id, pre_id, perform, lambda: [])
PY
RC=$?
set -e
[ "$RC" = "137" ]
[ -e /var/lib/php-manager/rollback-journal.json ]
$M recover >/dev/null
AFTER_STATE="$(dpkg-query -W -f='${Status}' "$PKG" 2>/dev/null || echo absent)"
[ "$BEFORE_STATE" = "$AFTER_STATE" ]
[ ! -e /var/lib/php-manager/rollback-journal.json ]
ok "SEC-018 SIGKILL in APT transaction recovered exact package state"

# Package transaction failure: bogus exact version, state unchanged.
python3 - "$PKG" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
m = pm.Manager(root="/", lang="en")
before = pm.apt_state_snapshot(m, [sys.argv[1]])
desired = [dict(before[0], state="installed", version="0.0.0-bogus")]
try:
    failures = pm.reconcile_apt_state(m, desired)
except pm.ManagerError:
    failures = ["simulation refused"]
assert failures, "bogus version must fail"
after = pm.apt_state_snapshot(m, [sys.argv[1]])
assert before == after, (before, after)
print("bogus package version refused, state unchanged")
PY
ok "SEC-018 package failure leaves exact state unchanged"

# SEC-018: retire APT PHP (exact .deb cache), then rollback exact state.
$M switch-cli "$NEW" >/dev/null
python3 - "$OLD" > /tmp/sec-apt-before.json <<'PY'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
m = pm.Manager(root="/", lang="en")
branch = pm.branch_of(sys.argv[1])
names = [p["name"] for p in pm.apt_php_packages(m, branch)]
print(json.dumps(pm.apt_state_snapshot(m, names)))
PY
# SEC-028: this host has third-party APT sources/hooks; the
# operator confirms the exact finding set via its token.
APT_CONFIRM=""
[ -n "$APT_TOKEN" ] && APT_CONFIRM="--confirm-third-party-apt $APT_TOKEN"
if env -u PHP_MANAGER_APT_TRUST_TOKEN $M retire "$OLD" --policy remove --confirm "REMOVE-$OLD" \
     --allow-apt-remove >/dev/null 2>&1 && [ -n "$APT_TOKEN" ]; then
  echo "FAIL SEC-028: APT retire not blocked"; exit 1; fi
ok "SEC-028 third-party APT blocked without confirmation"
REMOVE_OUT="$($M retire "$OLD" --policy remove --confirm "REMOVE-$OLD" \
  --allow-apt-remove $APT_CONFIRM)"
echo "$REMOVE_OUT"
REMOVE_ID="$(echo "$REMOVE_OUT" | grep -oE '[0-9]{8}T[0-9]{6}-remove-[0-9]+' | head -1)"
[ -n "$REMOVE_ID" ]
[ ! -e "/usr/bin/php${OLD%.*}" ]
site 18080 "$NEW pool-a" >/dev/null
ok "SEC-018 APT PHP removed under journal, sites stay on new PHP"
$M rollback "$REMOVE_ID" --confirm "ROLLBACK-$REMOVE_ID" $APT_CONFIRM >/dev/null
python3 - "$OLD" <<'PY'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
m = pm.Manager(root="/", lang="en")
before = json.load(open("/tmp/sec-apt-before.json"))
after = pm.apt_state_snapshot(m, [p["name"] for p in before])
assert before == after, [x for x in zip(before, after) if x[0] != x[1]]
print("exact APT state restored:", len(before), "packages")
PY
systemctl is-active "php${OLD%.*}-fpm.service" >/dev/null
site 18080 "$NEW pool-a" >/dev/null
ok "SEC-018 rollback restored exact APT state + old FPM runtime"

# Restart persistence proxy (actual reboot is NOT_RUN; see report):
# enabled units survive service restarts with sockets/sites healthy.
for unit in nginx "php-src-$NEW-fpm" "php${OLD%.*}-fpm" sec-worker; do
  [ "$(systemctl is-enabled "$unit")" = "enabled" ]
done
systemctl restart nginx "php-src-$NEW-fpm" sec-worker
site 18080 "$NEW pool-a" >/dev/null; site 18081 "$NEW pool-b" >/dev/null
site 18082 "$NEW www-data" >/dev/null
$M health >/dev/null
[ ! -e /var/lib/php-manager/rollback-journal.json ]
ok "restart persistence: enabled units, pools, worker, health"

cleanup
trap - EXIT
id sec-sudo >/dev/null 2>&1 && { echo "FAIL residue: sec-sudo user"; exit 1; }
[ ! -e /etc/sudoers.d/sec-sudo ] || { echo "FAIL residue: sudoers"; exit 1; }
[ ! -e /tmp/sec-apt-before.json ] || { echo "FAIL residue: tmp json"; exit 1; }
ok "SEC-024 no test user/sudoers/tmp residue"
echo "ALL SEC-015..018 INTEGRATION CHECKS PASSED ($PASS)"
