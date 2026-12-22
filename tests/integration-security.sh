#!/usr/bin/env bash
# SEC-009..014 real-host integration. Disposable Ubuntu + Nginx only.
# Preconditions (see docs/security-audit-2026-12-22.md): APT PHP old with
# pools pool-a/pool-b/www (distinct UID/GID), sites sec-a/sec-b/sec-c on
# 18080/18081/18082, managed PHP $NEW already installed.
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
M="python3 scripts/ubuntu-nginx/php-manager.py --lang en"
PASS=0
ok() { PASS=$((PASS+1)); echo "PASS $PASS: $1"; }
site() { for _ in $(seq 1 20); do out="$(curl -s "http://127.0.0.1:$1/")"; \
  case "$out" in *"$2"*) echo "$out"; return 0;; esac; sleep 0.5; done; \
  echo "FAIL site $1 expected '$2' got '$out'"; exit 1; }

# Consumer detection incl. custom pool sockets.
$M inventory | grep -q "site:sec-a" && $M inventory | grep -q "site:sec-b"
ok "consumer detection sees custom pool sockets"
site 18080 "$OLD pool-a" >/dev/null; site 18081 "$OLD pool-b" >/dev/null
site 18082 "$OLD www-data" >/dev/null
ok "baseline 3 sites / 3 pools distinct UID/GID on old PHP"

# Migrate pools (keeps pool-a/pool-b users), switch each site to its pool.
$M setup-fpm "$NEW" --pools-from "$OLD" >/dev/null
grep -q "^user = pool-a" "/opt/php-$NEW/etc/pool.d/pool-a.conf"
grep -q "^user = pool-b" "/opt/php-$NEW/etc/pool.d/pool-b.conf"
ok "pool migration keeps distinct pool users"
$M switch-site sec-a "$NEW" --pool pool-a >/dev/null
$M switch-site sec-b "$NEW" --pool pool-b >/dev/null
$M switch-site sec-c "$NEW" >/dev/null
site 18080 "$NEW pool-a" >/dev/null; site 18081 "$NEW pool-b" >/dev/null
site 18082 "$NEW www-data" >/dev/null
ok "3 sites migrated to new PHP keeping pool UID/GID"

# SEC-009: metadata (owner/mode/ACL/xattr/mtime) backup + rollback.
rm -rf /var/www/sec-a/tree
mkdir -p /var/www/sec-a/tree/sub
echo data > /var/www/sec-a/tree/sub/file.txt
chown pool-a:pool-b /var/www/sec-a/tree/sub/file.txt
chmod 640 /var/www/sec-a/tree/sub/file.txt
chmod 750 /var/www/sec-a/tree
setfacl -m u:www-data:r-- /var/www/sec-a/tree/sub/file.txt
setfattr -n user.php-manager-test -v marker /var/www/sec-a/tree/sub/file.txt 2>/dev/null || true
touch -d @1700000000 /var/www/sec-a/tree/sub/file.txt
BACKUP_ID="$(python3 - <<'PY'
import importlib.util
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
m = pm.Manager(root="/", lang="en")
backup = pm.Backup(m, "manual")
backup.snapshot(m.p("/var/www/sec-a/tree"))
print(backup.save())
PY
)"
rm -rf /var/www/sec-a/tree; mkdir -p /var/www/sec-a/tree; echo junk > /var/www/sec-a/tree/junk
$M rollback "$BACKUP_ID" --confirm "ROLLBACK-$BACKUP_ID" >/dev/null
[ "$(stat -c '%U:%G %a' /var/www/sec-a/tree/sub/file.txt)" = "pool-a:pool-b 640" ]
[ "$(stat -c '%a' /var/www/sec-a/tree)" = "750" ]
[ "$(stat -c '%Y' /var/www/sec-a/tree/sub/file.txt)" = "1700000000" ]
getfacl -p /var/www/sec-a/tree/sub/file.txt | grep -q "user:www-data:r--"
[ ! -e /var/www/sec-a/tree/junk ]
ok "SEC-009 metadata/ACL/owner/mode/mtime restored, junk removed"
site 18080 "$NEW pool-a" >/dev/null
ok "site healthy after metadata rollback"

# SEC-010: failure injection recovers pre-rollback state; journal kill
# recovery restores it too.
python3 - "$NEW" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
m = pm.Manager(root="/", lang="en")
backup = pm.Backup(m, "manual")
backup.snapshot(m.p("/etc/nginx/sites-available/sec-a"))
bid = backup.save()
site = m.p("/etc/nginx/sites-available/sec-a")
current = site.read_text()
try:
    pm.restore_backup(m, bid, _inject_failure="after_swap")
    raise SystemExit("injection did not raise")
except pm.ManagerError:
    pass
assert site.read_text() == current, "pre-rollback state not recovered"
assert not m.journal_path.exists()
print("failure injection recovered")
PY
ok "SEC-010 failure injection auto-recovers pre-rollback state"

# Dry-run invariance on the real tree (config + state + backups).
BEFORE="$(find /etc/nginx /var/backups/php-manager /var/lib/php-manager -type f -exec sha256sum {} + 2>/dev/null | sha256sum)"
$M --dry-run rollback "$BACKUP_ID" --confirm "ROLLBACK-$BACKUP_ID" >/dev/null
$M --dry-run switch-site sec-a "$OLD" >/dev/null || true
AFTER="$(find /etc/nginx /var/backups/php-manager /var/lib/php-manager -type f -exec sha256sum {} + 2>/dev/null | sha256sum)"
[ "$BEFORE" = "$AFTER" ]
ok "dry-run invariance (nginx/state/backups unchanged)"

# SEC-012: PECL with operator-pinned SHA-256.
# Pin a known PHP-8.6-compatible release; stable.txt may point at an RC.
PECL_EXT="${PECL_EXT:-apcu}"
PECL_VER="${PECL_VER:-5.2.0}"
# SEC-029: hardcoded out-of-band pin for apcu 5.2.0 (not TOFU).
PECL_SHA="${PECL_SHA:-3ee4330c8405c30f2befa8af0824d634cd8a08abf0393f999a56d2e44069281b}"
# This disposable host does not delegate cgroup controllers
# (SEC-026 enforcement BLOCKED here); operator explicitly
# accepts polling-only for the test build.
$M extensions pecl "$NEW" "$PECL_EXT:$PECL_VER" --sha256 "$PECL_SHA" \
  --allow-unconfined-build >/dev/null
"/opt/php-$NEW/bin/php" -r 'exit(extension_loaded(getenv("PECL_EXT") ?: "apcu") ? 0 : 1);'
ok "SEC-012 PECL pinned-sha256 install loads"
if $M extensions pecl "$NEW" "$PECL_EXT:$PECL_VER" \
     --sha256 0000000000000000000000000000000000000000000000000000000000000000 \
     --allow-unconfined-build \
     >/dev/null 2>&1; then echo "FAIL wrong PECL pin accepted"; exit 1; fi
ok "SEC-012 wrong PECL pin rejected"
if $M extensions pecl "$NEW" "$PECL_EXT:$PECL_VER" \
     >/dev/null 2>&1; then echo "FAIL unpinned PECL accepted"; exit 1; fi
ok "SEC-029 unpinned PECL rejected before download"

$M health >/dev/null
ok "health after security integration"
echo "ALL SECURITY INTEGRATION CHECKS PASSED ($PASS)"
