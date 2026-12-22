#!/usr/bin/env bash
# Integration phase 2 for a disposable Ubuntu + Nginx test host.
#
# Preconditions (phase 1, done manually or by your provisioning):
#   - APT PHP (old) + Nginx running
#   - sites php-manager-test (:18080) and php-manager-test2 (:18081)
#     serving "PHP <old-version>" via the old FPM socket
#   - systemd worker php-manager-worker, Supervisor program
#     php-manager-worker and /etc/cron.d/php-manager-test using old PHP
#   - new PHP already installed side-by-side by php-manager
#
# Usage:
#   PHP_MANAGER_INTEGRATION=1 OLD_VERSION=8.3.6 NEW_VERSION=8.6.1 \
#     bash tests/integration-ubuntu.sh
#
# This switches real services on the host. Never run on production.
set -euo pipefail
[[ "${PHP_MANAGER_INTEGRATION:-}" == "1" ]] || {
  echo "Set PHP_MANAGER_INTEGRATION=1 on a disposable test host."; exit 2; }
[ -f /etc/php-manager-integration-host ] || {
  echo "Refusing: missing disposable-host marker /etc/php-manager-integration-host"
  echo "Create it only on a throwaway test machine, never production."
  exit 2; }
[[ $EUID -eq 0 ]] || { echo "Run as root on the test host."; exit 2; }
OLD="${OLD_VERSION:?OLD_VERSION required}"
NEW="${NEW_VERSION:?NEW_VERSION required}"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
M=(python3 "$DIR/scripts/ubuntu-nginx/php-manager.py" --lang en)

pass() { echo "PASS: $*"; }
assert_contains() { # haystack needle label
  [[ "$1" == *"$2"* ]] || { echo "FAIL: $3 (got: $1)"; exit 1; }
  pass "$3"
}
assert_url_contains() { # url needle label; nginx reload is graceful
  local body=""
  for _ in $(seq 1 20); do
    body="$(curl -fsS "$1" || true)"
    [[ "$body" == *"$2"* ]] && { pass "$3"; return; }
    sleep 0.5
  done
  echo "FAIL: $3 (got: $body)"; exit 1
}

echo "== baseline =="
assert_url_contains http://127.0.0.1:18080/ "PHP $OLD" "site1 old"
assert_url_contains http://127.0.0.1:18081/ "PHP $OLD" "site2 old"
"${M[@]}" extensions check "$NEW" --from-version "$OLD"
pass "extension parity $OLD -> $NEW"
"${M[@]}" health

echo "== switch site1 only =="
OUT="$("${M[@]}" switch-site php-manager-test "$NEW" \
  --verify-url http://127.0.0.1:18080/)"
echo "$OUT"
BACKUP_ID="$(echo "$OUT" | sed -n 's/.*Backup created: //p' | head -1)"
assert_url_contains http://127.0.0.1:18080/ "PHP $NEW" "site1 new"
assert_url_contains http://127.0.0.1:18081/ "PHP $OLD" "site2 still old"

echo "== rollback site1, then switch again =="
"${M[@]}" rollback "$BACKUP_ID" --confirm "ROLLBACK-$BACKUP_ID"
assert_url_contains http://127.0.0.1:18080/ "PHP $OLD" "site1 rolled back"
"${M[@]}" switch-site php-manager-test "$NEW" \
  --verify-url http://127.0.0.1:18080/
assert_url_contains http://127.0.0.1:18080/ "PHP $NEW" "site1 new again"

echo "== disable old must be blocked while consumers remain =="
if "${M[@]}" retire "$OLD" --policy disable; then
  echo "FAIL: disable old succeeded with consumers present"; exit 1
fi
pass "disable blocked with consumers"

echo "== switch everything else =="
"${M[@]}" switch-site php-manager-test2 "$NEW" \
  --verify-url http://127.0.0.1:18081/
"${M[@]}" switch-cli "$NEW"
assert_contains "$(php -v | head -1)" "PHP $NEW" "default CLI new"
rm -f /tmp/php-manager-worker-version.txt
"${M[@]}" switch-worker /etc/systemd/system/php-manager-worker.service "$NEW"
sleep 2
assert_contains "$(cat /tmp/php-manager-worker-version.txt)" "$NEW" \
  "systemd worker new"
"${M[@]}" switch-worker /etc/supervisor/conf.d/php-manager-worker.conf "$NEW"
sleep 2
supervisorctl status php-manager-worker | grep -q RUNNING
pass "supervisor worker running on new PHP"
"${M[@]}" switch-worker /etc/cron.d/php-manager-test "$NEW"
grep -q "/opt/php-$NEW/bin/php" /etc/cron.d/php-manager-test
pass "cron switched"
assert_url_contains http://127.0.0.1:18081/ "PHP $NEW" "site2 new"
"${M[@]}" health
pass "health after cutover"

echo "== tune profile values =="
"${M[@]}" tune "$NEW"
grep -q '^expose_php=Off' "/opt/php-$NEW/etc/conf.d/90-php-manager.ini"
grep -q '^cgi.fix_pathinfo=0' "/opt/php-$NEW/etc/conf.d/90-php-manager.ini"
pass "tune ini values"

echo "== disable old PHP (no consumers left) =="
"${M[@]}" retire "$OLD" --policy keep
"${M[@]}" retire "$OLD" --policy disable
assert_contains "$(curl -fsS http://127.0.0.1:18080/)" "PHP $NEW" \
  "site1 unaffected by old disable"
[[ "$(systemctl is-enabled "php${OLD%.*}-fpm" || true)" == "disabled" ]]
pass "old FPM disabled"

echo "ALL INTEGRATION CHECKS PASSED"
