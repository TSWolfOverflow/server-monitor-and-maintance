#!/usr/bin/env bash
# Isolated integration checks in a throwaway sandbox root.
# No host service, package or configuration is touched.
# Usage: bash tests/integration-sandbox.sh
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
M=(python3 "$DIR/scripts/ubuntu-nginx/php-manager.py" --lang en)
ROOT="$(mktemp -d /tmp/php-manager-integration-XXXXXX)"
trap 'rm -rf "$ROOT"' EXIT
mkdir -p "$ROOT/etc/nginx/sites-available" "$ROOT/etc/nginx/sites-enabled" \
  "$ROOT/usr/bin" "$ROOT/opt/php-8.5.1/bin" "$ROOT/opt/php-8.5.1/etc/conf.d" \
  "$ROOT/opt/php-8.5.1/etc/pool.d" "$ROOT/opt/php-8.5.1/sbin" \
  "$ROOT/etc/alternatives" "$ROOT/var/www/example"
printf 'ID=ubuntu\nVERSION_ID="24.04"\n' > "$ROOT/etc/os-release"
printf 'events {}\nhttp { include /etc/nginx/conf.d/*.conf; include /etc/nginx/sites-enabled/*; }\n' > "$ROOT/etc/nginx/nginx.conf"
cat > "$ROOT/etc/nginx/sites-available/example.test" <<'EOF'
server {
 listen 80;
 server_name example.test;
 root /var/www/example;
 location ~ \.php$ { fastcgi_pass unix:/run/php/php8.3-fpm.sock; }
}
EOF
ln -s "$ROOT/etc/nginx/sites-available/example.test" \
  "$ROOT/etc/nginx/sites-enabled/example.test"
for spec in "usr/bin/php8.3 8.3.6" "opt/php-8.5.1/bin/php 8.5.1"; do
  set -- $spec
  cat > "$ROOT/$1" <<EOF
#!/bin/sh
for a in "\$@"; do
  case "\$a" in
    -v) echo 'PHP $2 (cli)'; exit 0;;
    -m) printf '[PHP Modules]\nCore\nmbstring\ncurl\n[Zend Modules]\n'; exit 0;;
    -r) echo '|0'; exit 0;;
  esac
done
echo 'PHP $2 (cli)'
EOF
  chmod 755 "$ROOT/$1"
done
printf '{"version": "8.5.1"}\n' > "$ROOT/opt/php-8.5.1/.php-manager.json"
ln -s "$ROOT/usr/bin/php8.3" "$ROOT/etc/alternatives/php"
ln -s /etc/alternatives/php "$ROOT/usr/bin/php"

pass() { echo "PASS: $*"; }
snapshot() { (cd "$ROOT" && find . -printf '%y %p %l\n' | sort && \
  find . -type f -exec sha256sum {} + | sort -k2); }

echo "== dry-run invariance (SEC-005) =="
BEFORE="$(snapshot)"
"${M[@]}" --root "$ROOT" --dry-run switch-site example.test 8.5.1 >/dev/null
"${M[@]}" --root "$ROOT" --dry-run switch-cli 8.5.1 >/dev/null
"${M[@]}" --root "$ROOT" --dry-run tune 8.5.1 >/dev/null
"${M[@]}" --root "$ROOT" --dry-run retire 8.5.1 --policy remove \
  --confirm REMOVE-8.5.1 >/dev/null
[[ "$(snapshot)" == "$BEFORE" ]] || { echo "FAIL: dry-run mutated tree"; exit 1; }
pass "dry-run tree identical"

echo "== backup + rollback round trip (SEC-001/003) =="
OUT="$("${M[@]}" --root "$ROOT" backup)"
BACKUP_ID="$(echo "$OUT" | sed -n 's/.*Backup created: //p' | head -1)"
[[ -n "$BACKUP_ID" ]] || { echo "FAIL: no backup id: $OUT"; exit 1; }
echo "changed" > "$ROOT/etc/nginx/sites-available/example.test"
"${M[@]}" --root "$ROOT" rollback "$BACKUP_ID" \
  --confirm "ROLLBACK-$BACKUP_ID" >/dev/null
grep -q "server_name example.test" \
  "$ROOT/etc/nginx/sites-available/example.test"
pass "rollback restored site"

echo "== malicious manifest rejected, zero mutation (SEC-001) =="
MANIFEST="$ROOT/var/backups/php-manager/$BACKUP_ID/manifest.json"
python3 - "$MANIFEST" "$ROOT" <<'PY'
import json, sys
path, root = sys.argv[1], sys.argv[2]
data = json.load(open(path))
for entry in data["entries"]:
    if entry.get("kind") == "path":
        entry["path"] = root + "/etc/passwd"
        break
json.dump(data, open(path, "w"))
PY
echo "original" > "$ROOT/etc/passwd"
BEFORE="$(snapshot)"
if "${M[@]}" --root "$ROOT" rollback "$BACKUP_ID" \
    --confirm "ROLLBACK-$BACKUP_ID" >/dev/null 2>&1; then
  echo "FAIL: malicious manifest accepted"; exit 1
fi
[[ "$(snapshot)" == "$BEFORE" ]] || { echo "FAIL: malicious rollback mutated"; exit 1; }
pass "malicious manifest rejected"

echo "== backup id traversal rejected =="
if "${M[@]}" --root "$ROOT" rollback "../../etc" \
    --confirm "ROLLBACK-../../etc" >/dev/null 2>&1; then
  echo "FAIL: traversal backup id accepted"; exit 1
fi
pass "backup id traversal rejected"
echo "ALL INTEGRATION-SANDBOX PASS"
