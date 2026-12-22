#!/usr/bin/env bash
# Low-resource matrix on a disposable host: cgroup-limited scopes.
# 256MiB/512MiB/1GiB must refuse PHP build safely; sites keep serving.
set -euo pipefail
[ "${PHP_MANAGER_INTEGRATION:-}" = "1" ] || {
  echo "Refusing: set PHP_MANAGER_INTEGRATION=1 on a disposable host"; exit 2; }
[ "$(id -u)" = "0" ] || { echo "Must run as root"; exit 2; }
[ -f /etc/php-manager-integration-host ] || {
  echo "Refusing: missing disposable-host marker"; exit 2; }
cd "$(dirname "$0")/.."
M="python3 scripts/ubuntu-nginx/php-manager.py --lang en"
PASS=0
ok() { PASS=$((PASS+1)); echo "PASS $PASS: $1"; }

for mem in 256M 512M 1G; do
  out="$(systemd-run --scope -q -p MemoryMax=$mem -p CPUQuota=100% \
    -E https_proxy="${https_proxy:-}" -E HTTPS_PROXY="${HTTPS_PROXY:-}" \
    -E http_proxy="${http_proxy:-}" -E HTTP_PROXY="${HTTP_PROXY:-}" \
    $M --dry-run install --branch 8.5 2>&1 || true)"
  echo "$out" | grep -q "Would refuse" || {
    echo "FAIL $mem: build not refused"; echo "$out"; exit 1; }
  ok "cgroup MemoryMax=$mem 1vCPU: PHP build refused safely"
done

# Monitor: process exceeding hard RSS limit is aborted, group killed.
python3 - <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
m = pm.Manager(root="/", lang="en")
budget = {"memory_max": 64 * pm.MIB, "reserve": 256 * pm.MIB}
try:
    pm.run_limited(
        m, [sys.executable, "-c",
            "x=bytearray(300*1024*1024)\n"
            "for i in range(0,len(x),4096): x[i]=1\n"
            "import time; time.sleep(30)"],
        budget=budget, label="memory hog test")
    raise SystemExit("FAIL: hog not aborted")
except pm.ManagerError as exc:
    print("aborted:", exc)
PY
ok "run_limited aborts process group past hard RSS limit"

# Sites still serving after refusals/abort (if provisioned).
if curl -sf http://127.0.0.1:18080/ >/dev/null; then
  ok "website still serving after low-resource refusals"
fi
echo "ALL LOW-RESOURCE INTEGRATION CHECKS PASSED ($PASS)"
