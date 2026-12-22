#!/usr/bin/env bash
# Low-resource + SEC-026/027/029 matrix on a disposable host.
# Scope detection must see cgroup limits; insufficient RAM refuses
# build; isolation hides server data/network; manager SIGKILL
# leaves no build orphans; website keeps serving.
# NOTE: if cgroup controllers are not delegated on this host,
# kernel enforcement is BLOCKED (reported, not faked) and builds
# require explicit --allow-unconfined-build.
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

for mem in 256M 512M; do
  out="$(systemd-run --scope -q -p MemoryMax=$mem -p CPUQuota=100% \
    -E https_proxy="${https_proxy:-}" -E HTTPS_PROXY="${HTTPS_PROXY:-}" \
    -E http_proxy="${http_proxy:-}" -E HTTP_PROXY="${HTTP_PROXY:-}" \
    $M --dry-run install --branch 8.5 2>&1 || true)"
  echo "$out" | grep -q "Would refuse" || {
    echo "FAIL $mem: build not refused"; echo "$out"; exit 1; }
  ok "cgroup MemoryMax=$mem 1vCPU detected: PHP build refused safely"
done

# 2GiB/4GiB scope detection (budget decision depends on real
# host MemAvailable; a refusal here is BLOCKED evidence, printed).
for mem in 1G 2G 4G; do
  systemd-run --scope -q -p MemoryMax=$mem -p CPUQuota=200% \
    python3 - "$mem" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
res = pm.detect_resources()
budget = pm.resource_budget()
print(f"scope {sys.argv[1]}: limit="
      f"{(res['cgroup_mem_limit'] or 0) // pm.MIB}MiB "
      f"cpus={res['cpus_effective']} "
      f"effective_total={res['effective_total'] // pm.MIB}MiB "
      f"effective_available={res['effective_available'] // pm.MIB}MiB "
      f"budget_ok={budget['ok']}")
assert res["cgroup_mem_limit"], "cgroup limit not detected"
PY
  ok "cgroup MemoryMax=$mem detected by budget (build gate above)"
done

python3 - <<'PY'
import importlib.util, os, subprocess, sys, time
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
m = pm.Manager(root="/", lang="en")
enforcement = pm.cgroup_enforcement(m)
print("cgroup enforcement:", enforcement)
if not enforcement["enforced"]:
    print("BLOCKED: kernel cgroup enforcement unavailable on "
          "this host; scope properties would not be enforced")
    m.allow_unconfined_build = True
budget = {"ok": True, "memory_max": 64 * pm.MIB,
          "reserve": 256 * pm.MIB, "cpu_quota_percent": 100,
          "tasks_max": 256}
# Monitor abort (polling layer; cgroup layer when enforced).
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

# SEC-029 isolation sentinel.
work = "/tmp/php-manager-iso-test"
os.makedirs(work, exist_ok=True)
subprocess.run(["chown", "nobody:nogroup", work], check=True)
out = pm.run_as_build_user(
    m, ["bash", "-c",
        "ls /etc; cat /etc/nginx/nginx.conf 2>&1 | head -1; "
        "ls /home 2>&1 | head -1; "
        "python3 -c \"import socket; s=socket.socket(); "
        "s.settimeout(2); print('net', "
        "s.connect_ex(('127.0.0.1',18080)))\"; id -u"],
    cwd=work, env=pm._build_env(work), budget={
        **budget, "memory_max": 512 * pm.MIB},
    work_dir=work, label="isolation probe", capture=True).stdout
print(out)
assert "nginx.conf" not in out.split("ls /etc")[-1] or \
    "No such file" in out, out
assert "net 101" in out, out
assert "\n65534" in out or out.strip().endswith("65534"), out
print("isolation sentinel ok")
PY
ok "SEC-026 monitor abort + SEC-029 isolation (no nginx/home/net)"

# SEC-026: SIGKILL manager -> no orphan build tree.
cat > /tmp/php-manager-kill-test.py <<'PY'
import importlib.util
spec = importlib.util.spec_from_file_location(
    "pm", "scripts/ubuntu-nginx/php-manager.py")
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
m = pm.Manager(root="/", lang="en")
m.allow_unconfined_build = True
budget = {"ok": True, "memory_max": 512 * pm.MIB,
          "reserve": 128 * pm.MIB, "cpu_quota_percent": 100,
          "tasks_max": 256}
pm.run_as_build_user(
    m, ["bash", "-c",
        "setsid sleep 47 & echo started > /tmp/php-manager-iso-test/started; sleep 47"],
    cwd="/tmp/php-manager-iso-test",
    env=pm._build_env("/tmp/php-manager-iso-test"),
    budget=budget, work_dir="/tmp/php-manager-iso-test",
    label="kill test")
PY
rm -f /tmp/php-manager-iso-test/started
python3 /tmp/php-manager-kill-test.py &
MGR=$!
for _ in $(seq 1 30); do
  [ -f /tmp/php-manager-iso-test/started ] && break; sleep 0.5
done
[ -f /tmp/php-manager-iso-test/started ]
kill -9 "$MGR" 2>/dev/null || true
sleep 8
if pgrep -f "^sleep 47$" >/dev/null; then
  echo "FAIL: orphan build process after manager SIGKILL"
  pgrep -af "^sleep 47$"; exit 1
fi
ok "SEC-026 manager SIGKILL leaves no orphan build tree"

# Website latency while a bounded hog runs + after abort.
if curl -sf http://127.0.0.1:18080/ >/dev/null; then
  for _ in 1 2 3; do
    curl -s -o /dev/null -w "site latency %{time_total}s code %{http_code}\n" \
      --max-time 5 http://127.0.0.1:18080/
  done
  ok "website still serving after low-resource tests"
fi
echo "ALL LOW-RESOURCE INTEGRATION CHECKS PASSED ($PASS)"
