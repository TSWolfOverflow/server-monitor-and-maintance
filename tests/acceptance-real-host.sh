#!/usr/bin/env bash
# Real-host acceptance for PHP Lifecycle Manager (SEC-001..029).
#
# Run ONLY on a disposable Ubuntu VM (2 GiB and 4 GiB variants)
# with real cgroup v2 delegation. Never on production. This
# script never passes --allow-unconfined-build: if cgroup
# enforcement cannot be proven, it reports BLOCKED and stops.
#
# Usage:
#   PHP_MANAGER_ACCEPTANCE=1 tests/acceptance-real-host.sh probe
#   PHP_MANAGER_ACCEPTANCE=1 tests/acceptance-real-host.sh build
#   PHP_MANAGER_ACCEPTANCE=1 tests/acceptance-real-host.sh load
#   PHP_MANAGER_ACCEPTANCE=1 tests/acceptance-real-host.sh shortage
#   PHP_MANAGER_ACCEPTANCE=1 tests/acceptance-real-host.sh recovery
#   PHP_MANAGER_ACCEPTANCE=1 tests/acceptance-real-host.sh reboot-prepare
#   # reboot the VM, then:
#   PHP_MANAGER_ACCEPTANCE=1 tests/acceptance-real-host.sh reboot-verify
#
# Mutating phases additionally require the disposable-host
# marker:  touch /etc/php-manager-integration-host
# Optional env: ACCEPT_SITE_URL (default http://127.0.0.1/),
# ACCEPT_DOCROOT (for load phase), ACCEPT_BRANCH (PHP branch to
# install; default: latest supported discovered by the tool).
set -u
cd "$(dirname "$0")/.." || exit 2
MGR="scripts/ubuntu-nginx/php-manager.py"
PHASE="${1:-probe}"
STATE_DIR=/var/lib/php-manager-acceptance
fail=0
blocked_flag=0
say() { printf '%s\n' "$*"; }
pass() { say "PASS: $*"; }
blocked() { say "BLOCKED: $*"; blocked_flag=1; }
notrun() { say "NOT_RUN: $*"; }
bad() { say "FAIL: $*"; fail=1; }

mem_total_mib() { awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo; }
mem_avail_mib() { awk '/^MemAvailable:/{print int($2/1024)}' /proc/meminfo; }

require_disposable() {
    if [ "$(id -u)" != 0 ]; then
        blocked "mutating phases need root"; exit 2
    fi
    if [ "${PHP_MANAGER_ACCEPTANCE:-}" != 1 ] \
        || [ ! -f /etc/php-manager-integration-host ]; then
        blocked "set PHP_MANAGER_ACCEPTANCE=1 and create" \
            "/etc/php-manager-integration-host on a disposable" \
            "VM only; refusing to mutate this host"
        exit 2
    fi
}

probe() {
    say "== probe: $(uname -m), MemTotal $(mem_total_mib) MiB," \
        "MemAvailable $(mem_avail_mib) MiB"
    total=$(mem_total_mib)
    if [ "$total" -ge 1700 ] && [ "$total" -le 2400 ]; then
        pass "memory class 2 GiB"
    elif [ "$total" -ge 3400 ] && [ "$total" -le 4700 ]; then
        pass "memory class 4 GiB"
    else
        blocked "MemTotal ${total} MiB is neither a 2 GiB nor" \
            "4 GiB acceptance VM"
    fi
    controllers=$(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null)
    say "cgroup.controllers: ${controllers:-<empty>}"
    for c in memory cpu pids; do
        case " $controllers " in
            *" $c "*) pass "controller delegated: $c" ;;
            *) blocked "controller not delegated: $c" ;;
        esac
    done
    if [ "$fail" = 0 ] && [ -z "$controllers" ]; then :; fi
    # Enforcement proof: a 300 MiB hog in a 64 MiB scope must die.
    # Skipped (BLOCKED) when controllers are not delegated, so an
    # unenforced host is never stressed to fake evidence.
    case " $controllers " in
        *" memory "*)
            if systemd-run --scope --collect --quiet \
                --unit=php-manager-accept-hog.scope \
                -p MemoryMax=64M -p MemorySwapMax=0 -- \
                python3 -c 'x=bytearray(300*1024*1024)
for i in range(0,len(x),4096): x[i]=1
print("hog survived")' 2>/dev/null | grep -q survived; then
                bad "memory hog survived MemoryMax=64M scope:" \
                    "cgroup memory limit NOT enforced"
            else
                pass "memory hog killed by MemoryMax=64M scope"
            fi
            # TasksMax proof: spawning far beyond the cap fails.
            spawned=$(systemd-run --scope --collect --quiet \
                --unit=php-manager-accept-tasks.scope \
                -p TasksMax=16 -- python3 -c '
import subprocess, time
procs=[]
for _ in range(64):
    try: procs.append(subprocess.Popen(["sleep","2"]))
    except OSError: break
print(len(procs))
for p in procs: p.kill()' 2>/dev/null)
            if [ -n "$spawned" ] && [ "$spawned" -lt 64 ]; then
                pass "TasksMax=16 capped spawns at $spawned"
            else
                bad "TasksMax not enforced (spawned=$spawned)"
            fi
            ;;
        *)
            blocked "enforcement probes skipped: memory" \
                "controller not delegated on this host"
            ;;
    esac
    # In-scope verification must agree with the scope's own files.
    exp='{"unit":"php-manager-build-accept.scope","memory_max":536870912,"memory_high":429496729,"memory_swap_max":0,"cpu_quota_percent":100,"tasks_max":256,"io_device":null,"io_bps":67108864}'
    if systemd-run --scope --collect --quiet \
        --unit=php-manager-build-accept.scope \
        -p MemoryMax=536870912 -p MemoryHigh=429496729 \
        -p MemorySwapMax=0 -p CPUQuota=100% -p TasksMax=256 -- \
        python3 "$MGR" _verify-scope "$exp" -- true; then
        pass "scope limits verified from inside the scope"
    else
        blocked "in-scope cgroup verification refused (limits" \
            "not proven on this host)"
    fi
}

site_latency_loop() {
    # $1 = output file, $2 = seconds budget (loop until killed)
    url="${ACCEPT_SITE_URL:-http://127.0.0.1/}"
    while :; do
        curl -s -o /dev/null -w '%{http_code} %{time_total}\n' \
            --max-time 5 "$url" >>"$1" 2>/dev/null \
            || echo "000 5.000" >>"$1"
        sleep 1
    done
}

db_ping() {
    if command -v mariadb-admin >/dev/null 2>&1; then
        mariadb-admin ping >/dev/null 2>&1
    elif command -v mysqladmin >/dev/null 2>&1; then
        mysqladmin ping >/dev/null 2>&1
    else
        return 2
    fi
}

build() {
    require_disposable
    probe
    if [ "$fail" != 0 ] || [ "$blocked_flag" != 0 ]; then
        blocked "probe not clean; build not attempted"; return
    fi
    lat=$(mktemp); dbf=$(mktemp)
    site_latency_loop "$lat" & latpid=$!
    ( while :; do
        if db_ping; then echo ok >>"$dbf";
        elif [ $? = 2 ]; then echo notrun >>"$dbf"; break;
        else echo fail >>"$dbf"; fi
        sleep 2
      done ) & dbpid=$!
    start=$(date +%s)
    say "== build: installing PHP (1 job, cgroup scope enforced)"
    if [ -n "${ACCEPT_BRANCH:-}" ]; then
        python3 "$MGR" install --branch "$ACCEPT_BRANCH" \
            --install-deps --jobs 1
    else
        python3 "$MGR" install --install-deps --jobs 1
    fi
    rc=$?
    kill $latpid $dbpid 2>/dev/null
    say "build seconds: $(( $(date +%s) - start )), rc=$rc"
    [ "$rc" = 0 ] && pass "PHP build+install completed" \
        || bad "PHP build+install rc=$rc"
    if [ -s "$lat" ]; then
        awk '{n++; if($1!=200) e++; if($2>m) m=$2; s+=$2}
             END{printf "website during build: %d samples, " \
             "%d non-200, avg %.3fs max %.3fs\n", n, e, s/n, m}' \
            "$lat"
    else
        notrun "website latency (no samples)"
    fi
    if grep -q notrun "$dbf"; then
        notrun "database impact (no mariadb/mysql admin client)"
    elif grep -q fail "$dbf"; then
        bad "database ping failed during build"
    elif [ -s "$dbf" ]; then
        pass "database ping ok throughout build"
    fi
    rm -f "$lat" "$dbf"
    python3 "$MGR" health || bad "health check after build"
    python3 "$MGR" inventory
}

load() {
    require_disposable
    docroot="${ACCEPT_DOCROOT:-}"
    url="${ACCEPT_SITE_URL:-http://127.0.0.1/}"
    if [ -z "$docroot" ] || [ ! -d "$docroot" ]; then
        blocked "set ACCEPT_DOCROOT to the test site docroot"
        return
    fi
    probe_file="$docroot/loadprobe.php"
    cat >"$probe_file" <<'PHP'
<?php
$a = str_repeat("x", 32*1024*1024);
usleep(1500000);
echo "peak=" . memory_get_peak_usage(true) . "\n";
PHP
    chmod 644 "$probe_file"
    trap 'rm -f "$probe_file"' EXIT
    say "== load: 8 concurrent 32 MiB requests; worker RSS:"
    ps -eo pid,rss,args | grep 'php-fpm: pool' | grep -v grep || true
    for _ in 1 2 3 4 5 6 7 8; do
        curl -s --max-time 10 "${url%/}/loadprobe.php" &
    done
    sleep 1
    ps -eo pid,rss,args | grep 'php-fpm: pool' | grep -v grep || true
    wait
    rm -f "$probe_file"; trap - EXIT
    python3 - "$MGR" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("pm", sys.argv[1])
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
info = pm.fpm_ram_budget(pm.Manager())
print("budget: total %d MiB committed %d MiB child %d MiB "
      "children %d new_pool_max %d unknown %s" % (
          info["total"]//pm.MIB, info["committed"]//pm.MIB,
          info["child_bytes"]//pm.MIB, info["existing_children"],
          info["new_pool_max_children"], info["unknown_pools"]))
PY
    pass "load probe done; compare peak worker RSS above with" \
        "budget child size (must not exceed it materially)"
}

shortage() {
    require_disposable
    say "== shortage: budget inside a 256 MiB scope must refuse"
    if systemd-run --scope --collect --quiet \
        --unit=php-manager-accept-short.scope \
        -p MemoryMax=256M -p MemorySwapMax=0 -- \
        python3 - "$MGR" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("pm", sys.argv[1])
pm = importlib.util.module_from_spec(spec); spec.loader.exec_module(pm)
budget = pm.resource_budget()
print("budget:", budget)
sys.exit(0 if not budget.get("ok") else 1)
PY
    then
        pass "build refused under 256 MiB cgroup shortage"
    else
        bad "build budget allowed inside 256 MiB scope"
    fi
}

recovery() {
    require_disposable
    say "== recovery: SIGKILL manager mid-build, then recover"
    say "WARNING: this interrupts an install on purpose."
    python3 "$MGR" install --install-deps --jobs 1 &
    mgrpid=$!
    sleep 20
    kill -9 $mgrpid 2>/dev/null
    wait $mgrpid 2>/dev/null
    sleep 5
    if pgrep -af 'cc1|make.*php|configure' | grep -v grep; then
        bad "orphan build processes after manager SIGKILL"
    else
        pass "no orphan build tree after manager SIGKILL"
    fi
    if python3 "$MGR" recover; then
        pass "recover completed after SIGKILL"
    else
        bad "recover failed after SIGKILL (journal kept?)"
    fi
    curl -s -o /dev/null -w 'website after recovery: %{http_code}\n' \
        "${ACCEPT_SITE_URL:-http://127.0.0.1/}" || true
}

reboot_prepare() {
    require_disposable
    mkdir -p "$STATE_DIR"
    cat /proc/sys/kernel/random/boot_id >"$STATE_DIR/boot_id"
    python3 "$MGR" inventory >"$STATE_DIR/inventory.txt" || true
    systemctl list-units 'php-src-*-fpm.service' --no-legend \
        >"$STATE_DIR/units.txt" || true
    say "state saved in $STATE_DIR; reboot the VM now, then run" \
        "reboot-verify"
    pass "reboot-prepare"
}

reboot_verify() {
    require_disposable
    if [ ! -f "$STATE_DIR/boot_id" ]; then
        blocked "no reboot-prepare state"; return
    fi
    if [ "$(cat "$STATE_DIR/boot_id")" = \
         "$(cat /proc/sys/kernel/random/boot_id)" ]; then
        blocked "boot_id unchanged: VM has not rebooted yet"
        return
    fi
    pass "VM rebooted (boot_id changed)"
    systemctl list-units 'php-src-*-fpm.service' --no-legend || true
    python3 "$MGR" health && pass "health after reboot" \
        || bad "health after reboot"
    curl -s -o /dev/null -w 'website after reboot: %{http_code}\n' \
        "${ACCEPT_SITE_URL:-http://127.0.0.1/}" || bad "website down"
}

case "$PHASE" in
    probe) require_disposable; probe ;;
    build) build ;;
    load) load ;;
    shortage) shortage ;;
    recovery) recovery ;;
    reboot-prepare) reboot_prepare ;;
    reboot-verify) reboot_verify ;;
    *) say "unknown phase: $PHASE"; exit 2 ;;
esac
[ "$fail" != 0 ] && exit 1
[ "$blocked_flag" != 0 ] && exit 2
exit 0
