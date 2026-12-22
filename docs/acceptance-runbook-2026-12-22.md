# Real-host acceptance runbook (SEC-001..029)

For Codex/operator on disposable test VMs. Muse's isolated host
has no cgroup controller delegation and ~8 GiB RAM shared with
other work, so the items below are BLOCKED there; they must be
closed on real 2 GiB and 4 GiB VMs before any production-ready
claim. `--allow-unconfined-build` must NOT be used to pass any
step. Never run this on production.

## Prerequisites (each VM)

- Ubuntu 24.04, systemd, cgroup v2 with controllers delegated
  (`cat /sys/fs/cgroup/cgroup.controllers` lists at least
  `memory cpu pids io`).
- VM sizes: one 2 GiB, one 4 GiB (real VM RAM, not a scope on a
  bigger host: FPM budgeting keys off total/effective RAM).
- Nginx + a test site serving PHP, MariaDB/MySQL if database
  impact is to be measured (otherwise that line stays NOT_RUN).
- Disposable marker (mutating phases refuse without it):

```bash
sudo touch /etc/php-manager-integration-host
git clone https://github.com/TSWolfOverflow/server-monitor-and-maintance
cd server-monitor-and-maintance
```

## Commands (run on BOTH VMs, keep full logs)

```bash
export PHP_MANAGER_ACCEPTANCE=1
export ACCEPT_SITE_URL=http://127.0.0.1/        # test site
export ACCEPT_DOCROOT=/var/www/<test-site>      # for load phase

# 1. Enforcement + in-scope verification probes (read-only).
#    Expect: memory hog killed at 64M, TasksMax caps spawns,
#    scope verified from inside. Exit 2 = BLOCKED, stop here.
sudo -E bash tests/acceptance-real-host.sh probe

# 2. Regression that does not need a real build.
python3 -m unittest discover -s tests -p 'test_*.py'
bash tests/integration-sandbox.sh

# 3. Real PHP build (1 job) while sampling website latency and
#    database ping. Expect the "[low-resource] scope ... verified
#    in-cgroup" line before configure/make, site stays 200.
sudo -E bash tests/acceptance-real-host.sh build

# 4. FPM budget vs real worker RSS under load.
sudo -E bash tests/acceptance-real-host.sh load

# 5. Resource shortage: budget must refuse inside 256 MiB scope.
sudo -E bash tests/acceptance-real-host.sh shortage

# 6. Recovery: SIGKILL the manager mid-build (interrupts an
#    install on purpose; run after step 3, ideally on a clone).
sudo -E bash tests/acceptance-real-host.sh recovery

# 7. Reboot.
sudo -E bash tests/acceptance-real-host.sh reboot-prepare
sudo reboot
# after reconnecting:
sudo -E bash tests/acceptance-real-host.sh reboot-verify
```

## Also verify manually

- `arm64` VM (or other arch): repeat probe + build; build
  isolation must pivot_root with the arch syscall number
  (aarch64=41). Unknown arch must refuse, not build unisolated.
- During build: `systemctl status php-manager-build-*.scope`
  shows MemoryPeak within MemoryMax; no orphan `cc1/make`
  after abort (Ctrl-C) or manager SIGKILL.
- Report per item PASS/FAIL/BLOCKED/NOT_RUN with logs; do not
  infer PASS from a neighbouring step.

## Exit codes of the acceptance script

- 0: every executed check passed.
- 1: a check FAILED.
- 2: BLOCKED (environment cannot prove the item; not a pass).
