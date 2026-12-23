# PHP Lifecycle Manager V1 — Huong dan su dung / User guide

Ubuntu + Nginx only in V1. Other operating systems and web servers are
planned, not supported. / V1 chi ho tro Ubuntu + Nginx.

## Cai dat cong cu / Install the tool

```bash
git clone https://github.com/TSWolfOverflow/server-monitor-and-maintance.git
cd server-monitor-and-maintance
python3 scripts/ubuntu-nginx/php-manager.py --lang vi   # console tieng Viet khong dau
python3 scripts/ubuntu-nginx/php-manager.py --lang en   # English console
```

Mutating commands must run as root, or as one whole process under
sudo: `sudo python3 scripts/ubuntu-nginx/php-manager.py ...` (the
build still drops to `SUDO_USER`). A non-root process escalating per
command is refused: state/backup/staging ownership would differ from
the root path, and privileged copies would read build-user-mutable
trees. Read-only commands and `--dry-run` work unprivileged. Do not
use it on managed hosting / control panels (cPanel, Plesk,
DirectAdmin, Hestia, aaPanel, CyberCP): the tool detects them and
stops.

## Cach hoat dong / How it works

- Versions are discovered live from the official
  `https://www.php.net/releases/active.php?json` (supported branches,
  latest patch per branch, SHA-256). No PHP version is hardcoded.
  Unsupported/EOL versions need `--allow-unsupported`.
- Each PHP is built from the official tarball (SHA-256 verified before
  extraction; optional GPG with `--gpg-keyring`) and installed
  side-by-side in `/opt/php-<version>` with its own `etc/php.ini`,
  `etc/conf.d`, `etc/pool.d`, FPM unit `php-src-<version>-fpm.service`
  and socket `/run/php-src-<version>/fpm.sock`. APT PHP is never
  overwritten. Build runs as an unprivileged user; only the final
  install/service steps are privileged.
- Nothing is switched automatically. CLI, each website and each worker
  are switched by explicit commands. Every switch checks extension
  parity and consumers first, backs up, verifies, and rolls back on
  failure. Backups live in `/var/backups/php-manager/<id>` with a
  `manifest.json` (file hashes, full UID/GID/mode/ACL/xattr/mtime
  metadata, service and alternatives state, host + HMAC integrity
  binding). A failed rollback automatically restores the exact
  pre-rollback state; if the process is killed mid-rollback, run
  `recover` before any other mutation. The transaction journal is
  HMAC-authenticated and stores no file paths: recovery derives the
  only deletable stage/trash names from the validated manifest plus
  transaction IDs, and the journal is cleared only after files, APT
  package state, daemon-reload, FPM/Nginx/worker runtime and sockets
  verify. Unsigned legacy journals are rejected. Pre-schema-3
  backups need `--allow-legacy-backup`.

## Lenh chinh / Main commands

```bash
M="python3 scripts/ubuntu-nginx/php-manager.py"

$M inventory                 # CLI/FPM/sites/workers/extensions/consumers
$M discover                  # supported branches from php.net
$M plan --branch 8.6         # dry plan: target, sites, missing extensions
$M dependencies --with-nginx # build libraries (+ Nginx if missing)
$M install --branch 8.6 --install-deps        # fresh install, side-by-side
$M upgrade --branch 8.6 --switch-cli          # install + switch CLI
$M setup-fpm 8.6.1 --pools-from 8.3.6         # FPM unit/pools from old PHP
$M switch-cli 8.6.1
$M switch-site example.com 8.6.1 --verify-url http://127.0.0.1/
$M create-site mysite --root-dir /var/www/mysite --port 8080 --version 8.6.1
$M switch-worker /etc/systemd/system/queue.service 8.6.1
$M switch-worker /etc/supervisor/conf.d/worker.conf 8.6.1
$M switch-worker /etc/cron.d/app 8.6.1
$M extensions list 8.6.1
$M extensions check 8.6.1 --from-version 8.3.6
$M extensions enable 8.6.1 redis        # shared .so already present
$M extensions disable 8.6.1 redis --confirm DISABLE-EXT-redis
$M extensions pecl 8.6.1 redis:6.1.0 --sha256 <pin>  # exact name:version + pinned SHA-256
$M tune 8.6.1                           # security/performance profile
$M backup && $M backups
$M rollback <backup-id> --confirm ROLLBACK-<backup-id>
$M recover                   # finish recovering an interrupted rollback
# wedged journal escape (backups kept): recover --abandon --confirm ABANDON-<tx12>
# corrupt journal: recover --abandon --confirm ABANDON-CORRUPT-JOURNAL
$M retire 8.3.6 --policy keep
$M retire 8.3.6 --policy disable --confirm DISABLE-8.3.6  # FPM off, CLI stays
$M retire 8.3.6 --policy remove --confirm REMOVE-8.3.6 --allow-apt-remove
$M health
$M --dry-run install --branch 8.6       # print plan, change nothing
```

Version numbers above are examples only; use `discover` for current ones.

## Nang cap an toan / Safe upgrade order

1. `inventory` + `plan` — note sites, workers, cron, missing extensions.
2. `backup`.
3. `install`/`upgrade` the new PHP side-by-side. Old PHP keeps serving.
4. `extensions check` — install missing extensions (PECL) before cutover.
   Cutover is blocked while required extensions are missing, unless you
   explicitly pass `--allow-missing-extensions`.
5. Switch one website, verify HTTP/logs, then the rest.
6. Switch CLI and workers (systemd/Supervisor/cron), restart, verify.
7. Keep the old PHP for a rollback window. `retire --policy disable`
   only works when no consumer references it anymore; `remove` needs a
   typed confirmation, backs up config first, and for APT PHP simulates
   the removal and refuses if non-PHP packages would be removed.
   The exact scope includes the branch packages plus Ubuntu's
   unversioned `php-*` metapackages bound to that branch; exact
   `.deb` artifacts are cached in the backup (SHA-256 recorded)
   before removal, and package version/arch/state/manual-auto
   mark/hold/conffiles are snapshotted so rollback restores the
   exact APT state even if the archive no longer carries it.
   APT removal is `apt-get remove`, never purge, so config remains.
   `dependencies` likewise only installs missing packages: a
   simulation that would upgrade/remove installed packages is
   refused for the operator to handle manually.
8. If anything fails: `rollback <backup-id> --confirm ROLLBACK-<id>`.

## Bao mat / hieu nang / Security & performance profile

`tune` writes `conf.d/90-php-manager.ini`: `expose_php=Off`,
`display_errors=Off`, `allow_url_include=Off`, `cgi.fix_pathinfo=0`,
strict/httponly session cookies, OPcache on with memory sized from RAM,
realpath cache. New pools use `clear_env=yes`; migrated pools keep the source value,
`security.limit_extensions=.php`, socket mode `0660`, `pm=ondemand`
with `pm.max_children` estimated from RAM (override with
`--max-children`). This is a conservative starting profile, not a
benchmark claim; measure your workload before/after.

## Gioi han V1 / V1 limits

- Ubuntu + Nginx only. Verified on Ubuntu 24.04; other Ubuntu releases
  warn as unverified.
- Websites using `upstream {}`, variables or includes for
  `fastcgi_pass` are detected and refused; switch those manually.
- GPG verification is optional and needs an operator-supplied keyring
  with trusted release-manager keys; SHA-256 from php.net is always
  verified.
- Rollback restores config/service/CLI state and managed installs; it
  does not roll back application data or databases.
- No automatic purge, no wildcard deletion, no production deployment.
  Test on staging first.

## Low-resource mode (default) / Che do tai nguyen thap (mac dinh)

Low-resource is the default, not an option. Builds (PHP and PECL)
run **one job** by default at low CPU/IO priority (`nice`/`ionice`)
inside a monitored process group. The tool detects effective CPUs
(affinity + cgroup quota), MemAvailable, swap, cgroup memory
limit/current, load, PSI, disk bytes and inodes. Explicit `--jobs N`
is capped by CPU/RAM budget and the cap is printed. If RAM after a
service reserve (256-384 MiB) cannot cover the compiler peak, the
build is **refused** with the trusted-package alternative; the tool
never creates swap, tunes the kernel, or stops websites/databases
to make room. During a build it monitors process-group RSS,
MemAvailable, work-dir size/inodes and disk headroom continuously:
pressure pauses the build group (SIGSTOP), hard limits abort it
safely (SIGTERM group, grace, SIGKILL group). Download, extraction,
log and temp sizes are capped; the full PHP test suite only runs
with explicit `--run-tests`, never automatically.

FPM sizing uses an aggregate RAM budget across all versions, pools
and per-master OPcache: no fixed minimum worker count (small
machines get fewer ondemand children and smaller OPcache, and
grants beyond the budget are refused instead of floored).
Websites are switched one at a time, preserving each site's pool
user/group, verifying each before continuing. Backups are never
auto-deleted; `backups` reports total size and `prune-backups`
(keep newest N, journal-referenced backups protected) only deletes
with `--confirm PRUNE`.

## Production safety (SEC-019..029)

- Only verified PHP binaries are executed: managed installs are
  root-owned, non-writable trees with SHA-256 of `bin/php`,
  `sbin/php-fpm`, `bin/phpize`, `bin/php-config` in the marker;
  APT binaries must be root-owned regular files owned by the exact
  `php<branch>-cli` package reporting a version in that branch.
  Unknown binaries are listed, never executed.
- Extension parity covers custom pool sockets and fails closed
  when a socket's source PHP cannot be identified
  (`--allow-missing-extensions` overrides explicitly).
- Bulk site switching preserves per-pool user/group isolation.
- `--dry-run` changes nothing (filesystem, packages, services,
  journal, user config); it may run read-only queries and verified
  PHP binaries.
- The whole install and every mutating command run under the
  HMAC journal; SIGKILL/SSH-loss leaves the journal and
  `php-manager recover` restores the exact pre-command state.
- Supply chain: php.net/PECL only, redirect host pinned, SHA-256
  verified, subprocess environment allowlisted. No third-party
  repositories are added, no remote scripts are executed, no
  server data is sent out.
- Builds run in a systemd cgroup scope (MemoryMax/High, swap 0,
  CPUQuota per job, TasksMax, IO weight/bandwidth, runtime cap,
  control-group kill) with polling as a supplementary layer.
  Enforcement is verified via delegated controllers and again
  from inside the build scope itself (its own memory/cpu/pids/io
  cgroup files must carry exactly the requested limits before
  the build command runs); without proof the build is refused
  unless `--allow-unconfined-build` is passed explicitly. A supervisor kills the build tree if the
  manager dies; `recover` stops the transaction build scope.
- FPM workers/OPcache are granted only inside an aggregate RAM
  budget counting old + new versions, pool migration copies and
  configured OPcache, plus real available RAM after a service
  reserve. Each worker is budgeted at its configured
  `memory_limit` plus measured overhead (PHP default 128M, so
  ~144 MiB), not a flat guess; `memory_limit=-1` pools fail
  closed. No floor grants; running config is never auto-reduced.
- Third-party APT sources/hooks BLOCK APT mutation until the
  operator confirms the exact finding set with
  `--confirm-third-party-apt TRUST-APT-<digest>` (shown in the
  refusal and in dry-run). A changed source set needs a new token.
- PECL requires an exact `name:version` and an out-of-band
  `--sha256` pin. All PHP/PECL build steps run network- and
  filesystem-isolated (namespaces, allowlist rootfs, build uid,
  no_new_privs): no localhost/external network, no home, sites,
  nginx config or backups visible. The rootfs mountpoint is a
  private root-owned 0700 directory created atomically under
  /run; isolation setup never chmods pre-existing host
  directories, bind mounts are verified read-only recursively
  (including submounts), and every setup step (umount of the
  old root, no_new_privs, privilege drop) is checked before the
  build command runs. PECL/php.net redirects outside the
  allowlist are refused before the next HTTP request is made.


## Operator notes (live-server round)

- Global flags (`--dry-run`, `--lang`, `--root`) must come
  BEFORE the subcommand: `php-manager --dry-run switch-site ...`,
  not after it. Requires Python >= 3.8 (verified 3.12 on
  Ubuntu 24.04); run via `python3 ...` (clone may lose the
  exec bit) or `chmod +x` first.
- Sandbox `--root` refuses `install` and `extensions pecl`:
  a sandbox build would download and compile with the
  caller's privileges without namespace/cgroup isolation.
  Sandbox is for config fixtures and `--dry-run` previews.
- Managed CLI and FPM share one `php.ini`/`conf.d`, so CLI
  inherits FPM limits (`memory_limit=128M` from
  php.ini-production unless tuned) unlike Ubuntu's CLI
  `memory_limit=-1`. Check before `switch-cli` on hosts
  running Composer/artisan/migrations. Cutover prints an
  ini-diff warning (memory/upload/timezone/session handler)
  for values NOT migrated from the old PHP.
- Sessions and upload temp live per pool under
  `/var/lib/php-manager-runtime/sessions/<version>-<pool>` and
  `.../tmp/...` (outside the unit `PrivateTmp`, so sessions
  survive FPM restart and CLI/workers can see temp files).
  The unit also sets `NoNewPrivileges=true`: apps calling
  sudo/setuid helpers from FPM will fail by design.
- Not built in: PECL extensions (imagick, redis, apcu,
  memcached, mongodb, yaml, igbinary, msgpack, xdebug,
  swoole, grpc, rdkafka...) and bundled enchant/dba/snmp/
  odbc. Parity blocks cutover when the old PHP has them;
  install PECL (exact `name:version` + SHA-256 pin) first.
  No `php-cgi`, `pear`, `pecl` command or mod_php.
- Backups accumulate (several per mutating command) and are
  never auto-pruned; the tool warns when they exceed half
  the free disk. `backups` also lists incomplete/foreign
  entries. Keep `/var/lib/php-manager/.manifest-key` with
  your external server backup.
- Extra flags: `discover/plan --offline` (cache only, cache
  older than 7 days loses `supported`, older than 30 days is
  refused), `switch-site --pool <name>`, `retire --mask`,
  `prune-backups --keep N`, `install --expected-sha256 <pin>`.

Exit codes: `0` success; `2` usage/invalid input; `3` refusal
(not found, confirm token wrong/missing, parity/consumer gate,
lock held); `4` operation/health failure (incl. disk-full and
permission errors); `5` network/supply-chain failure; `130`
interrupted. The interactive menu reports errors inline and
exits `0` on quit. `--json` is available on inventory,
discover, plan, backup, backups and health; `--switch-sites`
on install/upgrade switches every direct-socket website after
install; global `--version` prints the tool version. Detailed
error messages are in English even with `--lang vi` (menu and
main messages are translated, ASCII Vietnamese).
