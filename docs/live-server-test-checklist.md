# Live-server test checklist (PHP Manager)

Staged test plan for a real Ubuntu + Nginx server that is serving
websites. Stop at the first unexpected result; do not skip stages.
Production remains NO-GO until disposable-VM acceptance passes
(see acceptance-runbook-2026-12-22.md); this checklist is for a
careful, reversible first test, not a production endorsement.

Set the command first (there is no `php-manager` binary in
PATH after clone; global flags like `--dry-run`/`--lang` must
come BEFORE the subcommand):

```bash
M="python3 $PWD/scripts/ubuntu-nginx/php-manager.py"
```

## Stage 0 - before touching the server

- [ ] Full server snapshot/backup outside php-manager (provider
      snapshot or equivalent) + know how to restore it.
- [ ] Maintenance window; a second SSH session open; run long
      commands inside tmux/screen so SSH loss does not kill them.
- [ ] Record: `nginx -T`, `systemctl list-units 'php*'`,
      `php -v`, `df -h`, `free -m`, site list + which PHP each
      site/worker/cron uses. Note Apache presence: php-manager
      does not manage Apache (its PHP use only blocks retire).
- [ ] Disk: at least several GiB free on `/`, `/var`, `/opt`
      (backups + build tree + APT cache coexist). RAM: on
      <= 2 GiB or 1 vCPU, do NOT build PHP on the live box;
      build elsewhere or use APT packages.
- [ ] Never pass `--allow-unconfined-build` on a live server.

## Stage 1 - read-only first contact (no root)

- [ ] `$M inventory --json` as a normal user; compare
      against Stage 0 records by hand. Note: inventory executes
      verified PHP binaries (`-v`/`-m`, loads configured
      extensions) - that is expected, unknown binaries are never
      executed.
- [ ] `$M health --json`; every FAIL explained.
- [ ] `$M discover` (network to php.net; writes nothing
      unless a state dir already exists).
- [ ] `$M --dry-run plan` and `--dry-run` variants of
      every command you intend to run later. Dry-run must not
      change anything; verify with `git`/file timestamps if unsure.

## Stage 2 - backup + journal behaviour

- [ ] `sudo $M backup`, then `$M backups`;
      note backup id + total size. Check disk again.
- [ ] Confirm no unfinished journal: `sudo $M recover`
      should say there is nothing to recover.
- [ ] If a journal ever wedges: fix the cause and re-run
      `recover`; only as a last resort use
      `recover --abandon --confirm ABANDON-<tx12>` (backups kept).
      Never delete the journal file by hand, and never reboot or
      restart services mid-rollback before running `recover`.

## Stage 3 - one low-risk site

- [ ] Pick the least important site. `switch-site` requires the
      target FPM already active and answering its socket; it
      probes before touching nginx and rolls back on failure.
- [ ] `--dry-run switch-site <site> <version>` first, then the
      real run with `--verify-url https://<site>/` (a URL that
      must return non-5xx).
- [ ] Verify by hand: site loads, PHP version is the target
      (phpinfo page you control, then remove it), error logs
      clean, other sites/workers unaffected.
- [ ] Roll back once on purpose:
      `rollback <backup-id> --confirm ROLLBACK-<backup-id>` and
      verify the site is back on the old PHP. Then switch again
      if desired.

## Stage 4 - install/upgrade (only if resources allow)

- [ ] `dependencies` first (simulation refuses upgrades/removals
      of installed packages; third-party APT sources require the
      exact `TRUST-APT-<digest>` confirmation).
- [ ] `install --version <x.y.z>` side-by-side; old PHP keeps
      serving throughout. Watch RAM/disk during build.
- [ ] `setup-fpm <version>` is idempotent: re-running it must
      not restart a serving FPM or overwrite tuned pools.
- [ ] Switch CLI/sites/workers explicitly, one at a time;
      bulk `--switch-sites` journals per site and stops at the
      first failure, keeping already-verified sites switched.

## Stage 5 - retire last, and only with proof

- [ ] `retire <old> --policy keep` prints consumers. Every
      consumer (site, worker, cron, Apache, running process,
      unknown) must be explained before disable/remove.
- [ ] `retire <old> --policy disable --confirm DISABLE-<old>`;
      verify sites still load and the unit + socket unit are
      disabled/inactive. Reboot in the window if possible and
      verify again.
- [ ] Remove only after days of clean running, with its confirm
      token; APT remove never purges config.
- [ ] `prune-backups` is explicit only; check total backup size
      regularly on small disks.

## Abort conditions (stop and recover, do not push through)

- Any 502 window, FPM not answering its socket, nginx -t
  failure, journal/recovery failure, disk or RAM pressure,
  consumer you cannot explain, health FAIL you cannot explain.
- After any interruption (SIGKILL, SSH loss, reboot) run
  `sudo $M recover` before any other mutation.

- [ ] Back up `/var/lib/php-manager/.manifest-key` together with
      the external server snapshot: without it (or after a
      machine-id change) existing backups/journal cannot be
      verified or restored.
- [ ] Do NOT use `--root` (sandbox) with `install`/`extensions
      pecl` on a live machine: the tool refuses, because a
      sandbox build would run unisolated with caller privileges.
