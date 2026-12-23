# PHP Source Manager

Lightweight installer/updater for **Ubuntu + Nginx (root access, systemd/cgroup v2)**. It discovers supported releases from php.net and builds the selected release into a new `/opt/php-X.Y.Z` directory. No Python packages, PPAs, PECL, website manager or server-wide upgrades. Other OS/webservers can be added separately in the future.

**Status:** simplified implementation; local unit tests only. A complete privileged compile and FPM activation on a disposable Ubuntu VM must pass before production use.

## Quick start

```bash
git clone https://github.com/TSWolfOverflow/server-monitor-and-maintance.git
cd server-monitor-and-maintance
python3 scripts/ubuntu-nginx/php-manager.py releases
python3 scripts/ubuntu-nginx/php-manager.py dependencies
python3 scripts/ubuntu-nginx/php-manager.py install latest --dry-run
```

If dependencies are missing, review the printed `apt install` command and your Ubuntu package sources. Run it during a maintenance window. The tool never changes APT sources or installs dependencies itself. APT may upgrade dependency packages; review its proposed transaction.

Interactive menu (English or Vietnamese without accents):

```bash
sudo python3 scripts/ubuntu-nginx/php-manager.py --lang vi
```

Or choose a specific active branch, major or latest release:

```bash
sudo python3 scripts/ubuntu-nginx/php-manager.py install latest
sudo python3 scripts/ubuntu-nginx/php-manager.py upgrade 8.4
```

These commands **build side by side**. They do not change the currently active PHP CLI or web server, overwrite an old installation, remove old PHP, or switch your sites. `upgrade` with no target asks which active release to build. Branches are discovered dynamically; new PHP branches may need compiler or extension adjustments. EOL releases are not offered.

### Activate (optional)

Use the exact full version printed by the installer for `VERSION` below. Before activation, check the site's required extensions, PHP compatibility, custom settings and current service/worker/session configuration. Never blindly upgrade across major versions.

```bash
VERSION=X.Y.Z
/opt/php-$VERSION/bin/php -v
/opt/php-$VERSION/bin/php -m
php -m
sudo python3 scripts/ubuntu-nginx/php-manager.py start-fpm "$VERSION"
sudo python3 scripts/ubuntu-nginx/php-manager.py switch-cli "$VERSION"
```

`start-fpm` only creates/starts the new version's service, with one on-demand child and a dedicated socket. It requires additional memory headroom. The default pool runs as www-data; for other pool identities, custom sessions, extensions, logs or special per-site settings, adapt the new version's configuration **before** switching traffic. It is not a drop-in copy of your old custom pool.

`switch-cli` is separate, explicitly confirmed and checks extension parity against the current alternatives-managed CLI. It will refuse unmanaged links or a shadowing `/usr/local/bin/php`. Save the previous target shown by the command. Existing absolute-path workers and custom PATHs are unaffected.

**Nginx:** back up only the exact existing site config you intend to edit. Change its PHP FastCGI endpoint to the new socket:

```nginx
fastcgi_pass unix:/run/php-src-X.Y.Z/fpm.sock;
```

Run `sudo nginx -t`, and only on success, `sudo systemctl reload nginx`. Test that site's actual PHP pages, sessions/uploads, background workers and logs. If it fails, restore the exact old site config, test again and reload. CLI rollback: `sudo update-alternatives --set php OLD_TARGET` (or remove the newly registered alternative if no previous CLI). Keep the old FPM running until all websites and workers have been verified. The installer never stops or deletes it. Do not purge any versions automatically.

### Safety and resource limits

- Release metadata and source tarball only from `https://www.php.net/`, HTTPS with system CA trust; redirects outside that host refused. SHA-256 must match official metadata. No arbitrary URLs or remote shell scripts.
- One compiler job; low CPU/IO priority; 50% of one CPU on hosts with up to two effective CPUs; verified cgroup memory/CPU/PID limits, no swap for build. Download capped to 4 MiB/s target and 128 MiB total.
- Build under an unprivileged account in mount/network/PID namespaces, without access to host websites/configuration; staged files checked before an atomic new-prefix install. No partial install is activated.
- Builds require approximately 640 MiB compiler memory **plus** 256–384 MiB reserve, and up to 3 GiB workspace plus 2 GiB install space (with free space and inode reserve). A machine with insufficient headroom or unavailable isolation is refused rather than forced to compile. Footprint polling is not a hard filesystem quota; use a maintenance window.
- No automatic swap, kernel tuning, host package upgrades, generic backups, worker edits, Nginx edits, old PHP retirement, or session migration. No scheduled/background update.
- Shared hosting without root privileges, control-panel managed servers and unsupported systemd/cgroup environments are deliberately not supported. Use the hosting provider's own PHP selector. Ubuntu must be maintained; old OS versions cannot be made safe by updating PHP alone.
- Failed builds do not change the active CLI or existing services. An abrupt kill may leave a named private build directory under `/var/lib/php-source-build` or a staging directory under `/opt`; inspect manually after confirming no build is running. No generic cleanup script runs.

## Development

```bash
python3 -m unittest discover -s tests -v
```

The previous broader lifecycle manager and its tests remain in Git history at commit `80ad9b06822bbb0205f37991667f5ec5219cf511`. Do not use its outdated commands against the simplified version.
