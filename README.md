# PHP source installer for Ubuntu / Nginx

Run as a normal administrator account, not root. Bash runs ordinary PHP build commands visibly; sudo is used for APT, publishing and activation.

```bash
bash scripts/ubuntu-nginx/php-manager.sh --lang vi
bash scripts/ubuntu-nginx/php-manager.sh releases
bash scripts/ubuntu-nginx/php-manager.sh dependencies
bash scripts/ubuntu-nginx/php-manager.sh install 8.5
bash scripts/ubuntu-nginx/php-manager.sh upgrade latest
```

## Already installed PHP? Activate it without rebuilding

```bash
bash scripts/ubuntu-nginx/php-manager.sh --lang vi activate 8.4.29
php -v
```

Replace 8.4.29 with the exact installed version under `/opt/php-X.Y.Z`. The activate command does not download source, check dependencies, or compile. After a new build, or when the selected version already exists, the same activation prompts are offered:

1. **CLI:** select the new system PHP using update-alternatives. The default is Yes if there is no existing CLI, otherwise No. Existing alternatives-managed PHP is checked for missing modules; an unmanaged binary or shadowing /usr/local/bin/php is not overwritten. The previous selection and rollback command are printed.
2. **FPM:** create and start a separate systemd service if requested. Confirm the service and socket. Existing services remain running. The new pool uses www-data, two on-demand workers, a private session directory and a versioned Unix socket. If a previously generated unit or config was modified, the tool will not overwrite it.
3. **Nginx:** if active, optionally choose one existing config file and its exact old PHP Unix socket. The tool backs up that file under /var/backups, replaces matching literal fastcgi_pass directives, runs nginx -t, then reloads. If test/reload fails, it restores that file and attempts to reload the original config. It does not create a new website, change other config files, handle custom upstreams, or migrate sessions. An Nginx site that has no PHP handler yet must be configured for its own document root. Use the versioned socket printed by the tool.

After switching, test the actual website, required modules, PHP pool identity/settings, sessions, uploads, and any workers. A successful syntax test or service start does not guarantee application compatibility. Session files are not migrated, so existing users may need to sign in again. Keep the old PHP service and CLI target available for rollback. The tool does not remove or disable old PHP or change workers.

## Build requirements

Requires Ubuntu, sudo, curl and jq (offered via Ubuntu APT). Source and SHA-256 come from php.net over HTTPS. Builds run as the invoking user, not root. Default parallelism is based on available RAM and CPUs; choose fewer jobs on a busy server. No hard cgroup limits or background monitoring. This is not a sandbox: use a dedicated trusted build account or VM and build on staging rather than a busy production host. Disk/RAM checks are estimates, not guarantees.

The new version is installed alongside existing PHP in /opt/php-X.Y.Z; existing prefixes are never overwritten. If publication fails, inspect the new partial prefix before removing it manually. The previous Python implementation remains in Git history.

## Tests

```bash
bash -n scripts/ubuntu-nginx/php-manager.sh
bash tests/test-activation.sh
```

The CLI activation tests use temporary fixtures and mocked alternatives/sudo; they do not modify the host. FPM, Nginx and complete privileged activation still require testing on a disposable Ubuntu VM.
