# PHP source installer for Ubuntu / Nginx

Run as a normal administrator account, not root. Bash runs the ordinary PHP build commands visibly; sudo is used only for APT and publishing the new prefix.

```bash
bash scripts/ubuntu-nginx/php-manager.sh --lang vi
bash scripts/ubuntu-nginx/php-manager.sh releases
bash scripts/ubuntu-nginx/php-manager.sh dependencies
bash scripts/ubuntu-nginx/php-manager.sh install 8.5
bash scripts/ubuntu-nginx/php-manager.sh upgrade latest
```

Requires Ubuntu, sudo, curl and jq (offered via Ubuntu APT). Source and SHA-256 come from php.net over HTTPS. Builds run as the invoking user, not root. Default parallelism is based on available RAM and CPUs; choose fewer jobs on a busy server. No hard cgroup limits or background monitoring. This is not a sandbox: use a dedicated trusted build account or VM, and build on staging rather than a busy production host. The disk/RAM checks are estimates, not guarantees.

The new version is installed alongside existing PHP in /opt/php-X.Y.Z. No automatic service restart, CLI switch, deletion or Nginx edit. If publication fails, inspect the new partial prefix before removing it manually. Existing prefixes are never overwritten.

## Activate manually after validation

Replace X.Y.Z with the installed version. Check extensions against the old PHP. Review the new FPM pool, configure a distinct session directory and permissions, and test the FPM config before starting.

```bash
/opt/php-X.Y.Z/bin/php -v
/opt/php-X.Y.Z/bin/php -m
sudo /opt/php-X.Y.Z/sbin/php-fpm -t
```

Create a separate systemd service with ExecStart=/opt/php-X.Y.Z/sbin/php-fpm --nodaemonize and RuntimeDirectory=php-src-X.Y.Z. Start and verify its socket, then change only the intended Nginx site's fastcgi_pass to unix:/run/php-src-X.Y.Z/fpm.sock. Run sudo nginx -t before reloading. Keep the old service and configuration for rollback. CLI can be selected manually with update-alternatives after verifying compatibility.

The previous Python implementation remains in Git history. This replacement has not yet completed a full Ubuntu build test.
