#!/usr/bin/env bash
set -u
cat /etc/os-release
uname -m
nproc
free -h
df -h / /opt /var
type -a php || true
php -v || true
php --ini || true
php -m || true
dpkg -l | grep -E '^ii.*php' || true
systemctl list-unit-files --type=service | grep -Ei 'php|nginx|supervisor' || true
systemctl list-units --type=service --all | grep -Ei 'php|nginx|supervisor' || true
ps -eo pid,user,rss,comm | grep -Ei 'php|nginx|supervisor' || true
ss -lxnp | grep -Ei 'php|fpm' || true
ss -ltnp | grep -Ei 'php|fpm' || true
nginx -t
nginx -T 2>&1 | grep -E '^# configuration file|server_name|fastcgi_pass|^[[:space:]]*root[[:space:]]' || true
grep -rEn '^[[:space:]]*(user|group|listen|pm|pm\.[a-z_]+)[[:space:]]*=' /etc/php /etc/php-custom 2>/dev/null || true
grep -rIlE 'php[0-9.]|/bin/php|/opt/php|artisan' /etc/systemd/system /etc/supervisor /etc/cron.d /etc/crontab /var/spool/cron/crontabs 2>/dev/null || true
update-alternatives --display php 2>/dev/null || true
command -v composer || true
