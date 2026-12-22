#!/usr/bin/env bash
set -u
command -v php && php -v
for p in /opt/php-*/bin/php /usr/bin/php[0-9]*; do
  [[ -x $p ]] || continue
  printf '\n%s\n' "$p"
  "$p" -n -v | head -n 1
done
systemctl list-unit-files 'php*' --no-pager
