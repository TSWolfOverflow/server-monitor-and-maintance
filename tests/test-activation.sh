#!/usr/bin/env bash
set -Eeuo pipefail
source "$(dirname "$0")/../scripts/ubuntu-nginx/php-manager.sh"
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
prefix=$root/new
old=$root/old/php
cli=$root/usr/php
alt=$root/alternatives/php
shadow=$root/local/php
state=$root/target
registered_file=$root/registered
mkdir -p "$prefix/bin" "$root/old" "$root/usr" "$root/alternatives" "$root/local"
for php in "$prefix/bin/php" "$old"; do
  cat > "$php" <<'EOF'
#!/bin/bash
case $1 in
  -m) printf '[PHP Modules]\nCore\nmbstring\n' ;;
  -v) echo 'PHP fixture' ;;
esac
EOF
  chmod +x "$php"
done
# Mock only alternatives and sudo; all paths remain under the test directory.
sudo() { "$@"; }
update-alternatives() {
  case $1 in
    --query)
      [[ -f $state ]] || return 2
      printf 'Status: manual\nValue: %s\n' "$(cat "$state")"
      while IFS= read -r x; do printf 'Alternative: %s\n' "$x"; done < "$registered_file"
      ;;
    --install)
      printf '%s\n' "$4" >> "$registered_file"
      if [[ ! -f $state ]]; then
        printf '%s\n' "$4" > "$state"; ln -s "$alt" "$cli"; ln -s "$4" "$alt"
      fi
      ;;
    --set)
      [[ ${FAIL_NEW:-0} != 1 || $3 != "$prefix/bin/php" ]] || return 1
      printf '%s\n' "$3" > "$state"; ln -sfn "$3" "$alt"
      ;;
    --remove)
      grep -Fxv "$3" "$registered_file" > "$root/remaining" || :
      mv "$root/remaining" "$registered_file"
      if [[ $(cat "$state") == "$3" ]]; then rm -f "$state" "$alt" "$cli"; fi
      ;;
    --auto) : ;;
    *) return 1 ;;
  esac
}
reset_old() {
  rm -f "$cli" "$alt"
  printf '%s\n' "$old" > "$registered_file"
  printf '%s\n' "$old" > "$state"
  ln -s "$old" "$alt"; ln -s "$alt" "$cli"
}
activate_cli "$cli" "$alt" "$shadow"
[[ $(readlink -f "$cli") == "$prefix/bin/php" ]]
echo 'PASS fresh CLI activation'
activate_cli "$cli" "$alt" "$shadow"
[[ $(wc -l < "$registered_file") == 1 ]]
echo 'PASS idempotent activation'
reset_old
activate_cli "$cli" "$alt" "$shadow"
[[ $(readlink -f "$cli") == "$prefix/bin/php" ]]
echo 'PASS switch existing CLI'
reset_old
if (FAIL_NEW=1; activate_cli "$cli" "$alt" "$shadow"); then exit 1; fi
[[ $(readlink -f "$cli") == "$old" ]]
[[ $(cat "$registered_file") == "$old" ]]
echo 'PASS restore old CLI on failed switch'
reset_old
sed -i 's/mbstring/redis/' "$old"
if (activate_cli "$cli" "$alt" "$shadow"); then exit 1; fi
[[ $(readlink -f "$cli") == "$old" ]]
echo 'PASS missing module refuses switch'
rm "$cli" "$alt" "$state"
touch "$cli"
if (activate_cli "$cli" "$alt" "$shadow"); then exit 1; fi
[[ -f $cli && ! -L $cli ]]
echo 'PASS refuses unmanaged PHP binary'
rm "$cli"
touch "$shadow"
if (activate_cli "$cli" "$alt" "$shadow"); then exit 1; fi
echo 'PASS refuses shadowed CLI'
cat > "$root/nginx" <<'EOF'
  fastcgi_pass unix:/run/php/php8.3-fpm.sock;
  # fastcgi_pass unix:/run/php/php8.3-fpm.sock;
  fastcgi_pass unix:/run/php/php8.4-fpm.sock;
EOF
rewrite_socket /run/php/php8.3-fpm.sock /run/php-src-8.4.29/fpm.sock "$root/nginx" > "$root/result"
grep -Fxq '  fastcgi_pass unix:/run/php-src-8.4.29/fpm.sock;' "$root/result"
grep -Fxq '  # fastcgi_pass unix:/run/php/php8.3-fpm.sock;' "$root/result"
grep -Fxq '  fastcgi_pass unix:/run/php/php8.4-fpm.sock;' "$root/result"
if rewrite_socket /run/php/php8.2-fpm.sock /run/php-src-8.4.29/fpm.sock "$root/nginx" >/dev/null; then exit 1; fi
echo 'PASS exact Nginx socket rewrite and missing match refusal'
