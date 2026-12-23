#!/usr/bin/env bash
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
umask 022
lang=en
if [[ ${1:-} == --lang ]]; then [[ $# -ge 2 ]] || { echo "Use --lang en or vi" >&2; exit 1; }; lang=$2; shift 2; fi
say() { if [[ $lang == vi ]]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
run() { printf '+ '; printf '%q ' "$@"; printf '\n'; "$@"; }
ask() {
  local answer default=$2
  read -r -p "$1 $([[ $default == y ]] && echo '[Y/n]' || echo '[y/N]') " answer || return 1
  [[ ${answer:-$default} =~ ^[yY]$ ]]
}

trusted_install() {
  [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'Use an exact installed version X.Y.Z'
  prefix=/opt/php-$version
  [[ -d $prefix && ! -L $prefix && -d /opt && ! -L /opt ]] || die "Installation not found: $prefix"
  local bad link resolved
  bad=$(find /opt -maxdepth 0 \( ! -user root -o -perm /022 \) -print)
  [[ -z $bad ]] || die 'Unsafe /opt permissions'
  bad=$(find "$prefix" -xdev \( ! -type l ! -user root -o ! -type l -perm /022 -o -type f -perm /6000 -o ! -type d ! -type f ! -type l \) -print -quit)
  [[ -z $bad ]] || die "Unsafe installation entry: $bad"
  while IFS= read -r -d '' link; do
    resolved=$(realpath -e -- "$link") || die "Invalid installation link: $link"
    [[ $resolved == "$prefix/"* ]] || die "Link escapes installation: $link"
  done < <(find "$prefix" -xdev -type l -print0)
  [[ -x $prefix/bin/php && ! -L $prefix/bin/php && -x $prefix/sbin/php-fpm && ! -L $prefix/sbin/php-fpm ]] || die 'PHP CLI or FPM binary missing'
  [[ $("$prefix/bin/php" -n -r 'echo PHP_VERSION;') == "$version" ]] || die 'Installed PHP version mismatch'
}

activate_cli() {
  local new=$prefix/bin/php old_query old mode missing old_modules new_modules registered=0
  local cli=${1:-/usr/bin/php} alt=${2:-/etc/alternatives/php} shadow=${3:-/usr/local/bin/php}
  # Do not replace binaries or links controlled by a different installer.
  [[ ! -e $shadow && ! -L $shadow ]] || die '/usr/local/bin/php shadows the system CLI; resolve that link first'
  old_query=$(update-alternatives --query php 2>/dev/null || :)
  old=$(awk '/^Value: / {print substr($0,8); exit}' <<< "$old_query")
  mode=$(awk '/^Status: / {print $2; exit}' <<< "$old_query")
  if [[ -e $cli || -L $cli ]]; then
    [[ -L $cli && $(readlink "$cli") == "$alt" && -n $old ]] || die 'Existing /usr/bin/php is not managed by alternatives'
  elif [[ -n $old ]]; then
    die 'Existing PHP alternatives entry is inconsistent'
  fi
  if [[ $old == "$new" && $(readlink -f "$cli") == "$new" ]]; then
    run "$cli" -v
    return
  fi
  if [[ -n $old ]]; then
    [[ -x $old ]] || die "Old PHP CLI not executable: $old"
    old_modules=$("$old" -m)
    new_modules=$("$new" -m)
    missing=$(comm -23 <(printf '%s\n' "$old_modules" | sed '/^\[/d;/^$/d' | tr '[:upper:]' '[:lower:]' | sort -u) <(printf '%s\n' "$new_modules" | sed '/^\[/d;/^$/d' | tr '[:upper:]' '[:lower:]' | sort -u))
    [[ -z $missing ]] || die "New PHP is missing CLI modules: $missing"
  fi
  grep -Fxq "Alternative: $new" <<< "$old_query" && registered=1
  if { (( registered )) || run sudo update-alternatives --install "$cli" php "$new" 1; } &&
     run sudo update-alternatives --set php "$new" &&
     [[ $(readlink -f "$cli") == "$new" ]] &&
     run "$cli" -v; then
    say 'System PHP CLI activated.' 'Da kich hoat PHP CLI he thong.'
    if [[ -n $old ]]; then printf 'Rollback: sudo update-alternatives --set php %q\n' "$old"
    else printf 'Rollback: sudo update-alternatives --remove php %q\n' "$new"; fi
  else
    if [[ -n $old ]]; then run sudo update-alternatives --set php "$old" || :; fi
    if (( ! registered )); then run sudo update-alternatives --remove php "$new" || :; fi
    if [[ $mode == auto ]]; then run sudo update-alternatives --auto php || :; fi
    die 'CLI activation failed; inspect update-alternatives --query php'
  fi
}

activate_fpm() (
  local unit=php-src-$version-fpm.service socket=/run/php-src-$version/fpm.sock
  local conf=$prefix/etc/source-manager-fpm.conf service=/etc/systemd/system/$unit
  local state=/var/lib/php-src-$version sessions=/var/lib/php-src-$version/sessions
  local tmp
  [[ -d /run/systemd/system ]] || die 'systemd is required to run FPM'
  getent passwd www-data >/dev/null || die 'www-data account missing'
  tmp=$(mktemp -d)
  trap 'rm -rf -- "$tmp"' EXIT
  # Separate service and pool. Never replace the old PHP service or its sessions.
  cat > "$tmp/fpm.conf" <<EOF
[global]
daemonize = no
error_log = /proc/self/fd/2
[www]
user = www-data
group = www-data
listen = $socket
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 2
pm.process_idle_timeout = 10s
pm.max_requests = 500
security.limit_extensions = .php
php_admin_value[session.save_path] = $sessions
EOF
  cat > "$tmp/service" <<EOF
[Unit]
Description=PHP $version FPM (source)
After=network.target
[Service]
Type=simple
ExecStart=$prefix/sbin/php-fpm --nodaemonize --fpm-config $conf
RuntimeDirectory=php-src-$version
RuntimeDirectoryMode=0755
PrivateTmp=true
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
EOF
  if [[ -e $service || -L $service ]]; then
    [[ ! -L $service && -f $service ]] && sudo cmp -s "$tmp/service" "$service" || die "Existing service differs: $service; not overwritten"
  else
    [[ $(systemctl show "$unit" -p LoadState --value) == not-found ]] || die "Existing systemd unit: $unit"
    [[ ! -e /run/php-src-$version && ! -L /run/php-src-$version ]] || die 'New runtime directory already exists'
  fi
  if [[ -e $conf || -L $conf ]]; then
    [[ ! -L $conf && -f $conf ]] && sudo cmp -s "$tmp/fpm.conf" "$conf" || die "Existing FPM configuration differs: $conf; not overwritten"
  else
    run sudo install -o root -g root -m 0644 "$tmp/fpm.conf" "$conf"
  fi
  if [[ -e $state || -L $state ]]; then
    [[ -d $state && ! -L $state && $(stat -c '%u:%a' "$state") == 0:755 ]] || die "Unexpected state directory: $state"
  else
    run sudo install -d -o root -g root -m 0755 "$state"
  fi
  if [[ -e $sessions || -L $sessions ]]; then
    [[ -d $sessions && ! -L $sessions && $(stat -c '%U:%G:%a' "$sessions") == www-data:www-data:700 ]] || die "Unexpected sessions directory: $sessions"
  else
    run sudo install -d -o www-data -g www-data -m 0700 "$sessions"
  fi
  run sudo "$prefix/sbin/php-fpm" -t --fpm-config "$conf"
  if [[ ! -e $service ]]; then
    run sudo install -o root -g root -m 0644 "$tmp/service" "$service"
  fi
  run sudo systemctl daemon-reload
  [[ $(systemctl show "$unit" -p FragmentPath --value) == "$service" && -z $(systemctl show "$unit" -p DropInPaths --value) ]] || die "Unexpected systemd unit or drop-ins: $unit"
  run sudo systemctl enable --now "$unit"
  for (( i=0; i<50; i++ )); do
    if [[ -S $socket ]] && systemctl is-active --quiet "$unit"; then
      printf 'FPM active: %s\nNginx endpoint: fastcgi_pass unix:%s;\n' "$unit" "$socket"
      return 0
    fi
    sleep 0.1
  done
  die "FPM not ready: inspect sudo systemctl status $unit"
)

rewrite_socket() {
  awk -v old="unix:$1;" -v new="unix:$2;" '
    $1=="fastcgi_pass" && $2==old {
      pos=index($0,old); $0=substr($0,1,pos-1) new substr($0,pos+length(old)); changed++
    }
    {print}
    END {if (!changed) exit 1}
  ' "$3"
}

switch_nginx() (
  # Only switch an explicitly selected file and literal existing socket.
  local config old socket=/run/php-src-$version/fpm.sock mode group tmp backup changed="" parent pending=0
  [[ -S $socket ]] && systemctl is-active --quiet "php-src-$version-fpm.service" || die 'Start the new FPM first'
  systemctl is-active --quiet nginx || die 'Nginx is not active'
  read -r -p 'Nginx config file (e.g. /etc/nginx/sites-enabled/default): ' config
  [[ -n $config ]] || return 0
  config=$(realpath -e -- "$config") || die 'Config file not found'
  [[ $config == /etc/nginx/* && -f $config && ! -L $config && $(stat -c '%u' "$config") == 0 ]] || die 'Expected root-owned config inside /etc/nginx'
  [[ -z $(find "$config" -maxdepth 0 -perm /022 -print) ]] || die 'Config is writable by other users'
  parent=$(dirname "$config")
  while [[ $parent != / ]]; do
    [[ -z $(find "$parent" -maxdepth 0 \( ! -user root -o -perm /022 \) -print) ]] || die "Unsafe Nginx config parent: $parent"
    parent=$(dirname "$parent")
  done
  # Do not alter files outside the selected config or change a custom pool silently.
  sudo grep -nE '^[[:space:]]*fastcgi_pass[[:space:]]+unix:' "$config" || die 'No literal PHP socket found; configure the site manually'
  read -r -p 'Old socket path (without unix: or semicolon): ' old
  [[ $old =~ ^(/var)?/run/php([/-][a-zA-Z0-9._-]+)+\.sock$ && $old != "$socket" && -S $old ]] || die 'Expected an active PHP socket in /run/php or /run/php-src-*'
  say 'Check application compatibility, pool settings, extensions, sessions and workers first. Sessions are not migrated.' 'Kiem tra tuong thich ung dung, pool, extension, session va worker. Session cu khong duoc chuyen.'
  ask "$(say "Replace $old with $socket in $config and reload Nginx?" "Doi $old sang $socket trong $config va reload Nginx?")" n || return 0
  run sudo nginx -t
  mode=$(stat -c '%a' "$config"); group=$(stat -c '%g' "$config")
  tmp=$(mktemp -d)
  rollback_nginx() {
    # Do not overwrite a concurrent unrelated edit.
    if sudo cmp -s "$tmp/original" "$config"; then
      return 0
    fi
    sudo cmp -s "$tmp/new" "$config" || return 1
    local restore
    restore=$(sudo mktemp --tmpdir="$(dirname "$config")" .php-manager.XXXXXXXX) || return 1
    run sudo install -o root -g "$group" -m "$mode" "$backup" "$restore" &&
      run sudo mv -T -- "$restore" "$config" &&
      run sudo nginx -t && run sudo systemctl reload nginx
  }
  cleanup_nginx() {
    local rc=$?
    trap - EXIT
    if (( pending )); then
      if rollback_nginx; then
        printf 'Original Nginx configuration restored: %s\n' "$backup" >&2
      else
        printf 'Rollback requires attention. Backup: %s\n' "$backup" >&2
        rc=1
      fi
    fi
    if [[ -n $changed && -e $changed ]]; then run sudo rm -- "$changed" || :; fi
    rm -rf -- "$tmp"
    exit "$rc"
  }
  trap cleanup_nginx EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM HUP
  sudo cat "$config" > "$tmp/original"
  rewrite_socket "$old" "$socket" "$tmp/original" > "$tmp/new" || die 'No matching literal fastcgi_pass directive'
  backup=$(sudo mktemp /var/backups/php-nginx.XXXXXXXX)
  run sudo install -o root -g root -m 0600 "$tmp/original" "$backup"
  changed=$(sudo mktemp --tmpdir="$(dirname "$config")" .php-manager.XXXXXXXX)
  run sudo install -o root -g "$group" -m "$mode" "$tmp/new" "$changed"
  # Abort if another admin edited the original after reading it.
  sudo cmp -s "$tmp/original" "$config" || { run sudo rm -- "$changed"; die "Config changed concurrently; backup: $backup"; }
  pending=1
  run sudo mv -T -- "$changed" "$config"
  if run sudo nginx -t && run sudo systemctl reload nginx && systemctl is-active --quiet nginx; then
    pending=0
    printf 'Nginx switched. Backup: %s\nOld PHP service remains running. Test actual website now.\n' "$backup"
    printf 'Rollback: sudo install -o root -g %q -m %q %q %q && sudo nginx -t && sudo systemctl reload nginx\n' "$group" "$mode" "$backup" "$config"
  else
    die "Nginx activation failed; restoring original configuration from $backup"
  fi
)

activate_installed() {
  trusted_install
  local default=n
  [[ -e /usr/bin/php || -L /usr/bin/php ]] || default=y
  if ask "$(say 'Activate system PHP CLI?' 'Kich hoat PHP CLI he thong?')" "$default"; then
    activate_cli
  fi
  if [[ -d /run/systemd/system ]]; then
    if ask "$(say 'Start the new PHP-FPM service alongside old PHP?' 'Khoi dong PHP-FPM moi song song voi PHP cu?')" y; then
      activate_fpm
      say 'The new FPM is ready. Old sites and services have not been switched.' 'FPM moi da san sang. Website va dich vu cu chua bi chuyen.'
      if command -v nginx >/dev/null && systemctl is-active --quiet nginx &&
         ask "$(say 'Switch an existing Nginx site to the new FPM socket?' 'Chuyen mot cau hinh Nginx hien co sang FPM moi?')" n; then
        switch_nginx
      fi
    fi
  fi
  printf 'PHP installed at %s\n' "$prefix"
}

[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0
[[ $lang == en || $lang == vi ]] || die 'Use --lang en or vi'
[[ $EUID != 0 ]] || die 'Run as a normal user with sudo access, not root.'
. /etc/os-release
[[ $ID == ubuntu ]] || die 'Ubuntu only'
for p in /usr/local/cpanel /etc/psa /usr/local/directadmin /usr/local/hestia /www/server/panel /usr/local/CyberCP /etc/cloudpanel; do
  [[ ! -e $p ]] || die "Hosting panel detected: $p"
done
action=${1:-install}
target=${2:-}
[[ $# -le 2 ]] || die 'Usage: php-manager.sh [--lang vi] [releases|dependencies|install|upgrade|activate] [latest|X.Y|X.Y.Z]'
if [[ $action == activate ]]; then
  version=$target
  activate_installed
  exit
fi
packages=(build-essential pkg-config autoconf bison re2c xz-utils curl jq ca-certificates libxml2-dev libssl-dev libcurl4-openssl-dev libonig-dev libicu-dev libzip-dev zlib1g-dev libsqlite3-dev libpng-dev libjpeg-dev libwebp-dev libfreetype-dev libreadline-dev libsodium-dev libargon2-dev libbz2-dev libxslt1-dev)
missing=()
for p in "${packages[@]}"; do
  [[ $(dpkg-query -W -f='${Status}' "$p" 2>/dev/null || :) == 'install ok installed' ]] || missing+=("$p")
done
if [[ $action == dependencies ]]; then
  if (( ${#missing[@]} )); then printf 'sudo apt install --no-install-recommends %s\n' "${missing[*]}"; else echo 'Dependencies OK'; fi
  exit
fi
[[ $action == install || $action == upgrade || $action == releases ]] || die 'Unknown action'
if (( ${#missing[@]} )); then
  printf 'Missing dependencies: %s\n' "${missing[*]}"
  read -r -p 'Install from Ubuntu APT? [y/N] ' answer
  [[ $answer == y ]] || exit 0
  run sudo apt update
  run sudo apt install --no-install-recommends "${missing[@]}"
fi
fetch() { curl --disable --noproxy '*' --proto '=https' --fail --silent --show-error --connect-timeout 20 --max-time 600 "$@"; }
metadata=$(fetch https://www.php.net/releases/active.php?json)
rows=$(jq -er '[.[][] | objects | . as $r | select(.version | type == "string") | select(.version | test("^[0-9]+\\.[0-9]+\\.[0-9]+$")) | .source[]? | select(.filename == ("php-" + $r.version + ".tar.xz")) | select(.sha256 | test("^[a-fA-F0-9]{64}$")) | [$r.version,.sha256]] | sort_by(.[0]|split(".")|map(tonumber)) | reverse | .[] | @tsv' <<< "$metadata")
printf '%s\n' "$rows"
[[ $action != releases ]] || exit 0
if [[ -z $target ]]; then
  say 'Choose latest, branch or version:' 'Chon latest, nhanh hoac phien ban:'
  read -r target
fi
[[ -n $target ]] || exit 0
[[ $target == latest || $target =~ ^[0-9]+(\.[0-9]+){0,2}$ ]] || die 'Invalid version'
row=$(awk -v t="$target" 't=="latest" || $1==t || index($1,t ".")==1 {print; exit}' <<< "$rows")
[[ -n $row ]] || die 'No supported release matches'
read -r version sha <<< "$row"
prefix=/opt/php-$version
if [[ -e $prefix || -L $prefix ]]; then
  printf 'Already installed: %s; activation does not rebuild PHP.\n' "$prefix"
  activate_installed
  exit
fi
available=$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)
(( available >= 786432 )) || die 'Need at least 768 MiB available RAM'
jobs=$(( (available - 524288) / 524288 ))
(( jobs >= 1 )) || jobs=1
cpus=$(nproc)
(( jobs <= cpus )) || jobs=$cpus
if (( cpus > 1 && jobs == cpus )); then jobs=$((cpus-1)); fi
df -h /var/tmp /opt
df -i /var/tmp /opt
for dir in /var/tmp /opt; do
  free=$(df -Pk "$dir" | awk 'NR==2 {print $4}')
  (( free >= 5242880 )) || die "Need 5 GiB free on $dir"
done
printf 'PHP %s -> %s; SHA256 %s\n' "$version" "$prefix" "$sha"
read -r -p "Build jobs [$jobs] (1-$cpus): " chosen
jobs=${chosen:-$jobs}
[[ $jobs =~ ^[1-9][0-9]{0,3}$ ]] && (( jobs <= cpus )) || die 'Invalid jobs'
read -r -p 'Build and install side by side? [y/N] ' answer
[[ $answer == y ]] || exit 0
work=$(mktemp -d /var/tmp/php-build.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
archive=php-$version.tar.xz
run fetch -o "$archive" "https://www.php.net/distributions/$archive"
printf '%s  %s\n' "$sha" "$archive" | sha256sum -c -
run tar -xJf "$archive" --no-same-owner --no-same-permissions
cd "php-$version"
flags=(--enable-fpm --with-fpm-user=www-data --with-fpm-group=www-data --enable-mbstring --with-openssl --with-zlib --with-curl --enable-intl --enable-bcmath --enable-pcntl --enable-sockets --enable-soap --enable-exif --with-zip --with-mysqli=mysqlnd --with-pdo-mysql=mysqlnd --with-pdo-sqlite --with-sqlite3 --enable-gd --with-jpeg --with-freetype --with-webp --with-readline --with-sodium --with-password-argon2 --with-bz2 --with-xsl --enable-opcache --enable-ftp)
help=$(./configure --help)
selected=()
for flag in "${flags[@]}"; do
  if grep -Fq -- "${flag%%=*}" <<< "$help"; then selected+=("$flag"); else printf 'Unavailable configure flag: %s\n' "$flag"; fi
done
run ./configure "--prefix=$prefix" "--with-config-file-path=$prefix/etc" "--with-config-file-scan-dir=$prefix/etc/conf.d" "${selected[@]}"
run nice -n 5 make -j"$jobs"
run make install "INSTALL_ROOT=$work/stage"
stage=$work/stage$prefix
[[ -x $stage/bin/php && -x $stage/sbin/php-fpm ]] || die 'Missing staged binaries'
run install -m 644 php.ini-production "$stage/etc/php.ini"
run mkdir -p "$stage/etc/conf.d"
if [[ -f $stage/etc/php-fpm.conf.default ]]; then run cp "$stage/etc/php-fpm.conf.default" "$stage/etc/php-fpm.conf"; fi
if [[ -f $stage/etc/php-fpm.d/www.conf.default ]]; then
  run cp "$stage/etc/php-fpm.d/www.conf.default" "$stage/etc/php-fpm.d/www.conf"
  run sed -i "s|^listen = .*|listen = /run/php-src-$version/fpm.sock|" "$stage/etc/php-fpm.d/www.conf"
fi
# Reserve a new prefix atomically; never overwrite an existing installation.
run sudo mkdir -- "$prefix"
run sudo cp -a --no-preserve=ownership "$stage/." "$prefix/"
run "$prefix/bin/php" -v
run "$prefix/bin/php" -m
activate_installed
