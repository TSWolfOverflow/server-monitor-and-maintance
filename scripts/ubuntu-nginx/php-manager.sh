#!/usr/bin/env bash
set -Eeuo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
umask 022
lang=en
if [[ ${1:-} == --lang ]]; then lang=$2; shift 2; fi
say() { if [[ $lang == vi ]]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
run() { printf '+ '; printf '%q ' "$@"; printf '\n'; "$@"; }
[[ $lang == en || $lang == vi ]] || die 'Use --lang en or vi'
[[ $EUID != 0 ]] || die 'Run as a normal user with sudo access, not root.'
. /etc/os-release
[[ $ID == ubuntu ]] || die 'Ubuntu only'
for p in /usr/local/cpanel /etc/psa /usr/local/directadmin /usr/local/hestia /www/server/panel /usr/local/CyberCP /etc/cloudpanel; do
  [[ ! -e $p ]] || die "Hosting panel detected: $p"
done
action=${1:-install}
target=${2:-}
[[ $# -le 2 ]] || die 'Usage: php-manager.sh [--lang vi] [releases|dependencies|install|upgrade] [latest|X.Y|X.Y.Z]'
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
[[ ! -e $prefix && ! -L $prefix ]] || die "$prefix already exists"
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
printf 'Installed: %s\nExisting CLI, FPM and Nginx unchanged. See README for activation.\n' "$prefix"
