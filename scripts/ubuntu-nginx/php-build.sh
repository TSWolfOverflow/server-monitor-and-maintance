#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -ne 0 ]] || { echo 'Build as non-root'; exit 1; }
. /etc/os-release
[[ $ID == ubuntu ]] || exit 2
version=${1:?PHP version required}
sha=${2:?SHA256 required}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $sha =~ ^[a-fA-F0-9]{64}$ ]] || exit 2
prefix=/opt/php-$version
[[ ! -e $prefix ]] || { echo 'Prefix exists'; exit 1; }
[[ $(df -Pk /opt | awk 'NR==2 {print $4}') -ge 4194304 ]] || { echo 'Need at least 4 GiB free in /opt filesystem'; exit 1; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 -o php.tar.xz "https://www.php.net/distributions/php-$version.tar.xz"
printf '%s  php.tar.xz\n' "$sha" | sha256sum -c -
tar -xf php.tar.xz
cd "php-$version"
flags=(--enable-fpm --with-fpm-user=www-data --with-fpm-group=www-data --enable-mbstring --enable-intl --enable-bcmath --enable-pcntl --enable-sockets --enable-soap --with-openssl --with-curl --with-zlib --with-zip --with-mysqli=mysqlnd --with-pdo-mysql=mysqlnd --with-jpeg --with-webp --with-freetype --enable-gd --with-readline --with-sodium)
help=$(./configure --help)
for flag in "${flags[@]}"; do
  grep -Fq -- "${flag%%=*}" <<< "$help" || { echo "Unsupported flag: $flag"; exit 1; }
done
./configure --prefix="$prefix" --with-config-file-path="$prefix/etc" --with-config-file-scan-dir="$prefix/etc/conf.d" "${flags[@]}"
make -j "${BUILD_JOBS:-2}"
NO_INTERACTION=1 REPORT_EXIT_STATUS=1 make test
# Stage unprivileged; do not run upstream make as root.
make install INSTALL_ROOT="$work/stage"
mkdir -p "$work/stage$prefix/etc/conf.d"
cp php.ini-production "$work/stage$prefix/etc/php.ini"
sudo mkdir "$prefix"
sudo cp -a --no-preserve=ownership "$work/stage$prefix/." "$prefix/"
"$prefix/bin/php" -n -v
printf 'Installed %s; no service or CLI switch performed.\n' "$prefix"
