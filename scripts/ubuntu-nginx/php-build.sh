#!/usr/bin/env bash
set -euo pipefail
# Run as an unprivileged build user with sudo access for installation only.
[[ $EUID -ne 0 ]] || { echo 'Do not build as root'; exit 1; }
version=${1:?Provide stable PHP 8.5.x version}
sha=${2:?Provide SHA-256 from php.net}
[[ $version =~ ^8\.5\.[0-9]+$ && $sha =~ ^[a-fA-F0-9]{64}$ ]] || exit 2
prefix="/opt/php-$version"
[[ ! -e $prefix ]] || { echo 'Prefix exists; stop'; exit 1; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
curl --fail --location --proto '=https' --tlsv1.2 -o php.tar.xz "https://www.php.net/distributions/php-$version.tar.xz"
printf '%s  php.tar.xz\n' "$sha" | sha256sum -c -
tar -xf php.tar.xz
cd "php-$version"
./configure --prefix="$prefix" --with-config-file-path=/etc/php-custom --with-config-file-scan-dir=/etc/php-custom/conf.d --enable-fpm --with-fpm-user=www-data --with-fpm-group=www-data --enable-mbstring --enable-intl --enable-bcmath --enable-pcntl --enable-sockets --enable-soap --with-openssl --with-curl --with-zlib --with-zip --with-mysqli=mysqlnd --with-pdo-mysql=mysqlnd --with-jpeg --with-webp --with-freetype --enable-gd --with-readline --with-sodium
make -j "${BUILD_JOBS:-2}"
make test
sudo make install
"$prefix/bin/php" -n -v
echo "Installed $prefix; no service or CLI switch performed."
