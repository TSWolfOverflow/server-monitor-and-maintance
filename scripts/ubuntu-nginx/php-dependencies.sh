#!/usr/bin/env bash
set -euo pipefail
. /etc/os-release
[[ $ID == ubuntu ]] || exit 2
sudo apt-get update
sudo apt-get install build-essential pkg-config autoconf bison re2c curl xz-utils libxml2-dev libssl-dev libcurl4-openssl-dev libonig-dev libicu-dev libzip-dev zlib1g-dev libsqlite3-dev libpng-dev libjpeg-dev libwebp-dev libfreetype6-dev libreadline-dev libsodium-dev
