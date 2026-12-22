#!/usr/bin/env bash
# Compatibility wrapper: php-build.sh VERSION SHA256
# Builds side-by-side and sets up FPM; does not switch CLI/sites/workers.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="${1:?PHP version required}"
SHA="${2:?SHA256 required}"
exec python3 "$DIR/php-manager.py" install --version "$VERSION" \
  --expected-sha256 "$SHA" --install-deps
