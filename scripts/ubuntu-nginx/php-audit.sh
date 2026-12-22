#!/usr/bin/env bash
# Read-only inventory (kept for compatibility; see php-manager.py).
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$DIR/php-manager.py" inventory "$@"
