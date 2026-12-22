# Agent handoff — PHP Lifecycle Manager V1

Read README, architecture, php-lifecycle-manager and php-manager-preview first. Existing preview is not production-ready. Keep scope small: Ubuntu + Nginx, source PHP, EN and ASCII VI. Other platforms remain planned.

Complete fresh install and upgrade, official release discovery (latest patch per supported branch, future versions discovered dynamically), dependency and extension compatibility, version-specific FPM config, CLI/site/worker migration, keep/disable/remove old PHP with explicit confirmation, backup and rollback, conservative security/performance settings. Detect managed hosting and stop rather than override control panel ownership. Preserve existing pools and settings. Keep old runtime until verification. Avoid automatic purge and unsupported cutover. Fix inconsistent old php85 guide versus per-version configuration. Verify source signatures/checksums and release schema. Review privileged staging copy, symlinks and ownership before production. Add EN/VI catalogs and tests without overengineering.

Run syntax/unit tests and Ubuntu VM integration: fresh host, existing PHP, multiple pools, migration failure, rollback, reboot. Test actual release API and build. Record exact versions, commands, results and NOT_RUN blockers. Do not claim production-ready without evidence. Update README with a simple entrypoint and usage. No deployment to real production. Commit changes and report final SHA. Stop when V1 is usable; do not implement unrelated monitoring or platforms.

## Status 2026-12-22

V1 implemented in `scripts/ubuntu-nginx/php-manager.py` with EN/VI catalogs and tests. See `docs/php-manager.md` (guide) and `docs/acceptance-2026-12-22.md` (evidence, PASS/FAIL/NOT_RUN). Remaining NOT_RUN items are listed there; do not claim production-ready beyond that evidence.
