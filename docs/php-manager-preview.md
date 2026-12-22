# PHP manager preview / Ban thu nghiem

Ubuntu only; run the console as a normal sudo-capable user. Do not use on managed hosting or production before validation.

```bash
python3 scripts/ubuntu-nginx/php-manager.py --lang vi
```

Choose 3 for build dependencies, 1 for inventory, 2 for discovery and side-by-side installation. Release candidates are not a verified support matrix. The generic configure profile must be tested for each PHP branch; unknown flags stop the build. SHA256 is checked, not GPG. Build tests can fail on environment-specific cases; investigate rather than bypass. Build uses two jobs by default. Check free space in /tmp as well as /opt.

Each source installation uses its own /opt/php-VERSION/etc configuration. The existing php85.md describes a different shared configuration layout; do not blindly apply it. FPM service creation, Nginx cutover, worker migration, old-version retirement and rollback remain manual and must be designed/tested against the target inventory. No production readiness claim. No automatic purge.

## Agent acceptance checklist
- Verify actual php.net JSON schema and branch coverage, support lifecycle and checksum/signature handling.
- Run clean Ubuntu VM build for each target version, check extensions and FPM.
- Implement and test transactional service setup and migration, rollback and reboot; preserve existing pools and application settings.
- Test fresh host, existing APT PHP, custom PHP, multiple sites, failure paths, and bilingual prompts.
