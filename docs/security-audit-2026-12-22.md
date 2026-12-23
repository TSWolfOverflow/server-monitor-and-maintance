# Security audit & hardening — PHP Lifecycle Manager V1

Ngày: 2026-12-22. Phạm vi: toàn bộ thao tác privileged/root trong
`scripts/ubuntu-nginx/php-manager.py` (CLI, Nginx, FPM, worker,
extensions/PECL, security/performance tuning, inventory, discovery
cache, managed-hosting detection, APT retire, backup/rollback) và các
wrapper shell. Không mở rộng tính năng ngoài V1, không production.

Base remote `main`: `a6bbb437963ce38b164c5dc26efa49178559bee8` (SEC-001..008), tiếp nối từ `f43f00fcaf38858eaf8b039e1443db5b726826a7` (SEC-009..014) và `bfbd40ae4b68232126d424ed98b5459378d495c6` (SEC-015..018). Báo cáo này gắn với cây code đã kiểm thử của vòng SEC-015..018; SHA remote sau push được ghi trong báo cáo bàn giao và đối chiếu read-back HEAD (snapshot push tạo commit remote khác commit local đã test).

## Kết quả theo SEC

| Mã | Trạng thái | Xử lý |
|---|---|---|
| SEC-001 | Đã sửa | Backup ID regex; manifest schema/id/root/entries validate toàn bộ trước mutation; path allowlist + containment + cấm `/etc/passwd`, shadow, sudoers, `.ssh`; copy chỉ `files/<n>`; checksum SHA-256 file/tree verify trước restore; owner/mode của backup root/dir/manifest/copy kiểm tra; unit critical (ssh/systemd/dbus/network) bị chặn; package APT validate; alternatives target phải là binary verified. |
| SEC-002 | Đã sửa | Bỏ hẳn `pecl install` privileged và `make install` privileged. PECL luôn tải tarball chính thức, build unprivileged (build user/`nobody`), `make install INSTALL_ROOT=<stage>` unprivileged, scan stage, chỉ cài đúng một `.so` đã validate bằng atomic replace + đối chiếu hash. |
| SEC-003 | Đã sửa | Restore validate + verify checksum toàn bộ trước, stage cạnh đích, swap atomic bằng rename, dữ liệu bị thay giữ ở `.pre-rollback-*` cho tới khi files+services+nginx+apt đều verify; lỗi giữ lại dữ liệu cũ để cứu thủ công, không xóa trước. |
| SEC-004 | Đã sửa | Chỉ package đúng branch đích (`php<branch>-*`, `libapache2-mod-php<branch>`); reverse dependencies ngoài branch chặn gỡ; simulation phải nằm trong tập đích; version chính xác lưu vào manifest trước khi gỡ; rollback cài lại `name=version`. |
| SEC-005 | Đã sửa | Dry-run: Backup snapshot/save, log, lock, state dirs, discovery cache, save-lang, service, nginx reload đều no-op; `run()` chặn lệnh mutating (systemctl/apt/alternatives/rm/cp/mv/ln/install/chown/chmod/supervisor). Test invariance cây thư mục + integration CLI. |
| SEC-006 | Đã sửa | `secure_copy_tree`: copy fd-relative `O_NOFOLLOW`, validate từ `fstat` lúc copy (setuid/setgid, world-writable, hardlink, special file, owner lạ, symlink thoát stage/prefix), tạo đích `O_EXCL`, mode sanitize, re-scan sau copy trước rename privileged. `scan_stage` bổ sung hardlink/special/owner. |
| SEC-007 | Đã sửa | Restore gom mọi lỗi service/alternatives/apt/daemon-reload/nginx, verify service active sau restore, bất kỳ lỗi nào cũng raise "Rollback incomplete" và giữ `.pre-rollback-*`; không log/báo thành công khi có bước fail. |
| SEC-008 | Đã sửa | `require_space` fail-closed trước mutation: backup snapshot, rollback staging theo từng filesystem, build tree + install prefix, staged prefix, PECL build/artifact; giữ reserve 64 MiB. |

| SEC-009 | Đã sửa | Manifest schema 3 ghi metadata toàn cây: UID/GID, mode, mtime_ns, xattrs gồm POSIX ACL (`system.posix_acl_*`), symlink target/owner. Restore áp ownership → xattr/ACL → mode → mtime, children-first; node metadata đối chiếu đúng cây đã copy trước mutation; không root mà ownership khác thì từ chối thay vì mất metadata. |
| SEC-010 | Đã sửa | Trước rollback chụp snapshot `pre-rollback` + ghi journal transaction (fsync, host-bound). Lỗi sau swap tự khôi phục trạng thái trước rollback; process bị kill để lại journal, mọi mutation khác bị chặn cho tới khi chạy `recover`. Failure injection `after_stage`/`after_swap`/`during_services` trong test. |
| SEC-011 | Đã sửa | Manifest schema 3: `operation` khớp backup ID, `transaction_id`, `host_id` (hash machine-id), HMAC-SHA256 integrity bằng key root-only trong state dir. Entry trùng path/service/alternatives/apt bị chặn; `resource` scope phải khớp path; backup dir/manifest không group/other access. Schema 2 cũ chỉ nhận với `--allow-legacy-backup`. |
| SEC-012 | Đã sửa | PECL: metadata REST pecl.php.net (name/version/size), pin SHA-256 tùy chọn `--sha256`, verify MD5 từng file theo `package.xml`, tải verified + size cap, giải nén unprivileged (không unpack third-party bằng root), build/stage unprivileged, artifact install một đường duy nhất root/sudo: stage cạnh đích → checksum → atomic rename → checksum kết quả. PHP tarball cũng tải verified + giải nén unprivileged. |
| SEC-013 | Đã sửa | `require_space_many` cộng dồn mọi nhu cầu đồng thời theo `st_dev` (build + stage + prefix + backup + rollback staging + pre-rollback) rồi mới fail-closed. Chọn filesystem build đủ chỗ (`/var/tmp` tmpfs nhỏ → `/var/lib/php-manager-build`). |
| SEC-014 | Đã sửa | `write_all` xử lý partial write mọi đường ghi; copy verified fsync + checksum đích sau copy (download, backup, restore stage, PECL artifact, secure_copy_tree từng file); write_system_file verify bytes trước atomic replace, install-temp → checksum → rename → checksum; fsync thư mục sau rename/manifest/journal. |
| SEC-015 | Đã sửa (giới hạn chế độ) | Đồng nhất root/sudo bằng một đường euid-0 duy nhất: mutation yêu cầu root hoặc `sudo php-manager ...` toàn process (build hạ xuống `SUDO_USER`/`nobody`). Non-root tự sudo từng lệnh bị **vô hiệu hóa** (chỉ còn read-only + `--dry-run`) vì không bảo đảm được atomic/secure tree install. Bỏ hẳn `cp -a` privileged từ staging build-user-mutable và fallback `cp -a` khi backup; prefix luôn qua `secure_copy_tree` fd-relative + re-scan; bỏ `chown -R` (fd-relative no-follow); ghi marker/php.ini vào stage bằng fd/`O_EXCL|O_NOFOLLOW`; work parent root-owned 0711; `remove_system_path` chỉ còn namespace quản lý + tên transaction/tmp chính xác. |
| SEC-016 | Đã sửa | Journal schema exact-key + HMAC-SHA256 domain-separated (key root-only dùng chung manifest), validate transaction/recovery ID, backup/pre-rollback ID, host, phase, pid, thời gian; journal không lưu stage/trash path — recovery chỉ suy ra đúng hai tên sibling từ manifest đã validate + transaction ID; symlink/dangling symlink/legacy unsigned bị từ chối và chặn mutation; ghi atomic tmp duy nhất 0600 + fsync; recovery transaction ID được journal trước khi recovery để kill giữa recovery vẫn cleanup đúng cả hai transaction. |
| SEC-017 | Đã sửa | Không còn đường warning cho lỗi runtime khi recovery: journal/trash chỉ xóa sau khi file, APT state, daemon-reload, service (load/unit-file/active/sub-state chính xác qua `systemctl show`, gồm masked/not-found/static/enabled-runtime), FPM socket owner/group/mode theo pool config, Nginx test/reload/start/stop theo trạng thái đích, Supervisor và alternatives (target/mode/priority) đều verify. Systemd không xác minh được trên host thật thì fail-closed, giữ journal. Sibling false-success ở setup-fpm/restart-fpm/switch-worker/extension-disable/retire/health đã siết. |
| SEC-018 | Đã sửa | Manifest `apt_state` chính xác: name/arch/version/state (installed/config-files/not-installed)/manual-auto mark/hold/conffile records + `.deb` artifact cache SHA-256 cho retire. Pre-rollback snapshot gồm APT scope mở rộng theo simulation closure; journal phase `apt-pending`; reconcile simulation-trước, chặn thay đổi ngoài scope, `--no-install-recommends`/`--force-confold`/locale cố định, verify sau bằng dpkg/apt-mark + `dpkg --audit`. Scope retire gồm cả metapackage `php-*` gắn đúng branch. `dependencies` chỉ cài package thiếu, simulation upgrade/remove package đã cài bị từ chối. Kill sau commit APT: journal `transaction_kind=apt` chỉ cleanup, không verify ngược trạng thái trước giao dịch. |

## Phát hiện mới đã sửa (SEC-001..008)

- Marker `.php-manager.json` giả mạo: version phải khớp tên thư mục,
  marker/binary không symlink, owner root/invoker, binary không
  group/world-writable; ngược lại là `unknown`, không thực thi.
- `extensions()` dùng `php -n -m` + timeout; lệnh privileged dùng env
  sạch (bỏ `LD_PRELOAD`/`APT_CONFIG`/`PHPRC`, PATH cố định); mọi lệnh
  có timeout mặc định.
- Helper `prefix/socket_path/unit_name` validate version/pool ngay tại
  chỗ; site name/docroot/port, worker path (chỉ vị trí quản lý, không
  symlink), tune `max_children`, pool name đều validate.
- `parse_sites` không theo symlink ra ngoài `/etc/nginx`, không đọc
  composer.json ngoài root sandbox.
- Discovery cache: không ghi khi dry-run, không theo symlink, ghi
  atomic, offline re-validate schema từng release.
- Lock/log mở `O_NOFOLLOW` mode 0600, log sanitize newline; state dir
  kiểm owner + group/world-writable; `remove_system_path` từ chối
  path nông/ngoài root; `write_system_file` atomic replace, từ chối
  mode setuid và ghi qua thư mục symlink trên host thật.
- `switch_cli` từ chối binary ngoài danh sách verified.
- Service action allowlist; daemon-reload trước khi restore service.
- Health không còn báo OK khi có install unknown/không có install;
  parity extension fail-closed khi binary lỗi; retire kiểm kết quả
  systemctl, manifest ghi trước mutation, tắt cả socket unit APT;
  simulation APT phải đúng tập đích và exit 0; interactive lấy lock +
  preflight như CLI; pool copy ép `clear_env`/limit/mode, từ chối
  pool root, giữ mode ≤0640; switch site/worker assert có thay đổi
  thật; consumer scan gồm cả conf.d + upstream; panel markers mở
  rộng; build env allowlist, `SUDO_USER` uid<1000 fallback `nobody`,
  cap download, GPG homedir cô lập, marker ghi vào stage trước rename.

## Bằng chứng kiểm thử

- `python3 -m unittest discover -s tests` — 36 tests OK (21 V1 +
  15 security: malicious manifest path/copy/checksum/root/unit/apt,
  backup-id traversal, symlinked backup dir, failure injection nginx
  giữ dữ liệu cũ, dry-run invariance, stage symlink/hardlink/setuid/
  FIFO, APT scope + simulation ngoài tập, disk fail-closed, input
  traversal, planted marker).
- `bash tests/integration-sandbox.sh` — PASS: dry-run invariance qua
  CLI thật, backup/rollback round-trip, malicious manifest reject
  zero-mutation, backup-id traversal reject. Sandbox root dùng một
  lần trên Ubuntu 24.04.5, không chạm host service/package/config.

## Phát hiện mới đã sửa (SEC-009..014)

- Consumer detection: pool socket tên tùy chỉnh (`/run/php/pool-a.sock`)
  nay map theo version của pool config, không chỉ theo tên socket.
- `extensions()` trước dùng `php -n -m` nên shared extension vừa
  enable (PECL) không bao giờ thấy, enable luôn fail + rollback ini;
  nay quét đúng conf.d của bản managed/APT với env ghim cố định.
- Alternatives target `/usr/bin/php.default` (Ubuntu) bị validate từ
  chối và switch_cli coi là binary chưa verified; nay chỉ chấp nhận
  khi dpkg-owned và resolve đúng binary APT đã verified.
- Backup manifest nay được lưu **trước** mutation ở mọi thao tác
  (install/setup-fpm/tune/switch-cli/site/worker/create-site/
  extension/PECL/retire), không chỉ sau khi xong — kill giữa chừng
  vẫn còn manifest để rollback.
- PECL `package.xml` nằm ở gốc tarball, không trong thư mục source.

## Bằng chứng kiểm thử (SEC-009..014)

- `python3 -m unittest discover -s tests` — 48 tests OK (36 cũ +
  12 mới: metadata tree UID/GID/mode/mtime/xattr round-trip, failure
  injection after_stage/after_swap, journal kill recovery, manifest
  tamper/host/operation/resource/duplicate, legacy opt-in, space
  aggregation cùng device, partial-write copy, PECL package.xml
  MD5/name, sudo artifact install verified).
- Integration host thật Ubuntu 24.04.5 cô lập
  (`tests/integration-security.sh`, `PHP_MANAGER_INTEGRATION=1`):
  **11/11 PASS**. Baseline APT PHP 8.3.6 với 3 pool pool-a
  (999:993)/pool-b (997:992)/www-data (33:33) + 3 site; build thật
  PHP 8.6.1 từ php.net (build tree tự chuyển khỏi /var/tmp tmpfs
  2 GiB sang /var/lib/php-manager-build theo SEC-013); migrate pool
  giữ user, 3 site sang PHP mới đúng UID/GID từng pool; metadata
  rollback khôi phục owner pool-a:pool-b, mode 640/750, ACL
  www-data:r--, mtime; failure injection tự phục hồi; dry-run
  invariance trên cây thật; PECL apcu 5.2.0 pin SHA-256 cài + load,
  pin sai bị từ chối; health PASS.
- Journal recovery trên host thật: một rollback lỗi để lại journal,
  `recover` khôi phục pre-rollback state và xóa journal.
- Worker systemd thật: switch 8.3.6 → 8.6.1, version file và
  `is-active` đúng; retire keep báo đúng consumer còn lại.
- PECL igbinary: stable.txt hiện trỏ 3.2.17RC1 và 3.2.16 đều không
  tương thích header PHP 8.6.1 (`php_smart_string.h`/`zval_dtor`);
  tool báo lỗi, không cài artifact hỏng. Đây là giới hạn upstream.

## Phát hiện mới đã sửa (SEC-015..018)

- Metapackage `php-cli`/`php-fpm`/... của Ubuntu khiến retire APT
  không chạy được (simulation gỡ ngoài tập branch); nay chúng thuộc
  scope chính xác khi version gắn branch và Depends vào package
  branch, được backup/cache `.deb`/rollback như package branch.
  `php-common` branch-independent vẫn ngoài scope.
- Tên `.deb` cache chứa epoch encode `%3a` bị validator artifact từ
  chối; regex đã cho phép `%` (vẫn cấm slash/`..`).
- Ubuntu không có unit `php<branch>-fpm.socket`; retire nay bỏ qua
  unit not-found thay vì fail, vẫn verify inactive.
- Work parent `/var/lib/php-manager-build` mới tạo dưới umask 027
  thành 0750 và bị chính check group-writable từ chối; nay normalize
  0711 trước verify (vẫn từ chối symlink/non-root-owned).
- Socket FPM không khai `listen.owner/group` mặc định theo pool
  user/group, không phải luôn www-data.
- Backup ID trùng khi hai backup cùng giây/cùng process: thêm hậu tố
  ngẫu nhiên, giữ nguyên format.
- `libapache2-mod-php<branch>` trong manifest apt bị validator cũ từ
  chối khi rollback chính backup do tool tạo; đã sửa.

## Bằng chứng kiểm thử (SEC-015..018, nghiệm thu SEC-001..018)

- `python3 -m unittest discover -s tests` — **69 tests OK** (48 cũ +
  21 mới: non-root refusal mọi đường mutation, không còn `cp -a`/
  `chown -R`, journal tamper từng field/legacy/dangling symlink,
  cleanup chỉ exact derived artifact, committed rollback/APT journal,
  exact service-state verify, FPM socket owner/mode + pool defaults,
  apt_state validation/libapache/duplicate/epoch artifact,
  metapackage scope, reconcile absent/outside-scope/mark-hold,
  partial APT failure).
- `bash tests/integration-sandbox.sh` — PASS.
- Host thật Ubuntu 24.04.5 cô lập dựng lại từ đầu trong vòng này:
  Nginx 1.24 + APT PHP 8.3.6 (kèm metapackage `php-*`), 3 pool
  pool-a 999:993/pool-b 997:992/www-data + 3 site, worker systemd;
  build thật PHP 8.6.1 từ php.net bằng chính tool (secure copy
  prefix, tune, FPM ready).
- Regression `tests/integration-security.sh` trên cây code mới:
  **11/11 PASS** (consumer custom socket, pool migration giữ UID/GID,
  metadata/ACL rollback, failure injection, dry-run invariance,
  PECL apcu pin SHA-256 + pin sai bị từ chối, health).
- `tests/integration-security2.sh`: **11/11 PASS** — baseline
  multi-pool/socket/health; non-root mutation bị từ chối, sudo-mode
  (euid 0 + `SUDO_USER`, build user = SUDO_USER) mutation verified;
  dry-run invariance gồm package state + journal absence; malicious
  unsigned journal bị từ chối, sentinel nguyên vẹn; Nginx fail trong
  rollback + auto-recovery giữ journal, `recover` verify rồi mới xóa;
  SIGKILL giữa rollback (sau swap) journaled, recover khôi phục
  pre-state; SIGKILL trong APT transaction recover đúng exact
  package state; bogus exact version bị từ chối, state không đổi;
  retire APT PHP 8.3.6 dưới journal (23 package gồm metapackage,
  `.deb` cache) site vẫn chạy PHP mới; rollback khôi phục **exact
  APT state 23 package** (version/arch/state/mark/hold/conffiles)
  + old FPM runtime; restart persistence: unit enabled, 3 pool site,
  worker, health, không journal tồn đọng.

## NOT_RUN / giới hạn còn lại

- Reboot thật: NOT_RUN. Chỉ chứng minh enabled-unit + restart
  service persistence trên host cô lập.
- Binary `sudo` nâng quyền thật: NOT_RUN trong container này
  (NoNewPrivileges khiến sudo tự từ chối, đã kiểm chứng). Đường
  euid-0 + `SUDO_USER` mà sudo tạo ra đã test end-to-end; sudo
  install/PECL/rollback/recover riêng lẻ chưa chạy qua binary sudo.
- SIGKILL ngẫu nhiên theo thời gian, kill giữa dpkg configure,
  kill giữa staging/recovery: NOT_RUN. Đã test SIGKILL xác định
  sau swap rollback và sau APT install trong transaction journaled.
- Package failure thật dạng maintainer-script fail/dependency
  conflict/version bị rút khỏi archive: NOT_RUN (đã test bogus
  version simulation-refusal + SIGKILL + exact rollback từ `.deb`
  cache). Recovery ngoài retire vẫn có thể phụ thuộc archive cho
  exact pin; conffile content ngoài cây config đã snapshot và
  side-effect maintainer script ngoài scope không chứng minh exact;
  `apt-get update` không rollback được.
- PECL không pin SHA-256: trust anchor là TLS pecl.php.net + size
  metadata + package.xml MD5 (PECL REST không công bố tarball hash);
  muốn mạnh hơn phải pin `--sha256`.
- GPG verify vẫn tùy chọn theo keyring người dùng cung cấp (như V1).
- Managed hosting thật, production, nhánh/OS/web server khác, full
  `make test`, benchmark: NOT_RUN như V1.

## SEC-019..025 + Low Resource (baseline 59d07d1c)

Ưu tiên: an toàn máy chủ > ổn định dịch vụ > cập nhật PHP > tốc độ.
Không tuyên bố production-ready; xem PASS/BLOCKED/NOT_RUN bên dưới.

- SEC-019 PASS: chỉ thực thi binary đã xác minh. Managed: tree
  root-owned không group/other-writable (prefix/bin/sbin/etc/conf.d/
  pool.d), marker ghi SHA-256 bin/php, sbin/php-fpm, bin/phpize,
  bin/php-config và verify mỗi lần inventory; bản cài cũ được đóng
  dấu hash ở setup-fpm sau khi qua cổng ownership. APT: regular
  file root-owned, package đúng php<branch>-cli, version đúng
  branch. default_cli không còn exec alternatives target lạ
  (unverified=True, version=None); prefix match theo path component.
- SEC-020 PASS: parity map socket -> pool config -> source version,
  gồm custom pool socket; socket không rõ nguồn fail-closed trừ
  --allow-missing-extensions tường minh.
- SEC-021 PASS: switch-site mặc định giữ pool name/user/group của
  site, migrate pool đích cùng identity, verify socket đích;
  socket_path pool-aware cho cả APT; bulk switch từng site một,
  verify từng site, dừng + báo site đã chuyển khi lỗi, trùng
  server_name bị từ chối bulk.
- SEC-022 PASS: install dry-run return trước mọi mkdir/chmod;
  interactive không ghi config khi dry-run; recover dry-run chỉ in
  kế hoạch; lưới _is_mutating_command mở rộng (apt-mark, dpkg,
  apt-get download, tar -x, make, runuser...); dry-run switch-sites
  in kế hoạch. Dry-run vẫn chạy lệnh đọc + binary đã verified.
- SEC-023 PASS: journal cho toàn bộ install (prepared/building/
  staged/swapped/configuring/committed, work/tmp tên theo
  transaction ID, cleanup derived-only) và mọi lệnh mutation qua
  journaled_mutation (setup-fpm/switch-*/create-site/extension/
  pecl/tune/retire-disable). SIGHUP/SIGTERM khôi phục pre-state;
  SIGKILL để journal, recover khôi phục exact pre-state (test
  SIGKILL thật trong sandbox subprocess).
- SEC-024 PASS: bỏ hẳn sudoers test (không cần nữa), trap cleanup
  user/tmp, từ chối nếu sec-sudo đã tồn tại, bản copy test ở
  mktemp, marker disposable-host bắt buộc cho mọi real-host
  script, assert cuối không tồn dư user/sudoers/tmp.
- SEC-025 PASS: PECL stable redirect pin host; PECL không pin
  cảnh báo + ghi SHA-256 đã tải vào log; APT
  AllowInsecureRepositories=false, Verify-Peer/Host=true, audit
  sources/hooks ngoài Ubuntu chính thức và cảnh báo; env subprocess
  allowlist (LD_PRELOAD/LD_AUDIT/PHPRC... không lọt); discovery
  fallback cache đã validate khi mạng lỗi, SHA vẫn verify khi tải.
  Không thêm repo bên thứ ba, không remote script, không gửi dữ
  liệu máy chủ ra ngoài. Build script chạy unprivileged, không
  sandbox mạng (ghi rõ giới hạn).

### Low Resource (mặc định)

Build PHP/PECL mặc định 1 job, nice 10 + ionice idle, process group
riêng, giám sát liên tục RSS cây tiến trình/MemAvailable/PSI/disk/
inode/work-dir quota: áp lực thì SIGSTOP pause, vượt hard limit
thì TERM group -> grace -> KILL group. Detect affinity + cgroup
CPU quota, MemAvailable, swap, cgroup memory limit/current, load,
disk bytes+inodes. --jobs tường minh bị cap theo budget và báo rõ.
RAM sau reserve dịch vụ 256-384 MiB không đủ compiler peak ước
lượng (PHP 640 MiB, PECL 512 MiB) thì từ chối build + đề xuất
package APT đáng tin cậy; không tạo swap, không đổi kernel, không
dừng website/database. Cap download/extract/log/temp/capture.
Backup không tự xóa; prune-backups tường minh giữ newest N +
journal-referenced. FPM/OPcache theo ngân sách RAM tổng hợp mọi
version/pool, không sàn worker cố định (máy nhỏ: 1 child ondemand,
OPcache nhỏ). Full PHP test suite chỉ khi --run-tests tường minh.

### Bằng chứng vòng này

- Unit: 88/88 PASS (69 cũ + 19 SEC-019..025/low-resource/SIGKILL).
- Sandbox integration: PASS.
- integration-security.sh: 11/11 PASS (regression SEC-009..014,
  PECL pinned chạy 1 job dưới budget).
- integration-security2.sh: 12/12 PASS (SEC-015..018 + SEC-024
  residue assert; sec-sudo/sudoers không tồn tại sau chạy).
- integration-low-resource.sh: 5/5 PASS (systemd-run scope thật
  MemoryMax 256M/512M/1G + CPUQuota 100%: build bị từ chối an
  toàn; run_limited abort process group vượt hard RSS; website
  vẫn phục vụ).
- Lỗi thật tìm thấy khi regression và đã sửa: pool.d mode 2770
  khiến managed install bị coi unverified; journal lồng nhau chặn
  chính transaction; non-root dry-run crash khi đọc cgroup/pool
  conf không có quyền.

### BLOCKED / NOT_RUN vòng này

- BLOCKED: build PHP thật trong scope 2vCPU/2GiB và 4vCPU/4GiB,
  đo peak RAM/CPU/IO/thời gian build và latency website khi build:
  host cô lập đang bị việc khác chiếm RAM (MemAvailable ~0.8 GiB
  trên 8 GiB), budget từ chối đúng thiết kế; không cố build bằng
  mọi giá. Gate matrix 256/512/1024/2048/4096 MiB đã phủ bằng
  unit + scope thật cho phía từ chối.
- NOT_RUN: reboot thật, sudo binary thật, SIGKILL ngẫu nhiên/giữa
  dpkg configure, maintainer-script failure thật, đầy đĩa/inode
  thật giữa build (quota monitor đã test bằng RSS hog + unit),
  mất SSH thật (SIGHUP handler + journal đã có, test SIGKILL),
  website+database tải nặng đồng thời, nhiều PHP version song
  song dưới cgroup thấp, production/managed hosting thật.
- Chưa đủ bằng chứng để tuyên bố production-ready.

## Vòng SEC-026..029 (baseline f70124a7, 2026-12-22)

Kiểm toán độc lập trên f70124a7 đúng ở cả 4 mã, và phát hiện thêm
một lỗi bằng chứng vòng trước: `detect_resources` đọc cgroup ở
hierarchy root nên scope MemoryMax không hề được nhìn thấy; ma
trận scope vòng trước từ chối vì MemAvailable host thấp, không
phải vì cgroup. Đã sửa và ghi nhận thẳng ở đây.

- SEC-026 PASS (code) / BLOCKED (enforcement trên host này):
  build chạy trong systemd scope `php-manager-build-<tx12>.scope`
  với MemoryMax sized theo peak×jobs (không phải toàn bộ RAM
  trống), MemoryHigh 80%, MemorySwapMax=0, CPUQuota=jobs×100%,
  CPUWeight=10, TasksMax, IOWeight=10, IO bandwidth cap khi
  resolve được block device, RuntimeMaxSec, KillMode=
  control-group. Polling giữ làm lớp bổ sung. Enforcement được
  verify qua cgroup.controllers: host cô lập này không delegate
  controller (memory/cpu/pids thiếu) nên property set trên unit
  KHÔNG được kernel enforce (đã chứng minh hog 300 MiB sống
  trong scope 64M) -> build bị TỪ CHỐI trừ khi operator truyền
  `--allow-unconfined-build` tường minh. Abort: systemctl stop
  scope (cgroup kill tới cả con setsid) + killpg. Manager bị
  SIGKILL: supervisor trong scope poll pid+starttime (kể cả
  zombie) và giết cây build; recover stop unit derive từ
  transaction ID trước khi khôi phục. Test thật: SIGKILL manager
  giữa build giả lập, không còn tiến trình con.
- SEC-027 PASS: gate ngân sách FPM thật, không còn sàn cấp
  tượng trưng (remaining không đủ -> 0 worker, từ chối). Đếm
  mọi version/pool cũ+mới+migration copy, OPcache theo cấu hình
  thật từng master, pool unreadable/thiếu max_children fail-
  closed. Gate kép: trần tổng total/2 + MemAvailable sau reserve
  dịch vụ. setup-fpm/migration/tune tăng worker/OPcache vượt
  ngân sách bị từ chối trước khi ghi file; tune không bao giờ tự
  giảm OPcache đang chạy (giữ giá trị cấu hình, in rõ).
- SEC-028 PASS: APT bên thứ ba/hook CHẶN, không cảnh báo.
  Findings gồm source non-Ubuntu, scheme file/ftp, trusted=yes,
  signed-by ngoài keyring Ubuntu, hook Pre/Post-Invoke/
  Pre-Install-Pkgs (trừ debconf mặc định), DPkg::Tools, Dir::Bin,
  AllowUnauthenticated, proxy, file không đọc được, cả
  /etc/apt/apt.conf. Xác nhận bằng token
  `TRUST-APT-<digest12>` ràng buộc đúng tập findings + nội dung
  file (thêm repo mới là token cũ hết hiệu lực), qua
  `--confirm-third-party-apt` hoặc gõ interactively; dry-run in
  token sẽ cần. Digest ghi vào journal: recover tự xác nhận chỉ
  khi tập findings không đổi. Host này có sẵn cli.github.com,
  deb.nodesource.com + 2 hook: retire bị chặn thật, có token thì
  qua, rollback exact state giữ nguyên.
- SEC-029 PASS: PECL bắt buộc `name:version` + `--sha256` pin
  out-of-band, validate trước network/mutation, không còn
  stable.txt, không escape hatch unpinned. Mọi bước build
  PHP/PECL (extract/configure/--help/make/test/stage) chạy cô
  lập: unshare mount+net+pid, allowlist rootfs pivot_root
  (ro /usr + prefix managed, rw work dir, /etc tối thiểu, dev/
  proc/tmp mới), drop build uid, no_new_privs. Không network
  (kể cả localhost), không /home, /var/www, /etc/nginx, backup.
  Fail-closed khi không unshare được. PECL apcu 5.2.0 pin cứng
  trong test build thật dưới isolation PASS.

### Bằng chứng vòng này

- Unit: 100/100 PASS (88 cũ + 12 SEC-026..029; 1 test cũ đổi kỳ
  vọng sàn worker 1 -> 0 theo SEC-027).
- Sandbox integration: PASS.
- integration-security.sh: 12/12 PASS (thêm SEC-029 unpinned
  rejected; PECL pinned build dưới isolation).
- integration-security2.sh: 13/13 PASS (thêm SEC-028 block thật
  trên host có repo bên thứ ba; retire+rollback exact 23 package
  với token xác nhận).
- integration-low-resource.sh: 8/8 PASS (scope 256M/512M từ chối
  build; scope 1G/2G/4G được detect đúng limit+CPU; monitor
  abort hog; isolation sentinel không thấy nginx/home, net
  unreachable, uid nobody; SIGKILL manager không orphan; website
  latency ~1ms, 200 sau test).

### BLOCKED / NOT_RUN vòng này

- BLOCKED: kernel cgroup enforcement trên host cô lập này
  (controller không delegate) và build PHP thật 2GiB/4GiB + đo
  peak/latency khi build: MemAvailable host dao động
  ~0.4-1.3 GiB do việc khác đang chạy, không đủ an toàn để build
  thật mà không ảnh hưởng việc đó; budget/scope detection đã
  chứng minh, build không bị ép. Cần host/VM 2GiB và 4GiB có
  cgroup v2 delegate đầy đủ để đóng.
- NOT_RUN: database tải nặng đồng thời (host không có DB
  service, chỉ sqlite3), reboot thật, sudo binary thật, SIGKILL
  ngẫu nhiên/giữa dpkg configure, maintainer-script failure
  thật, đầy đĩa/inode thật, mất SSH thật, production/managed
  hosting thật.
- Chưa đủ bằng chứng để tuyên bố production-ready.

## Vòng nghiệm thu thực tế (baseline ce297670, 2026-12-22)

Không mở rộng tính năng; chỉ sửa lỗi cụ thể phát hiện khi nghiệm
thu, còn lại giữ BLOCKED + bàn giao bộ lệnh cho Codex
(`docs/acceptance-runbook-2026-12-22.md`,
`tests/acceptance-real-host.sh`). Không dùng
`--allow-unconfined-build` để lách nghiệm thu, không production.

### Lỗi cụ thể đã sửa

- SEC-026 (xác minh scope): trước đây chỉ kiểm tra controller ở
  hierarchy root. Nay build process tự xác minh từ bên trong
  chính scope của nó trước khi exec lệnh build: đọc
  `/proc/self/cgroup`, kiểm tra `memory.max`, `memory.high`,
  `memory.swap.max=0`, `cpu.max` đúng quota, `pids.max` và
  `io.max` rbps/wbps đúng thiết bị/giới hạn; tên cgroup phải
  đúng unit build. Bất kỳ giá trị thiếu/sai/không đọc được đều
  từ chối, lệnh build không được chạy. Trên host cô lập này
  (controller không delegate, scope bị cgroup namespace che)
  verifier từ chối thật với exit 3, lệnh đích không chạy, và
  `run_limited` không có flag vẫn từ chối build.
- SEC-029 (pivot_root theo kiến trúc): bootstrap hardcode
  syscall 155 (chỉ x86_64) — trên arm64 build isolation sẽ fail
  (hoặc tệ hơn nếu số syscall trùng lệnh khác). Nay map theo
  `platform.machine()`: x86_64=155, aarch64/arm64=41,
  armv7l/armv6l=218, i386/i686=217, riscv64=41, ppc64le/ppc64=
  203, s390x=217, loongarch64=41; kiến trúc lạ bị từ chối rõ
  ràng trước khi build, không build không cô lập.
- SEC-027 (ngân sách FPM theo RAM thật): ngân sách cũ tính cố
  định 64 MiB/worker. Đo thật trên host cô lập: worker idle
  ~15-17 MiB RSS, cấp phát PHP 50 MiB (peak
  `memory_get_peak_usage` 52,436,992) đẩy RSS lên 66,928 KiB,
  tức RSS ≈ RAM dùng + ~15 MiB; với `memory_limit` mặc định
  128M một worker hợp lệ tới ~144 MiB, ngân sách cũ đếm thiếu
  hơn 2 lần. Nay mỗi pool tính theo `memory_limit` cấu hình
  thật (php_admin_value/php_value của pool, else php.ini +
  conf.d của version, else mặc định PHP 128M) + 16 MiB
  overhead, sàn 64 MiB; `memory_limit=-1` (không giới hạn) làm
  pool thành unknown và gate fail-closed. Worker thêm/migrate
  tính theo pool lớn nhất hiện hữu. Đồng thời sửa
  `new_pool_max_children` trừ phần OPcache của master mới,
  trước đây setup-fpm tự cấp số worker rồi tự gate từ chối trên
  máy nhỏ. Hệ quả thật trên host này: 30 worker cấu hình sẵn
  đếm committed 4,832 MiB (trước ~2 GiB), `new_pool_max=0`,
  không cấp thêm; cấu hình đang chạy không bị tự giảm.

### Bằng chứng vòng này

- Unit: 109/109 PASS (100 cũ + 9 mới: scope verify đúng/sai/
  thiếu/sai unit, pivot_root map + arch lạ từ chối, FPM
  memory_limit 256M, unlimited fail-closed, parse size,
  new-pool chừa OPcache).
- Sandbox integration: PASS.
- Probe thật trên host cô lập: `acceptance-real-host.sh probe`
  exit 2 BLOCKED đúng (MemTotal 7,997 MiB không phải VM
  2/4 GiB, controllers rỗng, in-scope verification từ chối);
  script không stress host khi chưa chứng minh enforcement.
- FPM load đo thật: 1 request cấp phát 48 MiB trên site sec-a
  (PHP 8.6.1 pool-a), RSS worker 16,948 -> 66,928 KiB, peak
  PHP 50 MiB; file probe đã xoá sau đo.
- integration-security.sh / integration-low-resource.sh:
  NOT_RUN vòng này vì chúng dùng `--allow-unconfined-build` cho
  phần build trên host không delegate; bằng chứng vòng trước
  giữ nguyên, không dùng làm nghiệm thu vòng này.

### BLOCKED / NOT_RUN vòng này

- BLOCKED: build PHP thật trên VM 2 GiB và 4 GiB có cgroup
  enforcement thật + đo peak CPU/RAM/IO/disk/thời gian và ảnh
  hưởng website/database; kernel enforcement của
  MemoryMax/TasksMax/CPUQuota/IO; reboot thật; pivot_root trên
  arm64/kiến trúc khác x86_64 (mới có unit map, chưa chạy máy
  thật). Bàn giao: `docs/acceptance-runbook-2026-12-22.md` +
  `tests/acceptance-real-host.sh` (probe/build/load/shortage/
  recovery/reboot-prepare/reboot-verify, exit 2 = BLOCKED).
- NOT_RUN: database tải nặng đồng thời với build, sudo binary
  thật, SIGKILL ngẫu nhiên/giữa dpkg configure,
  maintainer-script failure thật, đầy đĩa/inode thật, mất SSH
  thật, production/managed hosting thật.
- Chưa đủ bằng chứng để tuyên bố production-ready.

## SEC-030..034 (kiểm toán HEAD e6021e5b, 2026-12-22)

- SEC-030 (production blocker, ĐÃ XẢY RA trên host này): hàm
  `dirs()` trong ISOLATION_BOOTSTRAP chmod 0755 mọi thư mục cha
  kể cả đã tồn tại; rootfs nằm dưới /tmp nên /tmp host bị đổi
  1777 -> 0755 thật (phát hiện khi bắt đầu vòng này, đã khôi
  phục 1777 ngay). Mount namespace không cô lập inode
  permissions. Sửa: bootstrap không bao giờ tạo/chmod rootfs
  hay thư mục cha; `dirs()` chỉ tạo bên trong rootfs (tmpfs),
  chỉ chmod thư mục do chính nó tạo, thư mục đã tồn tại được
  kiểm tra (dir, không symlink) và giữ nguyên.
- SEC-031: rootfs do manager tạo nguyên tử bằng mkdtemp dưới
  /run (root-owned, 0700, O_EXCL), bootstrap xác minh lstat
  (dir, uid 0, đúng 0700) trước khi mount; spec path phải
  tuyệt đối, không `..`; placeholder file tạo O_EXCL|O_NOFOLLOW;
  symlink bin/lib/ptmx tạo mới hoàn toàn, tồn tại sẵn là fail;
  cleanup chỉ rmdir đúng thư mục riêng rỗng của mình, symlink/
  thư mục lạ được giữ nguyên và cảnh báo.
- SEC-032: PECL trước đây dùng urlopen mặc định, redirect ra
  ngoài allowlist bị follow rồi mới kiểm tra geturl (request
  tới đích lạ/nội bộ đã xảy ra). Nay metadata + tarball dùng
  opener với `_AllowlistRedirect` chặn trong redirect_request,
  trước HTTP request tiếp theo; chỉ `https://pecl.php.net/`.
  php.net discovery/download dùng cùng cơ chế.
- SEC-033: kiểm tra kết quả umount2 /.old (kèm xác minh old
  root biến mất), prctl NO_NEW_PRIVS (kèm PR_GET_NO_NEW_PRIVS
  == 1), uid/gid/groups sau drop; mount/setuid/setgid/chdir
  vốn đã raise. Thất bại bất kỳ bước nào đều không exec lệnh
  build.
- SEC-034: bind RO đệ quy thật: MS_BIND|MS_REC sao chép
  submount nhưng remount chỉ áp cho mount trên cùng. Nay
  remount từng submount dưới đích rồi xác minh qua
  /proc/self/mountinfo mọi mount đều `ro`, thiếu/sai là fail.
  Device node /dev/null... giữ writable (bind đơn lẻ, không
  phải cây filesystem) để `>/dev/null` hoạt động. Kiểm chứng
  thật với submount tmpfs lồng trong ro source: mountinfo cả
  hai đều `ro,nosuid,nodev`, ghi bị từ chối.
- Rà chmod/chown/mkdir/unlink/rmtree/mount toàn source: các
  chmod thư mục quản lý (state/backup/apt cache/pool dir/run
  dir/work parent) chuyển sang fd O_NOFOLLOW
  (`chmod_dir_no_follow`), pool/apt dir từ chối symlink rõ
  ràng; còn lại thuộc lớp an toàn đã kiểm: chmod chỉ trên
  file/thư mục vừa tạo O_EXCL/mkdtemp/tx-derived, docroot chỉ
  chmod khi tự tạo, secure_copy chmod target vừa mkdir/O_EXCL
  trong cây đích, chown fd-relative/no-follow, rmtree chỉ trên
  path allowlist/tx-derived và symlink bị unlink không follow.

### Bằng chứng vòng này

- Unit: 114/114 PASS (109 cũ + 5 SEC-030..034: bootstrap không
  chmod existing, prctl/umount/RO checks, rootfs create/remove
  + symlink không bị adopt/xoá, chmod-no-follow từ chối
  symlink giữ nguyên mode đích, PECL redirect evil/http/
  subdomain giả/127.0.0.1 bị chặn trước request).
- Sandbox integration: PASS.
- `tests/integration-isolation-invariance.sh` trên host cô lập:
  PASS cả 6 phase — success, failure, abort (SIGTERM qua
  supervisor), recovery-cleanup (SIGKILL wrapper + cleanup
  rootfs), symlink-rootfs bị từ chối, recover không journal —
  mode/uid/gid của /, /tmp (1777), /var/tmp, /run, /usr, /etc,
  /opt, /var, /var/www, work parent và work dir bất biến trước/
  sau từng phase; không tồn dư rootfs.
- NOT_RUN: build PHP/PECL thật trọn vẹn sau thay đổi bootstrap
  trên VM cgroup-enforced (vẫn BLOCKED như vòng nghiệm thu),
  arm64, production. Chưa tuyên bố production-ready.

## Production gate items 1-10 (2026-12-22, baseline 4c6edb9b)

Independent audit reproduced defects in all ten areas; fixes:

1. Consumer detection: Nginx config is now walked from
   nginx.conf following include (nested/glob/relative/snippet),
   upstream blocks resolve across files, `set $var` resolves,
   unresolvable fastcgi_pass/include is an `unknown:` consumer
   that blocks disable/remove. systemd drop-ins, supervisor
   [include] + .ini, cron.hourly/daily/weekly/monthly,
   anacrontab, bare `phpX.Y`/`php-fpmX.Y`/socket refs are seen.
   Previously a snippet consumer let retire disable PHP 8.3
   while a site still pointed at its socket (reproduced).
2. Rollback isolation: pre-state snapshot is scoped per
   operation; unchanged trees are not swapped and their
   services are not restarted; nginx is reloaded, never
   hard-restarted, by rollback; supervisor update/restart only
   when its config changed; runtime verification is verify-only
   (nginx -t, no reload).
3. Rollback CLI: exact verified alternatives restore no longer
   applies the upgrade extension-parity gate.
4. Journal: interactive menu mutations are journaled like CLI;
   managed retire-remove and already-installed setup-fpm are
   journaled; pre-state covers managed /opt/php-*/etc, crontab,
   spool crontabs, worker service + supervisor program state;
   nested restore cannot overwrite/clear the outer journal;
   committed mutation/install journal recovery cleans up only
   (no wedge verifying against pre-state); recovery failure is
   reported, not swallowed.
5. Cgroup: headroom = min over the chain of (limit_i -
   current_i), memory.high included, finite limit with unknown
   usage fails closed. Fixture previously overstated available
   RAM by 800 MiB.
6. FPM budget: all pools per file, include= followed,
   php_admin_value precedence, indented/quoted values, OPcache
   from php.ini then conf.d last-wins plus interned strings,
   indented memory_limit; unparseable = unknown/fail-closed.
   Fixture previously counted 1,072 MiB of >12 GiB committed.
7. APT: Deb822 parsed per stanza (Signed-By/Trusted/
   Allow-Insecure case-insensitive, Enabled:no per stanza),
   weakening options (check-valid-until/allow-weak/...),
   default trusted keyrings audited, apt.conf Dir::Etc::/
   Verify-Peer/CaInfo/Check-Valid-Until/DPkg::Options flagged;
   security options also pin downgrade + check-valid-until.
   The tool never disables APT signature verification.
8. Resource: APT runs nice/ionice idle + Dl-Limit with space
   pre-check; downloads have total deadline + rate limit;
   PECL md5 chunked; captured subprocess output streams to
   temp files (tail only in RAM); the manager lowers its own
   CPU/IO priority for backup/checksum/copy/restore phases.
9. Cutover: extension parity uses FPM ini/scan dir, not CLI;
   switch replaces only the identified source sockets in the
   exact server_name block, refuses upstream/variable targets,
   then proves the target FPM answers a FastCGI probe on its
   socket and rescans the include chain for old/unknown
   fastcgi_pass, rolling back otherwise.
10. Test safety: acceptance `probe` (memory hog + spawn) now
    requires the disposable-host guard like every other phase.

Evidence: unit 135/135 PASS (114 prior + 21 production-gate/
review regressions; independent diff review found and fixed
nested-restore crash, snippet-location blind spot, nice/ionice
dry-run bypass, restart-all rollback, scope gaps), sandbox integration PASS, acceptance probe
refuses without guard (exit 2). NOT_RUN this round: real-host
integration suites and 2/4 GiB cgroup-enforced build (host RAM
occupied by other work, services inactive; still BLOCKED for
Codex per acceptance runbook), reboot, production. Production
GO is NOT claimed until the disposable-VM acceptance passes.

## Live-server re-audit round (2026-12-22, later)

Four adversarial audits (first-contact/read-only, mutation
gates, install/cutover sequence, retire/rollback/resources)
plus an independent diff review, ahead of a possible test on a
real web server. Confirmed defects fixed with regressions
(tests/test_live_server_audit.py):

- Read-only first contact: discover/plan no longer create
  state/backup dirs; non-root inventory no longer crashes on
  the cron spool; garbage composer/marker/manifest/lang config
  no longer crash; health ok computed from every check and
  APT FPM runtime checked; --root // and /tmp/../ no longer
  masquerade as sandbox; lang write atomic/O_NOFOLLOW, skipped
  for read-only commands; backup --dry-run reports no id;
  query timeouts; prune --keep >= 1.
- Consumers: Apache (mod_php + proxy, Debian .load shapes),
  wrapper scripts (1 level), systemd user units, timer/socket/
  path, logrotate, certbot hooks, at jobs, /usr/local/bin,
  running processes (own FPM excluded), TCP localhost pools,
  $variable inside socket path fail-closed, php-cgi/libphp/
  /usr/local/bin/phpX.Y refs.
- Journal/rollback: rollback/backup refuse over a live
  journal; recover --abandon (incl. corrupt-journal token)
  keeps backups; drift list before rollback; restore space
  counted from current tree + inode accounting + 256 MiB
  reserve; nested journaled mutation refused.
- Cutover: target FPM probed BEFORE nginx edit; same-branch
  managed PHP never resolves to the APT socket/pool; duplicate
  server blocks (80+443) all switch; switch-site idempotent
  (bulk resume); bulk journals per site; create-site docroot
  allowlist /var/www|/srv, non-empty/symlink refused, journal
  scope narrowed from all of /var/www to nginx + exact docroot;
  setup-fpm idempotent (no overwrite of tuned pools, no hard
  restart when unchanged, multi-pool migration with per-pool
  sockets, clear_env/listen settings preserved, stopped-master
  budget gate); socket owner from nginx worker identity;
  KillSignal=SIGQUIT; PECL .so replacement force-reloads FPM;
  extension disable honest when loaded via other ini; tune
  counts every pool incl. include files; switch-worker maps
  php-fpm to the FPM binary and full socket path; ownership
  preserved on rewrite; confirm tokens for retire disable and
  extension disable; build RSS/pause follow descendants, CPU
  quota capped on <=2 vCPU; retire disable stops socket unit
  first.

Evidence: unit 159 PASS (1 skipped under root), sandbox
integration PASS. NOT_RUN: real-host integration, 2/4 GiB
cgroup build, reboot, production (still BLOCKED, see runbook).
Staged first-test plan: docs/live-server-test-checklist.md.
Production GO is still NOT claimed.

## Live-server re-audit round 3 (2026-12-22, later)

New angles: operator truthfulness, managed runtime for real
apps, long-term state lifecycle, sandbox-vs-real divergence +
supply chain. Confirmed defects fixed with regressions:

- Sandbox --root install/PECL refused (was real network +
  unisolated build with caller privileges); extension_dir
  must stay inside the managed prefix; network opener ignores
  proxy/SSL_CERT env (pinned system CA); privileged PATH and
  tool lookup use system dirs only; discovery cache TTL
  (7d loses supported, 30d refused, future timestamp
  untrusted); verify-url curl hardened; dry-run classifier
  fail-closed with narrow read-only allowlist.
- Runtime: per-pool session/upload-temp dirs outside
  PrivateTmp (sessions survive FPM restart), logrotate +
  0640 log files, ini-diff warning at cutover (extension
  parity is not config parity), GD AVIF + LDAP SASL flags,
  wider zend-extension list + PECL system-dep hints, install
  verifies built extensions, create-site chowns docroot to
  the pool user. Independent review caught pwd/grp missing
  imports (real-host NameError hidden by sandbox), unknown-
  pool crash, ping/status exposure (removed), extension_dir
  None crash, prune half-delete on non-directory entry.
- State: incomplete/foreign backups visible, counted and
  (when backup-shaped) prunable; prune validates all
  candidates before deleting; corrupt manifest key gives a
  clean error; state-dir mode drift repaired; lock holder
  info; logging never fails a finished operation; backup
  usage warning after mutation; read-only commands warn on
  a live journal.
- Operator: checklist defines $M (no php-manager in PATH
  after clone), guide examples fixed (DISABLE-EXT token,
  PECL name:version), global-flag order, menu/lang invalid
  input no longer silent, plan --offline, JSON error object,
  stale README/guide claims corrected, CLI/FPM shared-ini
  and PrivateTmp/NoNewPrivileges limits documented.

Evidence: unit 166 PASS (1 skipped under root), sandbox
integration PASS. NOT_RUN: real-host integration, 2/4 GiB
cgroup build, reboot, production. Production GO still NOT
claimed.

## Re-audit round 4 (fuzz, fault injection, real config shapes, argv/env/TOCTOU)

New angles: ~55k parser fuzz cases, 224 in-process + 46 SIGKILL
fault-injection cases, 18 real-world config shapes, argv/env/
TOCTOU/ReDoS. Confirmed defects fixed: health never checked APT
FPM runtime (dead code from bad nesting; false-OK on the most
common real host), retire managed blocked by its own unit/
logrotate, auto-recovery leaked `.pre-rollback-*` config copies
forever, OSError (disk full) bare traceback, deeply nested JSON
RecursionError in 6 parsers (incl. journal abandon path),
`php_refs` quadratic (42 KB = 3.5 s, user crontab could hang
root for hours), FIFO/`/dev/zero` symlink hangs/OOM in config
reads (now capped regular-file reads), `server_blocks`
quadratic + quoted-brace truncation, snippet `fastcgi_pass`
attributed to including site (switch refuses with clear
message; no permanent unknown), multi-socket site switch
refused instead of silently moving /legacy/, wrapper scripts
any extension/shebang followed (missing = unknown; ELF
binaries not followed), root directive not line-anchored,
composer.json in parent dir capped, TCP localhost/[::1]
direct switch, numeric parse bounds, root HOME/SUDO_UID/LANG/
TMPDIR env trust, fd-based write chmod/chown/verify,
create-site resolved docroot, run_limited tail read, retire
removes own logrotate. Independent diff review caught and
fixed 3 more High in the round-4 diff itself (wrapper ELF
unknown spam, `/php` substring skipping real wrappers,
missing-scope snapshot vs restore allowlist). Evidence: unit
174 PASS (1 skipped under root), sandbox PASS. NOT_RUN:
real-host integration, 2/4 GiB cgroup build (BLOCKED),
reboot, production. **Production still NO-GO.**

## Re-audit round 5 (mutation testing, concurrency/state, scaling, compat/CLI)

Mutation testing: 39 semantic mutations, 24 killed / 15 survived
(62%). Core transaction/parity/consumer/budget guards have real
regression teeth; gaps were CLI-layer confirm tokens, restore
allowlist, sandbox-install assertion strength, expected-sha256
pin, nested-journal guard, fail-closed resource/disk gates -
regression tests added for the main ones. Scaling: parse_sites
quadratic via file_map rebuilt per file (10k nginx files = 60 s)
fixed; inventory parse memoization (opt-in, cleared on writes);
bulk switch now prints site/backup estimate. Concurrency/state:
list_backups deep-JSON crash + uncapped manifest fixed, future
created_at prune ordering fixed, umask-proof state file modes,
flock errno distinction, legacy/cache messages. CLI: subcommand
help for all 20 commands, exit-code table documented, dead
locale keys removed, detailed-errors-are-English documented.
Python >=3.8 claim verified statically (exact minimum).
Remaining known limits: snapshot/validate of very large trees
is multi-pass (20k files ~43 s combined), backup accumulation
3-per-mutation with manual prune only, manifest node count
uncapped (huge trees could exceed the 16 MiB validate cap),
deep-tree RecursionError in capture, plan/upgrade CLI-level
test coverage thin, Python 3.8 not run for real. Evidence:
unit 180 PASS (1 skipped under root), sandbox PASS.
**Production still NO-GO** (disposable-VM acceptance pending).

## External review 8 claims (2026-12-23) - all confirmed, fixed

Session/upload dirs were inside the 0700 state dir (workers
could not traverse; moved to /var/lib/php-manager-runtime with
0711 parents, existing pool files migrated by setup-fpm).
Rollback derived restart units from service entries (unchanged
FPM restarted; service entries no longer derive units).
Cron spool sticky mode 1730 was rejected by backup validation
(sticky allowed on dirs only, setuid/setgid still refused).
/var/run vs /run socket spelling normalized in consumers and
pool lookup. Conditional/multiple nginx `set` for fastcgi_pass
is now unknown fail-closed instead of last-set-wins. Running
bare-php workers matched via /proc exe + php-cgi patterns.
memory_limit extraction full-token: dynamic ${VAR}/1.5G
override fails closed instead of partial-matching small.
Rollback mode/owner-only drift now counts as changed and is
restored. Evidence: unit 188 PASS (1 skipped under root),
sandbox PASS. Production still NO-GO.

## Re-audit round 6 (2026-12-23) - footprint/grammar/races/operator

Fixed: backup validated before any journaled mutation;
setgid/sticky dirs, security.capability and negative mtime
backups restore; non-UTF8 names fail closed clearly; runtime
parent symlink refused; mtime drift restored; pool header
trailing comment + case-insensitive FPM keys + $pool expansion
+ ${} listen unknown; TCP wildcard/LAN matching; nginx inline
comment grammar, all server_name directives, depth-1 root,
quoted set; APT half-configured state fail-closed; health
reports not-checked runtime instead of false OK, disabled-but-
active warning; extensions unknown vs empty; service_state
booleans exact; alternatives mode shown; unit Before=nginx;
derived restart units from changed trees; restart_fpm leaves
stopped FPM stopped; install snapshot covers logrotate/
runtime/log/run/wants; menu retire token + no unconditional
APT remove; create-site validates docroot before snapshot;
switch-site journals the real site file. Known remaining:
alternatives registry restore, include glob/chain/http-level
attribution false-unknowns, over-broad scopes reverting
concurrent edits, PECL ext_dir outside lib/, manual backup
missing-path entries. Evidence: unit 194 PASS (1 skipped),
sandbox PASS. Production still NO-GO.
