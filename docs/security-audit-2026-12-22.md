# Security audit & hardening — PHP Lifecycle Manager V1

Ngày: 2026-12-22. Phạm vi: toàn bộ thao tác privileged/root trong
`scripts/ubuntu-nginx/php-manager.py` (CLI, Nginx, FPM, worker,
extensions/PECL, security/performance tuning, inventory, discovery
cache, managed-hosting detection, APT retire, backup/rollback) và các
wrapper shell. Không mở rộng tính năng ngoài V1, không production.

Base remote `main`: `a6bbb437963ce38b164c5dc26efa49178559bee8` (SEC-001..008), tiếp nối từ `f43f00fcaf38858eaf8b039e1443db5b726826a7` (SEC-009..014).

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
| SEC-014 | Đã sửa | `write_all` xử lý partial write mọi đường ghi; copy verified fsync + checksum đích sau copy (download, backup, restore stage, PECL artifact, secure_copy_tree từng file); write_system_file verify bytes trước atomic replace, sudo path install-temp → checksum → rename → checksum; fsync thư mục sau rename/manifest/journal. |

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

## NOT_RUN / giới hạn còn lại

- Kill -9 đúng giữa swap trên host thật: journal recovery đã chứng
  minh bằng journal thật còn lại sau lỗi + unit test mô phỏng kill;
  kill ngẫu nhiên theo thời gian là NOT_RUN.
- Non-root invoker (sudo từng lệnh) cho install prefix: copy privileged
  của cây đã validate + checksum binary sau copy, không có bảo đảm
  fd-relative như root; root là đường được hỗ trợ cho SEC-006 đầy đủ.
  Sudo artifact/write path đã có unit test verified; sudo end-to-end
  trên host thật là NOT_RUN.
- PECL không pin SHA-256: trust anchor là TLS pecl.php.net + size
  metadata + package.xml MD5 (PECL REST không công bố tarball hash);
  muốn mạnh hơn phải pin `--sha256`.
- GPG verify vẫn tùy chọn theo keyring người dùng cung cấp (như V1).
- Reboot, managed hosting thật, nhánh/OS/web server khác, full
  `make test`, benchmark: NOT_RUN như V1.
