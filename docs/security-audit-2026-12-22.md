# Security audit & hardening — PHP Lifecycle Manager V1

Ngày: 2026-12-22. Phạm vi: toàn bộ thao tác privileged/root trong
`scripts/ubuntu-nginx/php-manager.py` (CLI, Nginx, FPM, worker,
extensions/PECL, security/performance tuning, inventory, discovery
cache, managed-hosting detection, APT retire, backup/rollback) và các
wrapper shell. Không mở rộng tính năng ngoài V1, không production.

Base remote `main`: `a6bbb437963ce38b164c5dc26efa49178559bee8`.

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

## Phát hiện mới đã sửa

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

## NOT_RUN / giới hạn còn lại

- Integration trên host Ubuntu cô lập có systemd+Nginx+APT PHP thật
  (`tests/integration-ubuntu.sh`) chưa chạy lại sau hardening trong
  phiên này: VM hiện tại là máy agent, không phải host disposable;
  không chạy phá hoại trên đó. Cần chạy trên VM test riêng trước khi
  tuyên bố production-ready.
- Build PHP thật + PECL thật end-to-end sau hardening: NOT_RUN trong
  phiên này (bằng chứng V1 trước hardening vẫn còn; đường code staged
  đã có unit test). Chạy lại trên VM test cùng integration trên.
- Non-root invoker (sudo từng lệnh) cho install prefix: copy privileged
  của cây đã validate, không có bảo đảm fd-relative như root; root là
  đường được hỗ trợ cho bảo đảm SEC-006 đầy đủ.
- GPG verify vẫn tùy chọn theo keyring người dùng cung cấp (như V1).
- Reboot, managed hosting thật, nhánh/OS/web server khác, full
  `make test`, benchmark: NOT_RUN như V1.
