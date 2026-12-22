# Báo cáo nghiệm thu PHP Lifecycle Manager V1 — 2026-12-22

Môi trường kiểm thử cô lập (không production): Ubuntu 24.04.5 LTS,
systemd, Nginx 1.24.0, PHP APT cũ 8.3.6, PHP mới build từ nguồn chính
thức 8.6.1 (SHA-256
`0f10e14e6ba8727db99623ec63f71db63f7057bb64553b6da5b6332673cb95dd`).
Base HEAD trước khi sửa: `adfe75cfc6ab54c236d94c90eaff1b75e1403153`.

Kết luận: **V1 usable trên Ubuntu 24.04 + Nginx theo ma trận dưới đây**,
trừ các mục NOT_RUN ghi rõ. Không tuyên bố production-ready cho mọi
môi trường; vẫn phải test staging của từng hệ thống thật.

## PASS

### Unit / fixture — 21/21

`python3 -m unittest discover -s tests` → `Ran 21 tests ... OK`.
Bao phủ: discovery schema/fail-closed, không hardcode version trong
logic, catalog EN/VI parity + placeholder + ASCII, inventory
APT/managed/unknown (binary lạ không bị thực thi), consumer scan
Nginx/systemd/Supervisor/cron, chặn cutover thiếu extension, switch
site đúng server block + rollback, từ chối upstream, switch CLI/worker,
dry-run không đổi cây thư mục, disable/remove bị chặn khi còn consumer,
sai confirmation không xóa, remove managed + rollback, mô phỏng gỡ
APT, tune profile, extension enable/disable, managed-hosting block,
lock, quét stage symlink/setuid, chuẩn hoá mode prefix, setup FPM
unit/pool/socket + migrate pool giữ user/`clear_env`/
`security.limit_extensions`.

### Discovery thật từ php.net

`discover` trả các nhánh đang hỗ trợ tại thời điểm chạy
(8.6.1, 8.5.14, 8.4.29, 8.3.38, 8.2.37; ngày phát hành 17 Dec 2026)
kèm SHA-256 từng bản. `discover --offline` dùng cache có timestamp và
ghi rõ `(cache)`, không ghi nhãn latest.

### Build + cài song song thật

- SHA-256 sai bị chặn trước khi tải/giải nén (exit 4, không tạo prefix).
- Build PHP 8.6.1 từ `php.net/distributions`, build user `nobody`,
  `-j2`, khoảng 14 phút ở lần chạy lại; cài nguyên tử vào
  `/opt/php-8.6.1`, marker `.php-manager.json`, FPM unit
  `php-src-8.6.1-fpm.service` active+enabled, socket
  `/run/php-src-8.6.1/fpm.sock` mode `0660` owner `www-data`.
- Extension parity 8.3.6 → 8.6.1: không thiếu; bản mới có thêm
  bz2/gmp/ldap/pdo_pgsql/pdo_sqlite/pgsql/soap/sqlite3/tidy và
  igbinary (PECL). OPcache bật qua FPM (kiểm bằng endpoint tạm rồi xóa),
  không có header `X-Powered-By` (`expose_php=Off`).
- Lần build đầu tune verification sai (`cgi.fix_pathinfo` không tồn tại
  ở CLI SAPI) → transaction tự rollback sạch prefix/unit, site cũ vẫn
  PHP 8.3.6. Đã sửa kiểm chứng và build lại thành công. Đây là bằng
  chứng rollback khi lỗi giữa chừng.

### Integration thật — 17/17 PASS

`tests/integration-ubuntu.sh` (OLD 8.3.6 → NEW 8.6.1) exit 0,
`ALL INTEGRATION CHECKS PASSED`: baseline 2 site PHP cũ; switch site 1
sang mới trong khi site 2 vẫn cũ; rollback site 1 về cũ; switch lại;
disable PHP cũ bị chặn khi còn consumer (CLI/cron/site/Supervisor/
systemd); switch site 2, CLI mặc định, worker systemd (file version =
8.6.1), Supervisor RUNNING, cron; health PASS; tune values;
disable PHP cũ khi hết consumer, site không ảnh hưởng, FPM cũ
`disabled`/`inactive`.

### Hạng mục thật bổ sung

- Migrate pool từ APT (`setup-fpm --pools-from 8.3.6`): giữ
  user/group/`pm=dynamic`/`pm.max_children=5`, socket chuyển sang bản
  mới, bổ sung `clear_env=yes`, `security.limit_extensions=.php`.
- Tạo site mới bằng PHP mới (`create-site`, cổng 18082): HTTP trả
  `PHP 8.6.1`.
- PECL thật: `igbinary` cài qua tarball pecl.php.net + `phpize` của
  PHP 8.6.1 (bản này không còn đóng gói `pecl`), load được;
  disable/enable thật đều đúng, site không 502 sau reload graceful.
- Backup thủ công: manifest 6 entries, 5/5 hash thư mục/file có hash
  đều khớp khi tính lại.
- Gỡ APT PHP cũ thật: mô phỏng chỉ gồm gói `php*` (23 gói), thiếu
  `--allow-apt-remove` bị chặn (exit 3), gỡ thật thành công
  (`/usr/bin/php8.3` biến mất, không purge), site/CLI 8.6.1 không ảnh
  hưởng. Rollback backup đó cài lại PHP 8.3.6, FPM cũ trở về
  `disabled`/`inactive` đúng trạng thái trước gỡ.
- Console EN/VI: menu, đổi ngôn ngữ trong Settings và lưu theo user;
  non-interactive với stdin đóng không treo.
- Health cuối: CLI/FPM config/socket/Nginx đều OK. Disk trống sau
  nghiệm thu khoảng 6.8 GiB / 7.5 GiB.

## FAIL đã sửa trong vòng này

1. Parser Nginx tính cả `fastcgi_pass` trong comment → bỏ qua comment.
2. Thiếu flag `ftp`/`iconv`, tên `Zend OPcache` chưa chuẩn hoá.
3. Gói `libfreetype6-dev` đổi tên ở Ubuntu 24.04 → alias khi kiểm tra.
4. Docroot tạo mới mode 750 làm site 403 → docroot do tool tạo là 755,
   không chmod thư mục ứng dụng có sẵn.
5. Tune verification dùng `cgi.fix_pathinfo` ở CLI → sửa kiểm chứng.
6. Prefix mode 770 do umask làm worker `www-data` không chạy được
   binary → chuẩn hoá thư mục prefix 755 khi cài.
7. Pool migrate thiếu directive bảo mật khi file gốc chỉ có comment.
8. Restart FPM cứng gây 502 thoáng qua → reload graceful + chờ socket.
9. PECL `ds` 2.0.0 không tương thích PHP 8.6 ở upstream
   (`XtOffsetOf` đã bị loại bỏ): tool báo lỗi, site không ảnh hưởng.
   Đây là giới hạn của extension đó, không phải PASS.

## NOT_RUN

- Reboot thật của máy: chỉ xác minh unit `enabled` + socket sau
  restart dịch vụ. `NOT_RUN: reboot persistence`.
- Production và managed hosting thật: chỉ fixture chặn control panel.
- GPG signature: chưa có keyring/fingerprint tin cậy đối chiếu độc lập.
  SHA-256 từ php.net đã PASS; GPG là tùy chọn `--gpg-keyring`.
- Cài mới trọn vẹn trên host trống trong một luồng duy nhất: host test
  ban đầu không có PHP/Nginx nhưng APT baseline được cài trước để test
  nâng cấp; dependencies/install/create-site đã chứng minh riêng,
  luồng fresh-host một mạch là `NOT_RUN`.
- Build các nhánh PHP khác và nhánh tương lai: chỉ discovery/fixture;
  nhánh chưa build gắn trạng thái chưa xác minh.
- Gỡ managed install trên máy thật: unit/fixture PASS + rollback PASS;
  gỡ thật chỉ làm với APT PHP để giữ bản mới cho nghiệm thu tiếp.
- `make test` toàn bộ của PHP: dùng smoke/health/parity; tùy chọn
  `--run-tests` có sẵn nhưng `NOT_RUN` trong vòng này.
- Benchmark hiệu năng trước/sau: chỉ assert cấu hình bảo thủ.
- Nhiều pool tách user riêng trên máy thật: migrate pool `www-data`
  đã PASS, multi-user pool isolation là `NOT_RUN`.
- Hệ điều hành/web server khác: ngoài phạm vi V1.
