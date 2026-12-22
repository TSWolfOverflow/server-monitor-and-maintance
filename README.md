# Server Monitor and Maintenance

Bộ công cụ quản trị, giám sát, bảo mật, tối ưu và bảo trì máy chủ.
Hiện có **PHP Lifecycle Manager V1** cho **Ubuntu + Nginx**. Các hệ điều
hành và web server khác là kế hoạch, chưa triển khai trong V1.

## PHP Lifecycle Manager V1

Quản lý nhiều phiên bản PHP song song: cài mới, nâng cấp, CLI, FPM,
website Nginx, worker (systemd/Supervisor/cron), extensions, giữ / vô
hiệu hóa / gỡ PHP cũ, backup và rollback, hồ sơ bảo mật/hiệu năng.
Phiên bản PHP được phát hiện trực tiếp từ nguồn chính thức php.net,
không hardcode. Console hỗ trợ English và tiếng Việt không dấu.

```bash
git clone https://github.com/TSWolfOverflow/server-monitor-and-maintance.git
cd server-monitor-and-maintance
python3 scripts/ubuntu-nginx/php-manager.py --lang vi
```

Lệnh non-interactive thường dùng:

```bash
M="python3 scripts/ubuntu-nginx/php-manager.py"
$M inventory
$M discover
$M plan --branch 8.6
$M dependencies --with-nginx
$M upgrade --branch 8.6 --install-deps
$M switch-site example.com 8.6.1
$M health
```

(Phiên bản trong ví dụ chỉ minh họa; dùng `discover` để lấy bản hiện tại.)

Mỗi PHP cài tại `/opt/php-<version>` với cấu hình riêng trong
`/opt/php-<version>/etc`, FPM unit `php-src-<version>-fpm.service`,
socket `/run/php-src-<version>/fpm.sock`. Không tự động chuyển đổi
production: mọi switch đều tường minh, kiểm tra extension/consumer,
backup trước và rollback khi lỗi.

Tài liệu:

- [Hướng dẫn sử dụng / User guide](docs/php-manager.md)
- [Đặc tả V1](docs/php-lifecycle-manager.md)
- [Kiến trúc](docs/architecture.md) · [Ma trận hỗ trợ](docs/support-matrix.md)
- [Báo cáo nghiệm thu](docs/acceptance-2026-12-22.md)
- [Báo cáo security audit/hardening SEC-001..034 + live-server rounds](docs/security-audit-2026-12-22.md)
- [Agent handoff](docs/agent-handoff.md)

## Kiểm thử

```bash
python3 -m unittest discover -s tests -v
```

Integration thật trên Ubuntu cô lập: xem
`tests/integration-ubuntu.sh` và báo cáo nghiệm thu. Không chạy
integration trên production.

## An toàn

Inventory/health/discover không thay đổi cấu hình hệ thống (có thực thi PHP đã verify để liệt kê extension, chạy `nginx -t`/`php-fpm -tt`, discover có thể ghi cache). Lệnh thay đổi hệ thống phải chạy root hoặc
`sudo` toàn bộ process (build vẫn hạ xuống `SUDO_USER`); non-root tự
sudo từng lệnh bị từ chối. Không tự động tắt PHP cũ, đổi socket, purge
package hay xóa theo wildcard. Managed hosting/control panel bị phát
hiện và dừng. Kiểm thử staging, backup và xác minh rollback trước
production. Không đưa log, `.env`, khóa hoặc cấu hình máy chủ thật lên
repo công khai.

Low-resource là chế độ mặc định: build PHP/PECL một luồng, ưu tiên
CPU/IO thấp, giám sát liên tục cây tiến trình, từ chối build khi RAM
không đủ an toàn thay vì cố build. Xem `docs/php-manager.md` và
`docs/security-audit-2026-12-22.md` (SEC-019..029).
