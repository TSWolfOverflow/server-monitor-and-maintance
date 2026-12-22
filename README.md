# Server Monitor and Maintenance

Bộ công cụ quản trị, giám sát, bảo mật, tối ưu và bảo trì máy chủ đa nền tảng. Không phụ thuộc duy nhất vào Ubuntu, Nginx hay PHP.

## Kiến trúc

Xem [kiến trúc modular](docs/architecture.md) và [ma trận hỗ trợ](docs/support-matrix.md). Tách adapter hệ điều hành, web server, module chức năng và profile triển khai. Chỉ chạy thao tác thay đổi trên tổ hợp đã xác minh tương thích.

## Công cụ hiện có

Ubuntu 24.04 + Nginx + PHP 8.5 (DRAFT, chưa nghiệm thu runtime):

```bash
git clone https://github.com/TSWolfOverflow/server-monitor-and-maintance.git
cd server-monitor-and-maintance
sudo bash scripts/ubuntu-nginx/php-audit.sh
```

- [Hướng dẫn PHP 8.5](docs/ubuntu-nginx/php85.md)
- [Kiểm kê PHP](scripts/ubuntu-nginx/php-audit.sh)
- [Biên dịch PHP](scripts/ubuntu-nginx/php-build.sh)

Chọn bản stable 8.5 mới nhất và SHA-256 tại https://www.php.net/downloads.php.

## An toàn

Audit chỉ đọc; không tự động tắt PHP cũ, đổi socket, xóa package. Kiểm thử staging, backup và xác minh rollback trước production. Không đưa log, .env, khóa hoặc cấu hình máy chủ thật lên repo công khai. Các nền tảng dự kiến chưa phải tính năng đã triển khai.

## PHP Lifecycle Manager preview

```bash
python3 scripts/ubuntu-nginx/php-manager.py --lang vi
```

- [Preview guide](docs/php-manager-preview.md)
- [V1 specification](docs/php-lifecycle-manager.md)
- [Agent handoff and acceptance](docs/agent-handoff.md)

The preview uses per-version configuration under /opt/php-VERSION/etc. The older PHP 8.5 guide uses a different layout; do not apply it blindly. Runtime tests and automatic migration remain incomplete.
