# Server Monitor and Maintenance

Bộ công cụ bảo trì Ubuntu + Nginx. Mục tiêu: nâng cấp PHP 8.5 từ mã nguồn chính thức, kiểm kê, bảo mật, hiệu năng và rollback.

## Bắt đầu

```bash
git clone https://github.com/TSWolfOverflow/server-monitor-and-maintance.git
cd server-monitor-and-maintance
sudo bash scripts/ubuntu-nginx/php-audit.sh
```

- [Hướng dẫn PHP 8.5 trên Ubuntu/Nginx](docs/ubuntu-nginx/php85.md)
- [Kiểm kê PHP](scripts/ubuntu-nginx/php-audit.sh)
- [Biên dịch PHP](scripts/ubuntu-nginx/php-build.sh)

Không chạy trực tiếp trên production trước khi kiểm thử staging. Không tự động tắt PHP cũ, thay socket hay xóa package. Chọn bản stable 8.5 mới nhất và SHA-256 tại https://www.php.net/downloads.php; không hardcode phiên bản chưa xác minh. Không đưa log, .env, khóa hoặc cấu hình máy chủ vào repo công khai.

Trạng thái: bộ công cụ ban đầu, chưa nghiệm thu runtime trên máy chủ đích.
