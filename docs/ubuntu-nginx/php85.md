> **SUPERSEDED / ĐÃ THAY THẾ:** Hướng dẫn thủ công này dùng layout
> `/etc/php-custom` cũ. Dùng PHP Lifecycle Manager V1
> ([docs/php-manager.md](../php-manager.md)) với layout
> `/opt/php-<version>/etc`. Nội dung dưới đây chỉ để tham khảo lịch sử.

# PHP 8.5 — Ubuntu + Nginx

Phạm vi: Ubuntu 24.04 LTS, systemd, Nginx, PHP-FPM. Các bản Ubuntu khác cần kiểm tra dependency. Chưa chạy thử trên máy đích.

## 1. Kiểm kê và backup

Chạy `sudo bash scripts/ubuntu-nginx/php-audit.sh`. Giữ kết quả nội bộ. Kiểm tra extension, PECL, pool, user/group từng site, socket, cron, Supervisor, systemd, Composer và đường dẫn PHP tuyệt đối. Backup cấu hình và snapshot máy chủ; kiểm tra khả năng phục hồi. Không gộp pool của các website có quyền riêng biệt.

## 2. Build

Cài dependency trên Ubuntu 24.04:

```bash
sudo apt update
sudo apt install build-essential pkg-config autoconf bison re2c curl xz-utils libxml2-dev libssl-dev libcurl4-openssl-dev libonig-dev libicu-dev libzip-dev zlib1g-dev libsqlite3-dev libpng-dev libjpeg-dev libwebp-dev libfreetype6-dev libreadline-dev libsodium-dev
```

Tại https://www.php.net/downloads.php chọn stable 8.5.x mới nhất, lấy SHA-256 của tar.xz. Xác minh thêm chữ ký GPG bằng khóa release manager có fingerprint đối chiếu độc lập từ php.net nếu áp dụng. Script chỉ xác minh SHA-256, không tự xác minh GPG.

```bash
bash scripts/ubuntu-nginx/php-build.sh VERSION SHA256
```

Thay VERSION và SHA256 bằng giá trị thật. Build không chạy root; chỉ cài vào /opt bằng sudo. Đọc kết quả make test, điều tra FAIL trước khi triển khai. So sánh php -m với phiên bản cũ, bổ sung extension thiếu (Redis, Imagick, LDAP... nếu ứng dụng cần). Không sao chép .so từ PHP cũ.

## 3. Cấu hình song song

Đặt biến VERSION đúng bản vừa build. Tạo /etc/php-custom/conf.d và sao chép php.ini-production từ tarball đã xác minh thành /etc/php-custom/php.ini. Không ghi đè cấu hình đã có. Tạo /etc/php-custom/php-fpm.conf:

```ini
[global]
error_log = syslog
include = /etc/php-custom/pool.d/*.conf
```

Ví dụ pool riêng cho một site (tạo thư mục pool.d):

```ini
[example]
user = www-data
group = www-data
listen = /run/php-custom/example.sock
listen.owner = www-data
listen.group = www-data
listen.mode = 0660
pm = ondemand
pm.max_children = 5
pm.process_idle_timeout = 10s
pm.max_requests = 500
clear_env = yes
security.limit_extensions = .php
request_slowlog_timeout = 5s
slowlog = /var/log/php-custom/example-slow.log
```

Tạo /var/log/php-custom thuộc root, mode 0750. Dùng user riêng cho từng site nếu hệ thống đang cô lập. Điều chỉnh Nginx user và quyền socket. Tính tổng max_children theo RAM còn lại sau khi trừ OS, DB, cache, worker và OPcache; chia cho RSS/PSS worker đo thực tế, chừa headroom. Không mặc định 5 cho mọi site.

Tạo /etc/systemd/system/php-custom-fpm.service (thay VERSION bằng giá trị thật):

```ini
[Unit]
Description=Custom PHP FPM
After=network.target
[Service]
Type=simple
RuntimeDirectory=php-custom
ExecStart=/opt/php-VERSION/sbin/php-fpm --nodaemonize --fpm-config /etc/php-custom/php-fpm.conf
ExecReload=/bin/kill -USR2 $MAINPID
Restart=on-failure
PrivateTmp=true
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
```

Kiểm tra ảnh hưởng PrivateTmp với ứng dụng dùng chung /tmp. Kiểm tra FPM bằng binary mới với -tt --fpm-config /etc/php-custom/php-fpm.conf, rồi systemctl daemon-reload và systemctl enable --now php-custom-fpm. Giữ FPM cũ chạy.

## 4. Bảo mật và hiệu năng

Tạo /etc/php-custom/conf.d/90-production.ini:

```ini
expose_php=Off
display_errors=Off
display_startup_errors=Off
log_errors=On
allow_url_include=Off
cgi.fix_pathinfo=0
session.use_strict_mode=1
session.cookie_httponly=1
opcache.enable=1
opcache.enable_cli=0
opcache.memory_consumption=256
opcache.interned_strings_buffer=32
opcache.max_accelerated_files=100000
opcache.validate_timestamps=1
opcache.revalidate_freq=2
opcache.jit=disable
opcache.jit_buffer_size=0
realpath_cache_size=8M
realpath_cache_ttl=600
```

Bật session.cookie_secure nếu toàn bộ truy cập HTTPS; SameSite theo luồng xác thực. Kiểm tra OPcache thực sự hoạt động. Không tắt timestamp validation nếu chưa có quy trình invalidate/reload khi deploy. Đặt upload/post/memory/time limit theo từng ứng dụng. Không coi disable_functions hoặc open_basedir là sandbox. Giữ Ubuntu và thư viện hệ thống cập nhật; theo dõi php.net/security và php.net/downloads.php vì APT không vá PHP tự build.

## 5. Chuyển đổi

Backup từng vhost; thay fastcgi_pass bằng unix:/run/php-custom/example.sock cho đúng pool. Giữ các tham số FastCGI hiện hữu, kiểm tra SCRIPT_FILENAME và try_files; với Laravel document root phải là public/. Không cho thực thi PHP trong thư mục upload (location ưu tiên phù hợp cấu trúc site), không công khai phpinfo, .env, .git. Chạy nginx -t rồi systemctl reload nginx. Chuyển từng site, kiểm tra HTTP, login, upload, DB, cache, email và log.

Kiểm tra /usr/local/bin/php hiện tại trước khi thay. Nếu không có xung đột, tạo symlink /opt/php-current tới /opt/php-VERSION và /usr/local/bin/php tới /opt/php-current/bin/php. Kiểm tra PATH của root và user ứng dụng. /usr/bin/php có thể vẫn trỏ bản cũ: nếu do alternatives quản lý, đăng ký binary mới với update-alternatives --install /usr/bin/php php /opt/php-current/bin/php 100 rồi --set php /opt/php-current/bin/php. Không ghi đè file do dpkg quản lý nếu không dùng alternatives.

Sửa đường dẫn PHP tuyệt đối trong cron, systemd, Supervisor; daemon-reload, restart từng worker theo quy trình ứng dụng. Chạy composer check-platform-reqs bằng binary mới trong từng project. Kiểm tra php -v, readlink -f, socket, process và log.

## 6. Tắt bản cũ và rollback

Chỉ khi tất cả site/worker đã đạt, không còn tham chiếu socket cũ: systemctl disable --now UNIT_CU và systemctl mask UNIT_CU cho từng unit đã kiểm kê. Không dùng wildcard, không purge package. Mask không vô hiệu binary CLI; kiểm tra và chuyển mọi consumer. Không xóa phiên bản cũ trong thời gian rollback.

Nếu lỗi: unmask và enable/start unit cũ theo trạng thái trước nâng cấp, phục hồi vhost và nginx -t/reload, khôi phục alternatives/symlink, cron và worker, kiểm tra HTTP và log. Giữ backup và ghi lại từng thay đổi.

## 7. Nghiệm thu

- PHP CLI/FPM đúng bản, extension và Composer tương thích.
- Mọi website và worker chạy đúng pool, không còn tham chiếu runtime cũ.
- Không có 502/500 bất thường, OOM, queue backlog; đo latency và RAM trước/sau.
- Kiểm tra upload không thực thi PHP; log không lộ bí mật.
- Rollback đã thử trên staging; lên lịch kiểm tra bản vá định kỳ.
