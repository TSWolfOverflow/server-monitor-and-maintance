# Ma trận hỗ trợ

| OS | Web server | Trạng thái |
|---|---|---|
| Ubuntu 24.04 | Nginx | DRAFT — PHP audit/build và HDSD, chưa test runtime |
| Ubuntu / Debian | Apache, Caddy, OpenLiteSpeed | PLANNED |
| Debian | Nginx | PLANNED |
| Rocky / AlmaLinux / RHEL | Nginx, Apache | PLANNED |
| CentOS 7 | Nginx, Apache | LEGACY — EOL, ưu tiên migration |
| Windows Server | IIS | PLANNED |
| FreeBSD | Nginx, Apache | PLANNED |

Các tổ hợp khác chỉ thêm khi có nhu cầu và kiểm thử. PLANNED không có nghĩa chạy được. DRAFT chưa nghiệm thu. VERIFIED yêu cầu bằng chứng theo phiên bản cụ thể.

Nhóm chức năng dự kiến: inventory, monitoring, security, patching, backup/restore, performance, runtime (PHP, Node.js, Python, .NET, Java), database, TLS, firewall, incident response. Hiện chỉ có bộ PHP Ubuntu/Nginx ban đầu.
