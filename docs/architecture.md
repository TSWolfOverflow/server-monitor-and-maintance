# Kiến trúc đa nền tảng

## Quy ước

- core/: hợp đồng module, điều phối, kiểm tra điều kiện, báo cáo.
- adapters/os/<os>/: package manager, service manager, filesystem, firewall.
- adapters/web/<server>/: phát hiện vhost, kiểm tra cấu hình, reload, rollback.
- modules/<domain>/<operation>/: logic nghiệp vụ độc lập nền tảng.
- profiles/<os>/<web-server>/: tổ hợp adapter và chính sách đã kiểm thử.
- docs/: hướng dẫn theo profile và chức năng.
- tests/: unit, integration, VM smoke test.
- scripts/: entrypoint tương thích; giữ các đường dẫn cũ.

Đây là quy hoạch namespace, không phải danh sách module đã triển khai. Không tạo thư mục rỗng chỉ để mô phỏng tiến độ.

## Hợp đồng module

Mỗi module khai báo ID, phiên bản, OS/version/architecture hỗ trợ, web server, runtime, quyền cần thiết, dependency, phạm vi thay đổi, preflight, plan, apply, verify và rollback. Phát hiện nền tảng không đồng nghĩa hỗ trợ. Không nhận diện được hoặc chưa có profile tương thích thì dừng an toàn.

Audit mặc định chỉ đọc. Apply phải được yêu cầu rõ ràng, kiểm tra backup, khóa chống chạy đồng thời và ghi nhật ký đã lọc bí mật. Không tự động purge package, tắt firewall hoặc thay đổi toàn bộ vhost. Dry-run không được sửa trạng thái. Các thao tác phải có khả năng chạy lại hoặc báo rõ không idempotent.

Linux dùng Bash khi phù hợp; Windows dùng PowerShell; không ép một shell chạy trên mọi OS. Phân biệt host OS, container, reverse proxy, backend runtime và control panel. Không giả định mỗi host chỉ có một web server.

## Nghiệm thu

Mỗi profile có ma trận phiên bản, kiểm tra cú pháp, test trên VM/container phù hợp, test upgrade, lỗi giữa chừng, rollback và kiểm tra dịch vụ sau reboot. Container không thay thế VM khi kiểm thử systemd, firewall hoặc kernel. Chỉ đánh dấu VERIFIED khi có bằng chứng. Không lưu thông tin máy chủ thật, token, IP nội bộ, log hoặc backup trong Git.

## Di trú

Giữ nguyên scripts/ubuntu-nginx và docs/ubuntu-nginx hiện có. Khi có adapter thực tế, tách logic dùng chung dần, giữ wrapper tương thích và kiểm thử trước khi bỏ đường dẫn cũ.
