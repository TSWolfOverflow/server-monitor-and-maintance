# PHP Lifecycle Manager

## Mục tiêu
CLI tương tác và non-interactive cho quản lý nhiều phiên bản PHP, ban đầu Ubuntu/Nginx. Không hardcode major/minor. Khám phá bản stable từ https://www.php.net/releases/index.php?json và kiểm tra vòng đời từ https://www.php.net/supported-versions.php; adapter nguồn phải có test schema, timeout, cache timestamp và fail closed khi không xác minh được. Không coi dữ liệu cache là mới nhất. Không tự chọn prerelease/EOL. Phiên bản tương lai chưa kiểm thử chỉ được hiển thị là UNVERIFIED.

## Menu
1. Kiểm kê CLI/FPM, packages, custom builds, pools, socket, extensions, consumers, Composer constraints.
2. Danh sách phiên bản: bản hiện tại, patch mới nhất cùng nhánh, stable các nhánh khác, support status, nguồn, ngày truy vấn. Phân biệt installed và available.
3. Cài song song (mặc định), nâng patch, chuyển nhánh, đổi mặc định CLI, chuyển từng website hoặc toàn bộ, quản lý worker.
4. Chính sách bản cũ: giữ chạy; giữ cài đặt nhưng disable service sau khi không còn consumer; gỡ bỏ có xác nhận riêng sau backup và thời gian rollback. Không xóa bằng wildcard.
5. Tối ưu PHP/FPM/OPcache theo tài nguyên và workload; giữ pool isolation; so sánh trước/sau.
6. Kiểm tra bản vá, lịch sử, rollback, kiểm tra sức khỏe.

## Pipeline
Discover -> inventory -> compatibility -> plan -> backup -> build/install -> isolated test -> switch -> verify -> retire.
Mỗi bước có checkpoint, lock, log đã lọc bí mật, mã thoát và rollback. Dry-run không thay đổi trạng thái. Tải source chính thức, xác minh checksum và chữ ký theo chính sách; không chạy remote shell. Build không root. Adapter build chọn flags theo configure help và profile đã test; không tự suy đoán flags cho major mới. Package adapter và source adapter riêng; không trộn ownership dpkg. Không ghi đè binary do package quản lý.

Compatibility: OS, arch, compiler, libraries, PHP ABI/PECL, Composer platform requirements, application tests, FPM config, Nginx config, cron/systemd/Supervisor. Chặn cutover nếu thiếu extension hoặc consumer chưa được xác minh. Không mặc định chuyển mọi site. Kiểm tra HTTP/queue/log và rollback theo snapshot cấu hình; không hứa rollback dữ liệu ứng dụng tự động. Tắt bản cũ chỉ sau nghiệm thu. Purge yêu cầu xác nhận riêng và kiểm tra reverse dependencies.

## Giao diện
Menu đánh số, default an toàn, hiển thị version hiện tại và target, phương thức install, phạm vi ảnh hưởng, estimated disk/RAM nếu đo được, trạng thái support/compatibility. Có back/cancel. Non-interactive yêu cầu tham số rõ ràng và plan đã duyệt; không tự approve purge. Không gửi inventory lên internet.

## Roadmap
- M1: release discovery + inventory + menu read-only + fixture tests.
- M2: generic source build, dependency adapters, verified downloads, side-by-side install.
- M3: CLI/FPM/Nginx/worker migration, backup/rollback, old-version policy.
- M4: performance/security profiles, update checks, reports.
- M5: VM integration matrix, failure injection, reboot, rollback; chỉ sau đó đánh dấu production-ready.

Implementation V1: `scripts/ubuntu-nginx/php-manager.py` (xem docs/php-manager.md). Script cũ giữ làm wrapper tương thích.

## Localization (bat buoc)
- Ho tro en (English) va vi (Tieng Viet khong dau, ASCII) ngay tu M1. Mac dinh en; cho chon ngon ngu khi mo console va doi trong menu Settings.
- Dung catalog locales/en.json va locales/vi.json, UTF-8, key on dinh, khong hardcode chuoi UI trong logic. Tat ca noi dung menu, prompt, warning, error, confirmation, help va report phai co ban dich. Vi chi dung ASCII; en la fallback neu thieu key.
- Uu tien --lang en|vi > cau hinh nguoi dung > en. Luu lua chon theo user, khong ghi de cau hinh he thong. Non-interactive khong hoi ngon ngu.
- Giu nguyen command, path, version, error code va output goc cua cong cu ben ngoai; khong dich du lieu ky thuat. Log co ma su kien on dinh; JSON output khong phu thuoc ngon ngu.
- Kiem thu key parity, placeholder parity, ASCII vi, fallback, menu navigation va confirmation. Them ngon ngu moi bang catalog va registry, khong sua logic nghiep vu.
- Runtime i18n da co: locales/en.json va locales/vi.json, test parity/ASCII trong tests/.
