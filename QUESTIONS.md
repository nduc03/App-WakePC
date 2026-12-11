# Câu hỏi / quyết định

## Đã chốt

| Chủ đề | Đã làm |
|---|---|
| Đăng nhập admin | Tên = **MAC**, mật khẩu lưu DB (tạm 6 ký tự lúc khởi tạo, bắt đổi lần đầu, không luật độ mạnh). Phiên 8 giờ. Cổng riêng `:8081` để gắn Cloudflare Access policy riêng. |
| Thiết lập lần đầu | Dùng lại trang **Reset token**: chưa có máy đích / chưa có token thì mọi trang bị chuyển bắt buộc về đó. |
| Đổi MAC | Ở trang Tài khoản; đổi MAC **thu hồi token** và chuyển sang trang Reset để tạo token mới. |
| QR | Chỉ hiện **1 lần** sau khi tạo; `wakepc show` không in QR. Muốn xem lại → reset. |
| Base URL | Setting `base_url` (mặc định `https://example.com`), sửa ở trang Reset (lần đầu) và trang **Cài đặt**; nhúng vào QR. App chỉ dùng 1 URL, ghép cặp thì URL trong QR ghi đè (trừ địa chỉ mẫu). |
| Timeout chờ máy lên | 180s, sửa được ở trang **Cài đặt** (10..3600). |
| Broadcast WOL | `255.255.255.255:9`, sửa ở phần Nâng cao của trang Reset. |
| Lệch giờ điện thoại | App **tự bù** theo `server_time` (đã thử lệch 3 phút vẫn bật được). |
| Kiểm tra máy đã lên | `auto` = ICMP + TCP 22/135/139/445/3389/5357 song song; cổng app (Sunshine/RustDesk) tự thêm nếu cần. |
| Rate limit | 1 lần / 60s ở cả server và app; `GET /api/v1/ratelimit` để app đồng bộ. |
| Vân tay / PIN | PIN được phép; thêm vân tay không mất token. |
| `http://` | Cho phép, cảnh báo vàng ở màn hình chính. |
| Ký app | Keystore riêng `android/keystore/wakepc-release.jks` + `android/keystore.properties` (gitignore). |
| Vị trí repo | `D:\Projects\Pet_project\App-WakePC` (không còn lồng trong repo `Remote-PC`). |

## Việc cần bạn làm

1. **Sao lưu keystore**: `android/keystore/wakepc-release.jks` + `android/keystore.properties`. Mất là
   không cài đè bản cập nhật được (phải gỡ app, ghép cặp lại).

2. **PATH của Windows có một dấu `"` thừa** (quanh `C:\Program Files\Apollo`) làm Gradle không chạy
   được unit test. Mình chỉ né tạm trong từng lệnh — sửa trong System Properties → Environment Variables.

3. **Cloudflare Tunnel chưa test live** (máy chưa có `cloudflared`). Dựng tunnel theo README rồi chạy
   `wakepc-client -url https://<host> -pair '...' -H 'CF-Access-Client-Id: …' -H 'CF-Access-Client-Secret: …' wake`.

4. Thư mục rỗng cũ `D:\Projects\Pet_project\Remote-PC\App-WakePC` (nếu còn) có thể xoá.
