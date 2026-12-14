# WakePC

Bật PC từ xa bằng điện thoại: app Android (vân tay/PIN) → REST API (mã TOTP dùng 1 lần) →
server Go gửi magic packet Wake-on-LAN → server ping máy mỗi 1 giây và báo trạng thái về app qua WebSocket.

```
 Android app ──HTTPS (Cloudflare Tunnel/Access)──▶ wakepc serve :8080 ──WOL UDP──▶ PC
   ▲  BiometricPrompt + Keystore HMAC                  │  ping 1s/lần
   └──────────── WebSocket trạng thái ◀────────────────┘
                                admin UI :8081 (cổng riêng) → đăng nhập MAC + mật khẩu → QR / reset
```

| Thư mục | Nội dung |
|---|---|
| `server/` | Go, 1 binary tĩnh cho Linux (SQLite thuần Go, không CGO) |
| `server/cmd/wakepc` | server: `serve`, `reset`, `show`, `passwd`, `version` |
| `server/cmd/wakepc-client` | CLI tương đương app Android — để test (kể cả qua Cloudflare) |
| `android/` | App Kotlin + Jetpack Compose, Android 12+ (minSdk 31) |
| `docs/PROTOCOL.md` | Đặc tả giao thức: chuỗi ghép cặp, thuật toán mã, API, WebSocket, mã lỗi |
| `QUESTIONS.md` | Các chi tiết còn lấn cấn, cần bạn quyết định |

---

## 1. Server

### Build

Từ Windows (PowerShell 7 — `pwsh`, không dùng `powershell.exe` vì execution policy):

```powershell
cd server; .\build.ps1 -Test    # go vet + go test, rồi ra bin\wakepc-linux-amd64 và bin\wakepc-linux-arm64
```

Từ Linux/WSL: `make -C server` (cần Go ≥ 1.26). Binary build với `CGO_ENABLED=0` nên chạy được trên mọi distro.

### Chạy thử

```bash
./wakepc-linux-amd64 serve -db wakepc.db
# API   : http://<host>:8080   ← cổng cho app (qua Cloudflare Tunnel)
# Admin : http://<host>:8081   ← cổng riêng: để trong LAN hoặc gắn policy Cloudflare Access riêng
```

### Admin UI

* **Đăng nhập**: tên đăng nhập = **địa chỉ MAC** máy đích (viết kiểu nào cũng được), mật khẩu lưu
  trong DB. Lần đầu chạy, server tạo **mật khẩu tạm 6 ký tự** và in ra log
  (`journalctl -u wakepc | grep "mật khẩu admin"`); khi chưa có máy đích chỉ cần mật khẩu.
  Đăng nhập xong bắt buộc đổi mật khẩu. Không có luật độ mạnh mật khẩu (dùng trong LAN, ra Internet
  thì Cloudflare Access lo). Sai 10 lần / 5 phút thì khoá IP đó 5 phút.
* **Trang Reset token** dùng chung cho cả thiết lập lần đầu: khi **chưa có máy đích hoặc chưa có token**
  thì mọi trang đều bị chuyển bắt buộc về đây. Nhập MAC (chỉ lần đầu), IP, tên, **Base URL** (mặc định
  `https://example.com` — sửa thành domain thật) + nâng cao (broadcast, cổng WOL, cách kiểm tra máy) → hiện QR.
* **QR chỉ hiện đúng 1 lần** ngay sau khi tạo. Rời trang / tải lại là mất; muốn ghép cặp lại thì
  **Reset token** (đang có token chạy được thì phải nhập lại mật khẩu) → token cũ ngừng ngay.
* **Tài khoản**: đổi mật khẩu; đổi MAC (= tên đăng nhập = máy nhận magic packet) thì **token bị thu hồi**
  và bạn được chuyển sang trang Reset để tạo token mới.
* **Cài đặt**: Base URL (một URL duy nhất app dùng, nhúng vào QR) và thời gian chờ máy lên (mặc định 180s).
  Đổi Base URL chỉ vào QR từ lần reset sau — điện thoại đã ghép cặp thì sửa trong app hoặc reset token.
* Quên mật khẩu: `wakepc passwd -db …` (tạo mật khẩu tạm mới) hoặc `wakepc passwd -db … -set MẬT_KHẨU`,
  hoặc ghi thẳng mật khẩu dạng chữ vào `settings.admin_password` trong DB (server tự hash khi đăng nhập).

Không có trình duyệt (headless):

```bash
wakepc reset -db wakepc.db -mac AA:BB:CC:DD:EE:FF -ip 192.168.1.205 -name "PC phòng ngủ" -url https://wake.your-domain.com   # in QR 1 lần
wakepc show  -db wakepc.db     # xem cấu hình (không in QR/secret)
```

### Tham số

| Flag | Env | Mặc định | Ý nghĩa |
|---|---|---|---|
| `-db` | `WAKEPC_DB` | `wakepc.db` | File SQLite |
| `-listen` | `WAKEPC_LISTEN` | `:8080` | API |
| `-admin-listen` | `WAKEPC_ADMIN_LISTEN` | `:8081` | Admin UI; bằng `-listen` = chung cổng; `off` = tắt |
| `-admin-path` | `WAKEPC_ADMIN_PATH` | — | Path prefix cho Admin UI khi đứng sau proxy theo path (vd `/admin`) |
| `-api-path` | `WAKEPC_API_PATH` | — | Path prefix cho API khi proxy giữ nguyên prefix (vd `/wake`) |
| `-client-ip-header` | `WAKEPC_CLIENT_IP_HEADER` | — | Header chứa IP thật; hỗ trợ nhiều header cách nhau bằng `;` theo thứ tự ưu tiên (vd `CF-Connecting-IP;X-Forwarded-For`) |
| `-log-json` | | off | Log dạng JSON |

### Sửa cấu hình ngay khi server đang chạy

Server **không giữ khoá file SQLite** (journal_mode=DELETE, transaction ngắn, không cache) — mở
`wakepc.db` bằng `sqlite3`/DB Browser và sửa trực tiếp, lần request kế tiếp sẽ dùng giá trị mới.
(Đừng giữ transaction ghi mở lâu trong tool — server chờ tối đa 5s rồi báo lỗi.)

Bảng `settings` (cột `note` có giải thích sẵn):

| key | mặc định | |
|---|---|---|
| `cooldown_sec` | 60 | Khoảng cách tối thiểu giữa 2 lần wake thật |
| `poll_interval_ms` | 1000 | Chu kỳ ping máy sau khi gửi magic packet |
| `wake_timeout_sec` | 180 | Quá thời gian này mà máy chưa lên → `timeout` (sửa được ở admin → Cài đặt) |
| `totp_alg` / `totp_len` / `totp_period` / `totp_enc` / `totp_skew` | SHA256 / 10 / 30 / C32 / 1 | Áp dụng cho token tạo ở **lần reset kế tiếp** (thông số được nhúng vào QR, app tự theo) |
| `base_url` | `https://example.com` | Base URL app dùng, nhúng vào QR (sửa ở admin → Cài đặt / Reset token) |
| `max_failures` / `failure_window_sec` | 10 / 300 | Sai mã quá số lần trong cửa sổ → khoá IP đó |
| `admin_password` / `admin_must_change` | (tạo lúc chạy) | Mật khẩu admin (hash) / 1 = bắt đổi khi đăng nhập |

Bảng `target` (1 dòng): `mac`, `ip`, `broadcast`, `wol_port`, `probe`.

`probe` là danh sách phương pháp kiểm tra máy đã lên, cách nhau bằng dấu phẩy. Mỗi giây chạy **song
song tất cả**, cái nào trả lời trước tính cái đó → một phương pháp bị chặn (vd Windows Firewall chặn
ping) không làm hỏng việc phát hiện. App hiện "Phản hồi qua icmp / tcp:445".

| Giá trị | Nghĩa |
|---|---|
| `auto` (mặc định) | `icmp` + TCP các cổng **hệ điều hành** 22, 135, 139, 445, 3389, 5357 |
| `icmp` | ICMP echo: socket không đặc quyền → raw socket → lệnh `ping` |
| `exec` | Chỉ dùng lệnh `ping` của hệ thống |
| `tcp:PORT` | TCP connect; "connection refused" (RST) cũng chứng tỏ máy đã lên. Nhiều cổng: `tcp:22,445` |
| `sim:N` | Giả lập máy lên sau N giây — chỉ để test |

Ví dụ: `auto,tcp:47989` (thêm cổng riêng của máy bạn), `icmp,tcp:22`. Không dùng ARP vì nhiều card mạng
trả lời ARP cả khi PC đang ngủ (ARP offload) → báo nhầm là đã bật. Nếu Windows Firewall chặn hết (mạng để
chế độ *Public*), bật "File and Printer Sharing (Echo Request – ICMPv4-In)" hoặc thêm một cổng bạn biết là mở.

Bảng `wake_log`: lịch sử wake (kết quả `online`/`timeout`/`error`, thời gian máy lên).

### Deploy (systemd)

```bash
sudo install -m755 server/bin/wakepc-linux-amd64 /usr/local/bin/wakepc
sudo cp server/deploy/wakepc.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now wakepc
# DB nằm ở /var/lib/wakepc/wakepc.db (thuộc DynamicUser → sửa bằng sudo)
sudo wakepc show -db /var/lib/wakepc/wakepc.db
```

Máy chạy server phải ở **cùng LAN (cùng broadcast domain)** với PC cần bật. PC phải bật WOL trong BIOS
và trong driver card mạng (Windows: tắt Fast Startup nếu WOL từ S5 không ăn).

### Cloudflare Tunnel

`~/.cloudflared/config.yml`:

```yaml
tunnel: <TUNNEL_ID>
credentials-file: /root/.cloudflared/<TUNNEL_ID>.json
ingress:
  - hostname: wake.example.com
    service: http://localhost:8080      # API cho app
  - hostname: wake-admin.example.com    # (tuỳ chọn) admin UI — gắn Access policy riêng
    service: http://localhost:8081
  - service: http_status:404
```

Nếu proxy Admin UI theo path (vd `https://wake.example.com/admin`) trên cùng domain, đặt `-admin-path /admin` (hoặc `WAKEPC_ADMIN_PATH=/admin`) — hỗ trợ cả proxy giữ nguyên path (Cloudflare Tunnel, Nginx `proxy_pass http://127.0.0.1:8081;`) lẫn proxy cắt path (Nginx `proxy_pass http://127.0.0.1:8081/;` hoặc gửi header `X-Forwarded-Prefix: /admin`). Với Cloudflare Tunnel:

```yaml
ingress:
  - hostname: wake.example.com
    path: /admin
    service: http://localhost:8081
  - hostname: wake.example.com
    service: http://localhost:8080
  - service: http_status:404
```

WebSocket chạy qua Tunnel không cần cấu hình gì thêm. Server gửi trạng thái mỗi 1s + ping 20s
(Cloudflare cắt kết nối im lặng sau ~100s), tắt nén permessage-deflate, ticket nằm trong query.
Nếu WS bị chặn, app tự chuyển sang poll HTTP `GET /api/v1/wake/status`.

Nên bật **Cloudflare Access** cho hostname với policy *Service Auth* + service token, rồi nhập vào app:
Cài đặt → "+ Cloudflare Access" → điền `CF-Access-Client-Id` / `CF-Access-Client-Secret`.
App gửi các header này ở mọi request, kể cả lúc nâng cấp WebSocket.

Kiểm tra từ máy tính trước khi thử bằng điện thoại:

```bash
go run ./server/cmd/wakepc-client -url https://wake.example.com -pair 'wakepc://pair?...' \n  -H 'CF-Access-Client-Id: xxx.access' -H 'CF-Access-Client-Secret: yyy' health
# ... ratelimit → thời gian chờ còn lại + số lần sai mã (không cần mã)
# ... check   → kiểm tra đồng bộ mã TOTP, không bật máy, không tiêu hao mã
# ... wake    → bật thật và theo dõi qua WebSocket tới khi online/timeout
```

---

## 2. App Android

### Build & cài

```powershell
cd android
.\gradlew.bat :app:assembleRelease        # app\build\outputs\apk\release\app-release.apk (đã ký)
.\gradlew.bat :app:testDebugUnitTest      # test thuật toán mã + parse chuỗi ghép cặp
adb install -r app\build\outputs\apk\release\app-release.apk
```

Yêu cầu: JDK 17+, Android SDK (compileSdk 37.1).

**Ký app**: bản release ký bằng `android/keystore/wakepc-release.jks`, mật khẩu trong
`android/keystore.properties` (cả hai **không commit**, đã gitignore; mẫu: `keystore.properties.example`).
**Hãy sao lưu 2 file này** (vd vào trình quản lý mật khẩu): mất là không cài đè bản cập nhật được nữa,
phải gỡ app và ghép cặp lại. Thiếu `keystore.properties` thì Gradle tự ký bằng debug key và cảnh báo.

### Sử dụng

1. Mở app lần đầu → **Quét QR** trên admin UI. Từ chối quyền camera 2 lần → app chuyển sang
   **nhập tay** (dán chuỗi `wakepc://pair?...`), vẫn có nút "Mở cài đặt quyền" để bật lại camera.
   Điện thoại phải có khoá màn hình (PIN/vân tay) — secret được nhập vào Android Keystore và chỉ dùng
   được sau mỗi lần xác thực.
2. **Cài đặt** (bánh răng): Base URL (lấy từ QR mỗi lần ghép cặp — app chỉ dùng một URL; QR còn là
   `example.com` thì bỏ qua), header tuỳ chỉnh
   (lưu mã hoá), nút kiểm tra *Kết nối* và *Đồng bộ TOTP*, nút **Reset token (quét lại QR)**.
3. Màn hình chính: bấm nút nguồn → xác thực vân tay/PIN → gửi mã → vòng tiến trình + "Đang chờ …
   phản hồi" cho tới khi máy lên / hết thời gian. Sau khi gửi, nút khoá 60s (server cũng khoá 60s).
   Mỗi lần mở app, app hỏi `GET /api/v1/ratelimit` để khớp thời gian chờ với server (kể cả khi lệnh
   bật được gửi từ thiết bị khác, hoặc đang bị khoá vì sai mã). Base URL là `http://` thì màn hình chính
   hiện cảnh báo vàng (vẫn cho dùng).
4. Thêm vân tay mới **không** làm mất token (PIN cũng được phép, WOL không phải thứ nhạy cảm).
5. **Tự bù lệch giờ**: mỗi lần gọi server (mở app, "Kết nối", "Đồng bộ TOTP") app đo độ lệch giữa đồng hồ
   điện thoại và `server_time` (lấy điểm giữa của request) rồi cộng vào khi tạo mã — điện thoại sai giờ vài
   phút vẫn bật được (đã thử lệch 3 phút).

---

## 3. Bảo mật — tóm tắt

- Mã dài 10 ký tự Crockford base32 (~50 bit), HMAC-SHA256, chu kỳ 30s, chấp nhận lệch ±1 bước.
- Mỗi mã chỉ dùng được 1 lần (`last_used_step`), và toàn cục chỉ 1 lần wake thật / 60s.
- Sai mã 10 lần / 5 phút → khoá theo IP client (dùng `CF-Connecting-IP` khi đứng sau cloudflared).
- Secret trên điện thoại không bao giờ rời Keystore; mỗi lần tạo mã cần xác thực sinh trắc/PIN.
- Admin UI tách cổng; đăng nhập MAC + mật khẩu (PBKDF2), phiên cookie HttpOnly/SameSite=Strict, CSRF +
  kiểm tra Origin + CSP; QR chỉ hiện một lần; reset token phải nhập lại mật khẩu.
- `/api/v1/totp/check` chỉ kiểm tra, không bật máy và không tiêu hao mã.

## 4. Phát triển

```powershell
cd server; go test ./... -count=1      # Windows (cần C:\Program Files\Go\bin trong PATH)
```

Test end-to-end với emulator: chạy server trong WSL với `probe = sim:8` và `broadcast = 127.0.0.1`
(để không gửi magic packet thật), app dùng Base URL `http://10.0.2.2:8080` (WSL mirrored networking)
hoặc IP LAN của máy. Emulator cần đặt khoá màn hình (PIN) để Keystore hoạt động.
