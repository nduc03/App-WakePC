# Giao thức WakePC — v1

Tài liệu này là "hợp đồng" giữa server (Go) và client (Android). Hai bên phải
cài đặt **giống hệt** phần thuật toán mã (mục 2), còn lại là REST + WebSocket.

## 1. Chuỗi ghép cặp (pairing URI)

Cùng một chuỗi được dùng cho **QR** và cho **ô nhập tay**:

```
wakepc://pair?v=1&kid=K7F3Q2MA&alg=SHA256&len=10&period=30&enc=C32&secret=<BASE32>&name=DucpnPC[&url=https%3A%2F%2Fwake.example.com]
```

| Tham số  | Ý nghĩa                                                                  |
|----------|--------------------------------------------------------------------------|
| `v`      | Phiên bản định dạng, hiện tại `1`. Client từ chối giá trị lạ.            |
| `kid`    | Key id (8 ký tự Crockford base32). Client gửi kèm mỗi request.           |
| `alg`    | HMAC: `SHA1` \| `SHA256` \| `SHA512`.                                    |
| `len`    | Độ dài mã, 6..24 (`RFC`: 6..8).                                          |
| `period` | Chu kỳ (giây), 15..120.                                                  |
| `enc`    | Bảng mã đầu ra: `C32` (mặc định) \| `DEC` \| `RFC`.                      |
| `secret` | Khoá bí mật, base32 RFC 4648, không padding, không phân biệt hoa/thường.|
| `name`   | Tên máy đích (chỉ để hiển thị).                                          |
| `url`    | *(tuỳ chọn)* Base URL của API (setting `base_url`). App chỉ dùng **một** URL: khi ghép cặp, URL trong QR ghi đè URL đang lưu — trừ khi vẫn là địa chỉ mẫu `example.com/.net/.org`. |

Server có thể đổi thuật toán bất cứ lúc nào: sửa bảng `settings` (các khoá
`totp_*`) rồi reset token → QR mới mang tham số mới. Client không hard-code gì
ngoài các giá trị được liệt kê ở trên.

## 2. Thuật toán mã "WPC-TOTP v1"

```
step = floor(unix_seconds / period)
mac  = HMAC-<alg>(secret, uint64_big_endian(step))
```

* `enc = RFC` — đúng RFC 6238/4226 (dynamic truncation, `len` chữ số thập phân).
  Dùng để debug bằng `oathtool` khi cần.
* `enc = C32` / `DEC` — coi toàn bộ `mac` là số nguyên không dấu big-endian `N`,
  rồi lặp `len` lần:

  ```
  digit = N mod B ; N = N div B ; out[i] = ALPHABET[digit]   (i = 0..len-1)
  ```

  * `C32`: `B = 32`, `ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"` (Crockford)
  * `DEC`: `B = 10`, `ALPHABET = "0123456789"`

  Mặc định `SHA256 / len 10 / C32` = 50 bit entropy mỗi mã (so với ~20 bit của
  mã 6 số).

**Vector kiểm thử chéo** (Go `totp_test.go` và Kotlin `TotpTest.kt` phải cho
cùng kết quả):

| secret (base32)                                          | alg/len/enc     | step       | mã                 |
|----------------------------------------------------------|-----------------|------------|--------------------|
| `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA`   | SHA256/10/C32   | 1          | `W916A5V4BW`       |
| `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA`   | SHA256/10/C32   | 58823529   | `9TCEFCCN6B`       |
| `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`                       | SHA1/8/DEC      | 58823529   | `55277073`         |
| `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA`   | SHA512/16/C32   | 29411764   | `7D0EVASQWAV9ZRZE` |

(`enc=RFC` dùng thẳng vector Appendix B của RFC 6238.)

**Chuẩn hoá khi so sánh** (server): bỏ khoảng trắng và `-`, viết hoa; với `C32`
đổi `O→0`, `I→1`, `L→1`. So sánh constant-time.

**Độ lệch đồng hồ**: server chấp nhận `step + k` với `|k| ≤ skew` (mặc định 1).
Ngoài ra client **tự bù**: mỗi response có `server_time` (health, status, ratelimit, totp/check) cho phép đo
`offset = server_time − (t_gửi + t_nhận)/2` (bỏ qua nếu round-trip > 3 s); client tạo mã với
`now + offset`.

**Chống replay**: server lưu `last_used_step` cho mỗi key. Lệnh `wake` chỉ hợp lệ
khi `step > last_used_step` → mỗi mã chỉ bật máy được **một lần**. Endpoint
kiểm tra (`/totp/check`) **không** tiêu thụ mã.

## 3. REST API (JSON, UTF-8)

Mọi request từ client gửi kèm các custom header người dùng cấu hình
(ví dụ `CF-Access-Client-Id`, `CF-Access-Client-Secret`).

Lỗi luôn có dạng `{"ok": false, "error": "<code>", "message": "<tiếng Việt>"}`.

### `GET /api/v1/health`
Không cần mã. Dùng để thử Base URL/headers.
```json
{"ok": true, "version": "0.1.0", "server_time": 1765370000123}
```

### `GET /api/v1/status`
Không cần mã, **không** tính là một lần thử hay tiêu thụ cooldown. Server probe máy đích một lần (ICMP + TCP theo cấu hình `probe`) để báo máy đang bật hay tắt. Client dùng kết quả này để quyết định trạng thái nút nguồn (khoá nút khi máy đã bật).
```json
{"ok": true, "online": true, "via": "icmp", "target": "DucpnPC", "wake_active": false, "server_time": 1765370000123}
```
Khi máy đang tắt, `"online": false` và không có trường `"via"`. Trả về `503` (`not_configured`) nếu server chưa cấu hình máy đích, `500` (`probe_failed`) nếu mọi phương pháp probe đều lỗi.

### `GET /api/v1/ratelimit`
Không cần mã, **không** tính là một lần thử. Trả về cả hai giới hạn: cooldown
toàn cục của lệnh bật và bộ đếm sai mã của chính client đang hỏi.
```json
{"ok": true, "server_time": 1765370000123, "wake_active": false,
 "cooldown": {"limit_sec": 60, "retry_after": 37, "last_wake_at": 1765369977000},
 "failures": {"count": 2, "max": 10, "window_sec": 300, "blocked": false, "retry_after": 0}}
```
`last_wake_at` là `null` nếu chưa bật lần nào. App gọi endpoint này khi mở/quay
lại app và khi bấm "Kết nối" trong Cài đặt; khi server trả lời được thì server là
nguồn đúng (vd lệnh bật gửi từ thiết bị khác).

### `POST /api/v1/totp/check`
Kiểm tra mã đã đồng bộ chưa. **Không** làm gì khác, **không** tiêu thụ mã.
```json
// request
{"kid": "K7F3Q2MA", "code": "7G2KQ0XM4P"}
// 200
{"ok": true, "offset_steps": 0, "server_time": 1765370000123, "target": "DucpnPC"}
```

### `POST /api/v1/wake`
```json
// request
{"kid": "K7F3Q2MA", "code": "7G2KQ0XM4P"}
// 202
{"ok": true, "wake_id": "...", "ticket": "...", "ws_path": "/api/v1/wake/ws",
 "status_path": "/api/v1/wake/status", "timeout_sec": 180,
 "poll_interval_ms": 1000, "cooldown_sec": 60, "target": "DucpnPC"}
```

Thứ tự kiểm tra trên server: mã đúng → mã chưa dùng → hết cooldown → gửi magic
packet + ghi `last_used_step` + `last_wake_at` (một transaction).

### Mã lỗi

| HTTP | `error`             | Ý nghĩa / client nên làm gì                                     |
|------|---------------------|-----------------------------------------------------------------|
| 400  | `bad_request`       | JSON sai.                                                       |
| 401  | `invalid_code`      | Sai mã hoặc lệch giờ → gợi ý chạy "Kiểm tra đồng bộ".           |
| 401  | `code_reused`       | Mã của bước thời gian này đã dùng → đợi chu kỳ sau.             |
| 410  | `unknown_key`       | `kid` không còn trên server (đã reset) → ghép cặp lại.          |
| 429  | `cooldown`          | Chưa hết 60 s. Có `retry_after` (giây) + header `Retry-After`; nếu phiên đang chạy có thêm `ticket`, `wake_id`, `timeout_sec` để theo dõi tiếp. |
| 429  | `too_many_failures` | Sai mã quá nhiều lần, bị khoá tạm. Có `retry_after`.           |
| 503  | `not_configured`    | Server chưa có máy đích/token.                                  |
| 500  | `wol_failed`        | Gửi magic packet thất bại.                                      |

## 4. Theo dõi trạng thái — WebSocket

`GET /api/v1/wake/ws?ticket=<ticket>` (Upgrade: websocket, kèm custom headers).

Server gửi ngay trạng thái hiện tại, sau đó gửi lại mỗi lần poll (1 s/lần), và
đóng kết nối (`1000 Normal Closure`) sau trạng thái cuối:

```json
{"type": "status", "wake_id": "...", "state": "waking", "attempts": 12,
 "elapsed_ms": 12034, "timeout_ms": 180000, "message": "Đang chờ máy phản hồi…",
 "target": "DucpnPC"}
```

`state`: `waking` → `online` | `timeout` | `error`. Khi `online` có thêm
`"via": "icmp" | "tcp:445" | …` — phương pháp kiểm tra đã thấy máy (server chạy
song song ICMP + TCP các cổng hệ điều hành, cái nào trả lời trước tính cái đó).

* Client có thể kết nối lại bằng cùng `ticket` (mất mạng, đổi Wi-Fi/4G) trong
  10 phút sau khi phiên kết thúc.
* Client nên đặt timeout riêng = `timeout_sec + 15 s` phòng khi WS treo.
* `GET /api/v1/wake/status?ticket=…` trả về đúng object trên qua HTTP — fallback
  khi môi trường chặn WebSocket.

### Tương thích Cloudflare Tunnel / Access

* `cloudflared` proxy WebSocket mặc định, không cần cấu hình thêm.
* Cloudflare đóng kết nối WS **không có dữ liệu ~100 s** → server gửi status mỗi
  giây; client OkHttp còn bật ping 20 s.
* Cloudflare Access kiểm tra header ở **request upgrade** → client gửi custom
  headers cho cả REST lẫn WS.
* Không dùng `permessage-deflate` (tắt nén) để tránh lỗi proxy trung gian.
* `ticket` nằm trên query string (WS trên Android không gửi body được); ticket
  ngẫu nhiên 128 bit, chỉ sống trong phiên wake.

## 5. Rate limit

* **Server**: tối đa 1 lần wake thật / `cooldown_sec` (mặc định 60 s), toàn cục.
  Sai mã ≥ `max_failures` (10) trong `failure_window_sec` (300 s) theo từng
  client → khoá tới hết cửa sổ.
* **Client**: sau khi wake thành công (202) khoá nút 60 s (đồng bộ theo
  `cooldown_sec`/`retry_after` server trả về), lưu mốc thời gian để không bị
  reset khi tắt app. Mỗi lần mở app hỏi lại `GET /api/v1/ratelimit` để khớp với
  server (kể cả trạng thái bị khoá vì sai mã).
