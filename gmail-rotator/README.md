# 🔐 Gmail Password & 2FA Rotator

Ứng dụng **desktop / local web** chạy 100% offline trên máy cá nhân — tự động hoá quy trình **đổi mật khẩu** và **cập nhật / thêm 2FA Authenticator** cho danh sách tài khoản Gmail của bạn.

> ⚠️ **Chỉ dùng cho tài khoản của CHÍNH BẠN.** Google cấm truy cập tự động hoá tài khoản (vi phạm Điều khoản dịch vụ) và có hệ thống chống bot (Botguard / reCAPTCHA) rất nghiêm ngặt. Ứng dụng này giảm thiểu rủi ro bằng cách chạy trình duyệt **có giao diện** và **tạm dừng cho bạn xác minh thủ công** khi Google yêu cầu, nhưng bạn tự chịu trách nhiệm khi sử dụng.

---

## ✨ Tính năng

| Tính năng | Mô tả |
|---|---|
| 🖥️ **Headful Browser Mode** | Playwright Chromium chạy **có giao diện** (không headless) để tối đa độ tin cậy trước Botguard/reCAPTCHA — bạn nhìn thấy từng bước Google trên màn hình |
| 🔑 **Đổi mật khẩu hàng loạt** | Đăng nhập → vào `myaccount.google.com/signinoptions/password` → đổi mật khẩu cho từng tài khoản |
| 🛡️ **Bật mới 2FA** (`mail:pass`) | Tự động bật 2-Step Verification, chọn Authenticator app, **trích xuất Secret Key mới**, xác nhận mã TOTP và lưu lại |
| 🔁 **Thay 2FA** (`mail:pass:2fa`) | Thay Secret Key Authenticator mới, trích xuất key mới, sinh mã TOTP kiểm tra |
| ⏸️ **Xử lý xác minh bất ngờ** | SMS / xác nhận điện thoại / CAPTCHA → ứng dụng **TẠM DỪNG**, chụp ảnh màn hình, hiện hướng dẫn trên dashboard; bạn bấm xác nhận trên cửa sổ trình duyệt rồi bấm **▶ Tiếp tục** |
| 🎲 **2 chế độ mật khẩu** | **Ngẫu nhiên độ bảo mật cao** (mỗi tài khoản 1 mật khẩu riêng, ví dụ `gK9#mX2$pL8!vN5Q`) hoặc **1 mật khẩu chung / mẫu tùy chỉnh** — chọn trong Cấu hình |
| ⏱️ **Live TOTP Generator** | Xem mã 2FA 6 số theo thời gian thực (chu kỳ 30s, đếm ngược) cho mọi tài khoản + ô nhập secret tự do |
| 📤 **Xuất file** | `.txt` mặc định `email:password:2fa_secret` · `.txt` kèm mã 2FA · `.csv` chi tiết kèm ngày giờ đổi mật khẩu |
| 📱 **QR code** | Mỗi Secret Key có QR `otpauth://` để quét thêm vào app xác thực trên điện thoại |
| 🔒 **Bảo mật tuyệt đối** | Chạy local `http://localhost:3000`, **không server trung gian**. Mọi mật khẩu / secret / file xuất chỉ nằm trong thư mục `data/` trên ổ cứng máy bạn |

---

## 📁 Cấu trúc

```
gmail-rotator/
├── package.json              ← scripts: start / test / install-browsers
├── README.md
├── server/
│   ├── package.json          ← express · playwright · otplib · qrcode · socket.io · cors
│   ├── index.js              ← Express + Socket.IO + REST API + lưu session local
│   ├── automation.js         ← Động cơ Playwright: login → đổi pass → 2FA (+ cơ chế Pause)
│   ├── totp.js               ← Sinh/kiểm tra mã TOTP 6 số (otplib, RFC 6238)
│   ├── parser.js             ← Phân tích mail:pass / mail:pass:2fa
│   ├── password.js           ← Sinh mật khẩu ngẫu nhiên mạnh (CSPRNG)
│   └── exporter.js           ← Xuất .txt / .csv
├── client/public/
│   ├── index.html            ← Dashboard (Dark Mode, Glassmorphism)
│   ├── style.css             ← Design system (Cyber Neon / Dark Navy)
│   └── app.js                ← State UI, socket realtime, Live TOTP (WebCrypto)
├── tests/
│   ├── totp.test.js          ← 10 test chuẩn RFC 6238 + otplib
│   ├── parser.test.js        ← 8 test 2 định dạng + ngoại lệ
│   └── password.test.js      ← 4 test sinh mật khẩu
└── data/                     ← (tự tạo khi chạy) session.json, screenshots/, file xuất
```

---

## 🚀 Cài đặt & chạy

Yêu cầu: **Node.js ≥ 18** (khuyên dùng 20+).

```bash
cd gmail-rotator
npm install                 # cài dependencies (express, playwright, otplib, …)
npx playwright install chromium   # tải Chromium cho Playwright (một lần)

npm start                   # mở http://localhost:3000
```

> 💡 Chạy trên Windows: tương tự, mở `cmd`/`PowerShell` tại thư mục `gmail-rotator`.

---

## 📖 Hướng dẫn sử dụng

### 1. Import tài khoản (tab **Tài khoản**)
Dán hoặc kéo-thả file vào — mỗi dòng một tài khoản:

```
user1@gmail.com:MatKhauCu123
user2@gmail.com:MatKhauCu456:ABCDEFGHIJKLMNOP   ← đã có 2FA (secret cũ)
```

- `mail:pass` → app sẽ **bật mới 2FA** và lưu Secret Key mới.
- `mail:pass:2fa` → app sẽ **thay Secret Key** mới.
- Bấm **Phân tích & thêm**; các dòng sai bị báo lỗi chi tiết và bỏ qua.

### 2. Cấu hình (tab **Cấu hình**)
- **Mật khẩu**: Ngẫu nhiên (mỗi tài khoản 1 mật khẩu riêng) hoặc **Mật khẩu chung tùy chỉnh**.
- **Độ dài** mật khẩu tự sinh: 12–24 ký tự.
- **Ngôn ngữ Google**: chọn English để selector ổn định (mặc định).
- **Định dạng xuất mặc định**: `txt` / `txt + mã` / `csv`.

### 3. Chạy (nút **▶ Chạy tất cả**)
Cửa sổ Chromium có giao diện tự mở. Theo dõi từng tài khoản trên dashboard: trạng thái, log thời gian thực, mật khẩu mới, Secret mới, mã TOTP live.

### 4. Khi Google yêu cầu xác minh (SMS / điện thoại / CAPTCHA)
Ứng dụng **tự dừng** và hiện banner hướng dẫn + ảnh chụp màn hình trình duyệt:
1. Bấm xác nhận / nhập mã SMS ngay **trên cửa sổ trình duyệt**.
2. Quay lại dashboard bấm **▶ Tiếp tục** — ứng dụng chạy tiếp.
   - Nếu cần dán Secret Key thủ công, banner sẽ hiện ô nhập.

### 5. Xuất file (tab **Tài khoản**)
Bấm **⬇ Tải .txt** (mặc định `email:password:2fa_secret`), **Tải .txt (+mã 2FA)** (`email:password:2fa_secret:2fa_code`) hoặc **Tải .csv** (kèm cột `changed_at` — ngày giờ đổi mật khẩu). File tải trực tiếp về máy, không qua bất kỳ server nào.

---

## 📦 Trả lời 2 câu hỏi mở

1. **Mật khẩu mới kiểu gì?** → Hỗ trợ **cả 2**:
   - *Ngẫu nhiên độ bảo mật cao* (mặc định): mỗi tài khoản 1 mật khẩu riêng, đủ 4 nhóm ký tự (chữ hoa/thường/số/ký tự đặc biệt), CSPRNG qua `node:crypto`.
   - *Chỉ định 1 mật khẩu chung / mẫu tùy chỉnh*: bật trong Cấu hình (≥ 8 ký tự).
2. **Định dạng xuất mặc định?** → `email:password:2fa_secret` (`.txt`); thêm 2 tùy chọn: `.txt` kèm `:2fa_code` và `.csv` chi tiết có cột `changed_at` (ngày giờ đổi mật khẩu).

---

## 🔌 REST API (localhost)

| Method | Endpoint | Mô tả |
|---|---|---|
| GET | `/api/health` | Kiểm tra server |
| GET | `/api/state` | Toàn bộ state (accounts, config, status) |
| POST | `/api/accounts/import` | `{ text }` — import danh sách |
| POST | `/api/accounts/clear` | Xóa danh sách |
| DELETE | `/api/accounts/:email` | Xóa 1 tài khoản |
| POST | `/api/accounts/:email` | Sửa thủ công password / secret |
| GET/POST | `/api/config` | Đọc / lưu cấu hình |
| POST | `/api/run` | `{ emails? }` — bắt đầu luân chuyển |
| POST | `/api/resume` | `{ secret?, note? }` — tiếp tục sau pause |
| POST | `/api/stop` | Dừng luân chuyển |
| GET | `/api/export?format=txt\|txt-code\|csv` | Tải file kết quả |
| GET | `/api/qr?secret=&label=` | PNG QR code của secret |

Realtime: **Socket.IO** (`/socket.io`) đẩy các sự kiện `log`, `status`, `account`, `pause`, `resume`, `finished`.

---

## 🧪 Kiểm thử

```bash
npm test
```

22/22 test PASS: mã TOTP khớp **chuẩn RFC 6238** (test vector chính thức + so khớp otplib), parser đúng 2 định dạng `mail:pass` / `mail:pass:2fa` (kể cả mật khẩu chứa dấu `:`), trình sinh mật khẩu đủ 4 nhóm ký tự.

---

## 🛠️ Xử lý lỗi thường gặp

| Lỗi | Cách xử lý |
|---|---|
| `Executable doesn't exist…` | Chạy `npx playwright install chromium` |
| Google đổi giao diện, selector không tìm thấy | Ứng dụng tự tạm dừng + chụp ảnh: hoàn tất bước đó thủ công trên cửa sổ trình duyệt rồi bấm **Tiếp tục** |
| Port 3000 đã bị chiếm | `PORT=4000 npm start` (Windows: `set PORT=4000 && npm start`) |
| Mã TOTP nhập sai khi xác nhận 2FA | App nhập mã sinh từ chính Secret mới; nếu lệch chu kỳ 30s app sẽ thử lại tự động (window ±1) |
| Bị Google chặn "đăng nhập lạ" | Xác minh thủ công qua banner Pause; bật **Google Prompt** trên thiết bị quen thuộc |

---

## 🔒 Bảo mật

- Không có telemetry, không gửi dữ liệu đi đâu — **không server trung gian**.
- Mật khẩu / secret chỉ tồn tại trong RAM của process + file `data/session.json` (local) + file bạn chủ động xuất.
- Nên xóa `data/session.json` và file xuất khi không còn cần, hoặc mã hoá ổ cứng.
