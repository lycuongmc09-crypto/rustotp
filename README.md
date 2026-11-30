# RustOTP

Ứng dụng xác thực 2 lớp (TOTP) **offline**, viết **thuần Rust**:

- UI: [Slint](https://slint.dev) (native, không WebView, không Kotlin)
- Crypto: HOTP/TOTP tự viết theo RFC 4226 + RFC 6238 (HMAC-SHA1), có unit test vector chuẩn
- Lưu trữ: file JSON trong thư mục private của app, **không** xin quyền mạng, không quyền gì cả
- APK release ~6.6 MB (arm64), chạy trên Android 7+

## Cài đặt

Tải APK: [releases/latest](https://github.com/lycuongmc09-crypto/rustotp/releases/latest)
→ mở file, cho phép "Cài từ nguồn không rõ" (APK ký bằng key tự tạo).

## Tính năng

- Thêm tài khoản bằng secret Base32 (dán từ trang bảo mật của dịch vụ)
- Danh sách mã 6 số, tự cập nhật mỗi 30 giây kèm thanh đếm ngược
- Màn hình chi tiết: mã cỡ lớn, đếm ngược, xoá tài khoản
- Toàn bộ tính toán chạy trên máy — không gửi secret đi đâu

## Cấu trúc

```
core/            # TOTP/HOTP thuần Rust, không phụ thuộc nền tảng -> test trên host
src/lib.rs       # UI + state + lưu trữ (cdylib, entry point android_main)
ui/app.slint     # giao diện khai báo
.github/workflows/android.yml  # build APK release trên GitHub Actions
```

## Build (GitHub Actions)

Push lên `main` là CI tự: test TOTP core → build APK arm64 release → upload artifact.

## Build tay

```bash
rustup target add aarch64-linux-android
export ANDROID_HOME=...     # Android SDK
export ANDROID_NDK_HOME=... # Android NDK
cargo install cargo-apk
cargo apk build --release --target aarch64-linux-android --lib
# -> target/aarch64-linux-android/release/apk/rustotp.apk
```

## Ý tưởng app Android khác nên viết bằng Rust

| Ý tưởng | Công dụng | Vì sao hợp Rust |
| --- | --- | --- |
| **RustOTP** (app này) | Sinh mã 2FA offline | Crypto chuẩn, không cần quyền, APK nhỏ |
| **Sổ chi tiêu offline** | Ghi thu/chi, thống kê theo tháng, xuất CSV | Xử lý số liệu nhanh, SQLite bundled |
| **Máy quét tài liệu** | Chụp ảnh → tự cắt viền → PDF | Xử lý ảnh thuần Rust (`image`) rất mạnh |
| **Từ điển + flashcard SRS** | Học từ vựng, lặp lại ngắt quãng | Tìm kiếm/so khớp nhanh, chạy offline |
| **Trình quản lý mật khẩu** | Kho mật khẩu mã hoá Argon2 + ChaCha20 | Bảo mật là điểm mạnh của Rust |
| **Máy tính đơn vị / kỹ thuật** | Đổi đơn vị, tính toán có đơn vị | Type system chặn lỗi đơn vị |

## Ghi chú

- Đây là bản demo. Trước khi dùng thật cho 2FA nên thêm mã hoá at-rest cho secret (Argon2 + ChaCha20-Poly1305) và copy-to-clipboard.
