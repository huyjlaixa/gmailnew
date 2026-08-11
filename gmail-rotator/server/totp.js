'use strict';

/**
 * TOTP (RFC 6238) — sinh / kiểm tra mã 2FA 6 chữ số.
 * 100% local, dùng thư viện otplib (chuẩn HMAC-SHA1, chu kỳ 30s).
 */

const { authenticator } = require('otplib');

authenticator.options = {
  digits: 6,
  period: 30,
  algorithm: 'sha1',
  window: 1, // cho phép lệch ±1 chu kỳ khi kiểm tra mã
};

/** Chuẩn hoá secret: bỏ khoảng trắng, viết hoa. */
function normalizeSecret(secret) {
  if (!secret) return '';
  return String(secret).replace(/\s+/g, '').toUpperCase();
}

/** Sinh secret base32 mới (dùng khi bật/thay 2FA). */
function generateSecret() {
  return authenticator.generateSecret(); // 20 bytes -> 32 ký tự base32
}

/** Sinh mã TOTP 6 số hiện tại từ secret. */
function generateTOTP(secret) {
  const clean = normalizeSecret(secret);
  if (!clean) throw new Error('Thiếu 2FA Secret Key');
  return authenticator.generate(clean);
}

/** Kiểm tra mã TOTP người dùng nhập (cho phép lệch ±1 chu kỳ). */
function verifyTOTP(secret, token) {
  const clean = normalizeSecret(secret);
  if (!clean || !token) return false;
  try {
    return authenticator.check(String(token).trim(), clean);
  } catch {
    return false;
  }
}

/** Số giây còn lại của chu kỳ 30s hiện tại. */
function timeRemaining() {
  return authenticator.timeRemaining();
}

/** URI otpauth:// để vẽ QR code. */
function totpUri(secret, label) {
  const clean = normalizeSecret(secret);
  if (!clean) throw new Error('Thiếu 2FA Secret Key');
  return authenticator.keyuri(label || 'account', 'Gmail Rotator', clean);
}

/** Kiểm tra secret có hợp lệ base32 (độ dài 16–32) hay không. */
function validateSecret(secret) {
  const clean = normalizeSecret(secret);
  return /^[A-Z2-7]{16,32}$/.test(clean);
}

module.exports = {
  normalizeSecret,
  generateSecret,
  generateTOTP,
  verifyTOTP,
  timeRemaining,
  totpUri,
  validateSecret,
};
