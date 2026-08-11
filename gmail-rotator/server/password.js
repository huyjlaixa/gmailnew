'use strict';

/**
 * Sinh mật khẩu ngẫu nhiên độ bảo mật cao (CSPRNG qua node:crypto).
 * Đảm bảo ít nhất: 1 chữ hoa, 1 chữ thường, 1 chữ số, 1 ký tự đặc biệt.
 */

const crypto = require('node:crypto');

const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ'; // bỏ I, O dễ nhầm
const LOWER = 'abcdefghijkmnopqrstuvwxyz'; // bỏ l
const DIGITS = '23456789';                 // bỏ 0, 1
const SYMBOLS = '!@#$%^&*()-_=+[]{}';
const ALL = UPPER + LOWER + DIGITS + SYMBOLS;

/** Lấy n ký tự ngẫu nhiên từ pool (không thiên lệch). */
function randomPick(pool, n) {
  const out = [];
  const max = Math.floor(256 / pool.length) * pool.length;
  while (out.length < n) {
    const bytes = crypto.randomBytes(Math.max(32, (n - out.length) * 2));
    for (let i = 0; i < bytes.length && out.length < n; i++) {
      if (bytes[i] < max) out.push(pool[bytes[i] % pool.length]);
    }
  }
  return out.join('');
}

/** Sinh mật khẩu ngẫu nhiên. length: 8–64 (mặc định 16). */
function generatePassword(length = 16) {
  const len = Math.max(8, Math.min(64, Math.floor(length) || 16));
  const parts = [
    randomPick(UPPER, 1),
    randomPick(LOWER, 1),
    randomPick(DIGITS, 1),
    randomPick(SYMBOLS, 1),
    randomPick(ALL, len - 4),
  ];
  const chars = parts.join('').split('');
  // Xáo trộn Fisher–Yates bằng CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

/** Kiểm tra mật khẩu tùy chỉnh. Trả về thông báo lỗi hoặc null nếu OK. */
function validatePassword(pw) {
  if (!pw || String(pw).length < 8) return 'Mật khẩu phải có ít nhất 8 ký tự.';
  if (String(pw).length > 128) return 'Mật khẩu quá dài (tối đa 128 ký tự).';
  return null;
}

module.exports = { generatePassword, validatePassword };
