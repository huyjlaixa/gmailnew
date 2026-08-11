'use strict';

/**
 * Kiểm tra tính hợp lệ của module totp.js:
 *  - Sinh secret base32 chuẩn
 *  - Mã TOTP 6 chữ số khớp chuẩn RFC 6238 (SHA1, 30s) và khớp otplib
 *  - verifyTOTP nhận/loại mã đúng
 *  - timeRemaining trong khoảng [0, 30)
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const { authenticator } = require('otplib');

const {
  generateSecret,
  generateTOTP,
  verifyTOTP,
  timeRemaining,
  totpUri,
  validateSecret,
  normalizeSecret,
} = require('../server/totp');

// ---------- Tham chiếu TOTP độc lập (RFC 6238) ----------
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function b32decode(s) {
  s = s.toUpperCase().replace(/=+$/, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of s) {
    const idx = B32.indexOf(ch);
    assert.ok(idx >= 0, `ký tự base32 không hợp lệ: ${ch}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

const crypto = require('node:crypto');

function referenceTotp(secretB32, counter) {
  const key = b32decode(secretB32);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const sig = crypto.createHmac('sha1', key).update(msg).digest();
  const off = sig[sig.length - 1] & 0x0f;
  const bin = ((sig[off] & 0x7f) << 24) |
    ((sig[off + 1] & 0xff) << 16) |
    ((sig[off + 2] & 0xff) << 8) |
    (sig[off + 3] & 0xff);
  return String(bin % 1000000).padStart(6, '0');
}

test('generateSecret() trả về base32 hợp lệ (16 hoặc 32 ký tự), khác nhau giữa các lần', () => {
  const a = generateSecret();
  const b = generateSecret();
  assert.match(a, /^[A-Z2-7]{16,32}$/);
  assert.notEqual(a, b);
  assert.equal(validateSecret(a), true);
});

test('normalizeSecret() bỏ khoảng trắng và viết hoa', () => {
  assert.equal(normalizeSecret('abcd efgh ijkl mnop'), 'ABCDEFGHIJKLMNOP');
  assert.equal(normalizeSecret(''), '');
});

test('TOTP khớp chuẩn RFC 6238: secret "12345678901234567890"', () => {
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // base32 của chuỗi test
  // T = 59s → counter = 1 → mã 6 số = 287082 (RFC 6238 Appendix B, SHA1)
  assert.equal(referenceTotp(secret, 1), '287082');
  // T = 1111111109 → counter = 37037036 → 081804
  assert.equal(referenceTotp(secret, 37037036), '081804');
});

test('generateTOTP() khớp tham chiếu RFC 6238 tại cùng thời điểm', () => {
  const secrets = [
    generateSecret(),
    'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
    'JBSWY3DPEHPK3PXP',
  ];
  for (const secret of secrets) {
    const counter = Math.floor(Date.now() / 1000 / 30);
    const expected = referenceTotp(secret, counter);
    const actual = generateTOTP(secret);
    assert.equal(actual, expected, `sai mã TOTP cho secret ${secret}`);
    assert.match(actual, /^\d{6}$/);
  }
});

test('generateTOTP() khớp otplib (cùng secret, cùng thời điểm)', () => {
  const secret = generateSecret();
  const expected = authenticator.generate(secret);
  assert.equal(generateTOTP(secret), expected);
});

test('verifyTOTP() nhận mã đúng, loại mã sai', () => {
  const secret = generateSecret();
  const code = generateTOTP(secret);
  assert.equal(verifyTOTP(secret, code), true);
  assert.equal(verifyTOTP(secret, '000000'), false);
  assert.equal(verifyTOTP('', code), false);
  assert.equal(verifyTOTP(secret, ''), false);
  // secret có khoảng trắng vẫn kiểm tra được
  const spaced = secret.match(/.{1,4}/g).join(' ');
  assert.equal(verifyTOTP(spaced, code), true);
});

test('verifyTOTP() chấp nhận mã lệch ±1 chu kỳ (window=1)', () => {
  const secret = generateSecret();
  const counter = Math.floor(Date.now() / 1000 / 30);
  const prev = referenceTotp(secret, counter - 1);
  assert.equal(verifyTOTP(secret, prev), true);
});

test('timeRemaining() nằm trong (0, 30] (otplib trả 30 ngay tại mốc chu kỳ)', () => {
  const r = timeRemaining();
  assert.ok(r > 0 && r <= 30, `timeRemaining=${r}`);
});

test('totpUri() tạo otpauth URI hợp lệ', () => {
  const uri = totpUri('JBSWY3DPEHPK3PXP', 'user@gmail.com');
  assert.ok(uri.startsWith('otpauth://totp/'));
  assert.ok(uri.includes('secret=JBSWY3DPEHPK3PXP'));
});

test('validateSecret() loại ký tự không thuộc base32', () => {
  assert.equal(validateSecret('JBSWY3DPEHPK3PXP'), true);
  assert.equal(validateSecret('jBSWY3dPEHPK3pXp'), true);
  assert.equal(validateSecret('JBSWY3DPEHPK3PX'), false);      // 15 ký tự
  assert.equal(validateSecret('ABC!DEFGHIJKLMNOP'), false);    // có '!'
  assert.equal(validateSecret(''), false);
});
