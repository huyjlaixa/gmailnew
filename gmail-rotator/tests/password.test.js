'use strict';

/**
 * Kiểm tra trình sinh mật khẩu ngẫu nhiên (password.js).
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const { generatePassword, validatePassword } = require('../server/password');

test('generatePassword() đúng độ dài và đủ 4 nhóm ký tự', () => {
  const pw = generatePassword(16);
  assert.equal(pw.length, 16);
  assert.match(pw, /[A-Z]/);   // chữ hoa
  assert.match(pw, /[a-z]/);   // chữ thường
  assert.match(pw, /[0-9]/);   // chữ số
  assert.match(pw, /[^A-Za-z0-9]/); // ký tự đặc biệt
});

test('generatePassword() khác nhau giữa các lần', () => {
  assert.notEqual(generatePassword(), generatePassword());
});

test('generatePassword() clamp độ dài 8–64', () => {
  assert.equal(generatePassword(4).length, 8);
  assert.equal(generatePassword(128).length, 64);
  assert.equal(generatePassword(0).length, 16);
});

test('validatePassword() kiểm tra độ dài tối thiểu', () => {
  assert.ok(validatePassword('short'));
  assert.equal(validatePassword('12345678'), null);
});
