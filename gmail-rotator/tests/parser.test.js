'use strict';

/**
 * Kiểm tra parser xử lý đúng 2 định dạng:
 *   email:pass
 *   email:pass:2fa
 * (kèm các trường hợp ngoại lệ: dòng trống, comment, mật khẩu chứa ":"…)
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseAccounts, mergeAccounts } = require('../server/parser');

test('phân tích định dạng email:pass', () => {
  const { accounts, errors } = parseAccounts('user1@gmail.com:MatKhau123');
  assert.equal(errors.length, 0);
  assert.equal(accounts.length, 1);
  assert.equal(accounts[0].email, 'user1@gmail.com');
  assert.equal(accounts[0].password, 'MatKhau123');
  assert.equal(accounts[0].twofaSecret, null);
  assert.equal(accounts[0].has2fa, false);
});

test('phân tích định dạng email:pass:2fa', () => {
  const { accounts } = parseAccounts('user2@gmail.com:MatKhau456:ABCDEFGHIJKLMNOP');
  assert.equal(accounts.length, 1);
  assert.equal(accounts[0].email, 'user2@gmail.com');
  assert.equal(accounts[0].password, 'MatKhau456');
  assert.equal(accounts[0].twofaSecret, 'ABCDEFGHIJKLMNOP');
  assert.equal(accounts[0].has2fa, true);
});

test('secret 2FA viết thường / có khoảng trắng được chuẩn hóa', () => {
  const { accounts } = parseAccounts('a@b.com:pass:abcd efgh ijkl mnop');
  assert.equal(accounts[0].twofaSecret, 'ABCDEFGHIJKLMNOP');
});

test('xử lý nhiều dòng, dòng trống, comment, khoảng trắng thừa', () => {
  const text = [
    '',
    '  # đây là comment  ',
    '// comment khác',
    '  user1@gmail.com : pass1  ',
    'user2@x.com:pass2:QRSTUVWXYZ234567',
    '',
    'user3@y.com:pass3',
  ].join('\n');
  const { accounts, errors } = parseAccounts(text);
  assert.equal(errors.length, 0);
  assert.equal(accounts.length, 3);
  assert.equal(accounts[0].email, 'user1@gmail.com');
  assert.equal(accounts[0].password, 'pass1'); // trim
  assert.equal(accounts[1].has2fa, true);
  assert.equal(accounts[2].has2fa, false);
});

test('dòng sai định dạng bị báo lỗi và bỏ qua', () => {
  const text = [
    'khongcodauhaicham',
    ':matkhau',
    'no-at-sign:pass',
    'ok@x.com:pass',
  ].join('\n');
  const { accounts, errors } = parseAccounts(text);
  assert.equal(accounts.length, 1);
  assert.equal(accounts[0].email, 'ok@x.com');
  assert.ok(errors.length >= 3);
});

test('mật khẩu chứa dấu ":" vẫn tách đúng (phân biệt với secret 2FA)', () => {
  // pass chứa ":" nhưng đoạn cuối KHÔNG phải base32 16-32 ký tự → nguyên vẹn pass
  const { accounts } = parseAccounts('user@x.com:abc:def:ghi');
  assert.equal(accounts[0].password, 'abc:def:ghi');
  assert.equal(accounts[0].twofaSecret, null);

  // pass chứa ":" và đoạn cuối đúng base32 16 ký tự → tách làm secret
  const { accounts: acc2 } = parseAccounts('user@x.com:abc:def:QRSTUVWXYZ234567');
  assert.equal(acc2[0].password, 'abc:def');
  assert.equal(acc2[0].twofaSecret, 'QRSTUVWXYZ234567');
});

test('secret 32 ký tự (dạng otplib) được nhận diện', () => {
  const { accounts } = parseAccounts('user@x.com:pass:ABCDEFGHIJKLMNOPQRSTUVWXYZ234567');
  assert.equal(accounts[0].twofaSecret, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567');
  assert.equal(accounts[0].has2fa, true);
});

test('mergeAccounts() thêm mới và cập nhật theo email', () => {
  const existing = [
    { email: 'a@x.com', password: 'old', twofaSecret: null, has2fa: false, status: 'pending' },
  ];
  const incoming = [
    { email: 'a@x.com', password: 'new', twofaSecret: null, has2fa: false },
    { email: 'b@x.com', password: 'pass', twofaSecret: null, has2fa: false },
  ];
  const { accounts, added, updated } = mergeAccounts(existing, incoming);
  assert.equal(added, 1);
  assert.equal(updated, 1);
  assert.equal(accounts.length, 2);
  assert.equal(accounts[0].password, 'new');
  assert.equal(accounts[0].status, 'pending'); // giữ trạng thái cũ khi update
});
