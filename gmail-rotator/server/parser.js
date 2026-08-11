'use strict';

/**
 * Parser danh sách tài khoản.
 * Hỗ trợ 2 định dạng (1 dòng / 1 tài khoản):
 *   email:password
 *   email:password:2fa_secret
 * Dòng trống, dòng bắt đầu bằng # hoặc // được bỏ qua.
 */

function parseAccounts(text) {
  const accounts = [];
  const errors = [];
  const lines = String(text || '').split(/\r?\n/);

  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim();
    const lineNo = idx + 1;
    if (!line || line.startsWith('#') || line.startsWith('//')) return;

    const firstColon = line.indexOf(':');
    if (firstColon <= 0) {
      errors.push(`Dòng ${lineNo}: thiếu dấu ":" (cần dạng email:password) — bỏ qua.`);
      return;
    }

    const email = line.slice(0, firstColon).trim().toLowerCase();
    const rest = line.slice(firstColon + 1).trim();

    if (!email || !rest) {
      errors.push(`Dòng ${lineNo}: email hoặc mật khẩu trống — bỏ qua.`);
      return;
    }

    // Tách 2FA secret: đoạn cuối sau dấu ":" nếu là base32 hợp lệ (16–32 ký tự)
    let password = rest;
    let secret = null;
    const lastColon = rest.lastIndexOf(':');
    if (lastColon > 0) {
      const candidate = rest.slice(lastColon + 1).trim();
      const clean = candidate.replace(/\s+/g, '').toUpperCase();
      if (/^[A-Z2-7]{16,32}$/.test(clean)) {
        password = rest.slice(0, lastColon);
        secret = clean;
      }
    }

    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      errors.push(`Dòng ${lineNo}: email không hợp lệ "${email}" — bỏ qua.`);
      return;
    }

    accounts.push({
      email,
      password,
      twofaSecret: secret,     // null nếu chỉ mail:pass
      has2fa: !!secret,
      original: line,
    });
  });

  return { accounts, errors };
}

/** Ghép danh sách mới vào danh sách hiện tại (theo email). */
function mergeAccounts(existing, incoming) {
  const map = new Map(existing.map((a) => [a.email, a]));
  let added = 0;
  let updated = 0;
  for (const acc of incoming) {
    if (map.has(acc.email)) {
      map.set(acc.email, { ...map.get(acc.email), ...acc });
      updated++;
    } else {
      map.set(acc.email, { ...acc, status: 'pending' });
      added++;
    }
  }
  return { accounts: [...map.values()], added, updated };
}

module.exports = { parseAccounts, mergeAccounts };
