'use strict';

/**
 * Xuất kết quả ra file .txt / .csv.
 *   - txt      : email:password:2fa_secret
 *   - txt-code : email:password:2fa_secret:2fa_code
 *   - csv      : chi tiết kèm ngày giờ đổi mật khẩu
 */

function csvEscape(v) {
  const s = String(v ?? '');
  return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}

function buildExport(results, format = 'txt') {
  const stamp = new Date().toISOString().replace(/T/, ' ').slice(0, 19) + ' UTC';
  const header = `# Gmail Rotator — xuất ${stamp}\n# Định dạng: ${format}\n`;

  if (format === 'csv') {
    const lines = [
      ['email', 'status', 'password', '2fa_secret', '2fa_code', 'changed_at', 'note'].map(csvEscape).join(','),
    ];
    for (const r of results) {
      lines.push([
        r.email,
        r.status || 'error',
        r.newPassword || '',
        r.twofaSecret || '',
        r.totpCode || '',
        r.changedAt || '',
        r.error || r.note || '',
      ].map(csvEscape).join(','));
    }
    return { filename: `gmail-rotator-${Date.now()}.csv`, content: header + lines.join('\n') + '\n' };
  }

  const lines = [];
  for (const r of results) {
    if (r.status !== 'success') continue;
    const pass = r.newPassword || '';
    const secret = r.twofaSecret || '';
    if (format === 'txt-code') {
      lines.push(`${r.email}:${pass}:${secret}:${r.totpCode || ''}`);
    } else {
      lines.push(`${r.email}:${pass}:${secret}`);
    }
  }
  const ext = format === 'txt-code' ? 'txt' : 'txt';
  return { filename: `gmail-rotator-${Date.now()}.${ext}`, content: header + lines.join('\n') + '\n' };
}

module.exports = { buildExport };
