'use strict';

/* ════════════════════════════════════════════════════════════════════
   Gmail Password & 2FA Rotator — Frontend logic
   Socket.IO thời gian thực · Live TOTP (WebCrypto, chạy 100% offline)
   ════════════════════════════════════════════════════════════════════ */

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => [...document.querySelectorAll(sel)];

const STATE = {
  status: 'idle',
  config: null,
  accounts: [],
};

/* ------------------------------ utils ------------------------------ */
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleString('vi-VN', { dateStyle: 'short', timeStyle: 'medium' });
}

function mask(v) {
  if (!v) return '—';
  if (v.length <= 6) return '•'.repeat(v.length);
  return v.slice(0, 2) + '••••••' + v.slice(-2);
}

let toastTimer = null;
function toast(msg, type = 'ok') {
  const t = $('#toast');
  t.textContent = msg;
  t.className = `toast ${type}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), 3400);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  toast('Đã sao chép vào clipboard.');
}

/* ------------------------- Live TOTP (local) ------------------------ */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function b32decode(s) {
  s = s.replace(/\s+/g, '').toUpperCase().replace(/=+$/, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of s) {
    const idx = B32.indexOf(ch);
    if (idx < 0) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

async function totpAt(secret, counter) {
  const keyBytes = b32decode(secret);
  if (!keyBytes || keyBytes.length < 10) return null;
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) { msg[i] = c & 0xff; c = Math.floor(c / 256); }
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  const off = sig[sig.length - 1] & 0x0f;
  const code = (((sig[off] & 0x7f) << 24) | ((sig[off + 1] & 0xff) << 16) |
    ((sig[off + 2] & 0xff) << 8) | (sig[off + 3] & 0xff)) % 1000000;
  return String(code).padStart(6, '0');
}

const totpCache = new Map(); // secret -> { code, at }

async function liveTotp(secret) {
  const now = Math.floor(Date.now() / 1000);
  const counter = Math.floor(now / 30);
  const hit = totpCache.get(secret);
  if (hit && hit.at === counter) return hit.code;
  const code = await totpAt(secret, counter);
  totpCache.set(secret, { code, at: counter });
  return code;
}

/* ----------------------------- render ------------------------------ */
function statusBadge(s) {
  const map = {
    pending: ['sb-pending', 'Chờ'],
    queued: ['sb-queued', 'Xếp hàng'],
    running: ['sb-running', 'Đang chạy'],
    success: ['sb-success', 'Thành công'],
    error: ['sb-error', 'Lỗi'],
  };
  const [cls, label] = map[s] || ['sb-pending', s || '—'];
  return `<span class="status-badge ${cls}">${label}</span>`;
}

function accountRow(a) {
  const r = a.result;
  const newPw = r && r.newPassword ? r.newPassword : a.password;
  const secret = (r && r.twofaSecret) || a.twofaSecret || '';
  const status = a.status || 'pending';

  return `
  <tr data-email="${esc(a.email)}">
    <td><b>${esc(a.email)}</b>
      ${a.has2fa ? '<div class="small accent-text">2FA sẵn sàng</div>' : '<div class="small muted">chưa có 2FA</div>'}
    </td>
    <td>${statusBadge(status)}
      ${a.error ? `<div class="small err-text" title="${esc(a.error)}">${esc(a.error.slice(0, 60))}</div>` : ''}
    </td>
    <td class="mono pw-cell" data-secret-show="0">${esc(mask(newPw))}
      <div class="row-gap" style="margin-top:4px">
        <button class="icon-btn pw-toggle" data-email="${esc(a.email)}">👁</button>
        <button class="icon-btn pw-copy" data-email="${esc(a.email)}" title="Sao chép mật khẩu">📋</button>
      </div>
    </td>
    <td class="secret-cell">
      <span class="mono sec-val" data-email="${esc(a.email)}">${secret ? esc(mask(secret)) : '<span class="muted">—</span>'}</span>
      ${secret ? `
        <button class="icon-btn sec-toggle" data-email="${esc(a.email)}" title="Hiện/ẩn secret">👁</button>
        <button class="icon-btn sec-copy" data-email="${esc(a.email)}" title="Sao chép secret">📋</button>
        <button class="icon-btn sec-qr" data-email="${esc(a.email)}" title="Hiện QR code">▦</button>` : ''}
    </td>
    <td>
      ${secret ? `
        <div class="totp-cell">
          <span class="totp-code-mini" data-secret="${esc(secret)}">······</span>
          <span class="mini-countdown"><svg viewBox="0 0 30 30">
            <circle class="bg" cx="15" cy="15" r="12"></circle>
            <circle class="fg" cx="15" cy="15" r="12" data-ring></circle>
          </svg><span data-seconds>30</span></span>
        </div>` : '<span class="muted small">—</span>'}
    </td>
    <td class="small muted">${r && r.changedAt ? fmtTime(r.changedAt) : '—'}</td>
    <td>
      <div class="row-actions">
        <button class="icon-btn row-edit" data-email="${esc(a.email)}" title="Sửa thủ công">✏️</button>
        <button class="icon-btn danger row-del" data-email="${esc(a.email)}" title="Xóa khỏi danh sách">🗑</button>
      </div>
    </td>
  </tr>`;
}

function renderAccounts() {
  const q = ($('#filterInput').value || '').toLowerCase();
  const fs = $('#filterStatus').value;
  const list = STATE.accounts.filter((a) => {
    if (q && !a.email.toLowerCase().includes(q)) return false;
    if (fs && (a.status || 'pending') !== fs) return false;
    return true;
  });

  const body = $('#accountsBody');
  if (list.length === 0) {
    body.innerHTML = `<tr class="empty-row"><td colspan="7" class="muted">${
      STATE.accounts.length === 0 ? 'Chưa có tài khoản nào — import phía trên để bắt đầu.' : 'Không có tài khoản khớp bộ lọc.'}</td></tr>`;
  } else {
    body.innerHTML = list.map(accountRow).join('');
  }

  $('#accCount').textContent = STATE.accounts.length;
  $('#statTotal').textContent = STATE.accounts.length;
  $('#statPending').textContent = STATE.accounts.filter((a) => !a.result || a.status === 'pending' || a.status === 'queued').length;
  $('#statOk').textContent = STATE.accounts.filter((a) => a.result && a.result.status === 'success').length;
  $('#statErr').textContent = STATE.accounts.filter((a) => a.result && a.result.status === 'error' || a.status === 'error').length;
  $('#stat2fa').textContent = STATE.accounts.filter((a) => a.has2fa || (a.result && a.result.has2fa)).length;

  renderLiveList();
}

function renderLiveList() {
  const wrap = $('#liveList');
  const withSecret = STATE.accounts.filter((a) => a.twofaSecret || (a.result && a.result.twofaSecret));
  if (withSecret.length === 0) {
    wrap.innerHTML = '<div class="muted small">Chưa có tài khoản nào có 2FA Secret.</div>';
    return;
  }
  wrap.innerHTML = withSecret.map((a) => {
    const secret = (a.result && a.result.twofaSecret) || a.twofaSecret;
    return `<div class="live-item">
      <span class="mono small">${esc(a.email)}</span>
      <span class="row-gap">
        <span class="totp-code-mini" data-secret="${esc(secret)}">······</span>
        <span class="mini-countdown"><svg viewBox="0 0 30 30">
          <circle class="bg" cx="15" cy="15" r="12"></circle>
          <circle class="fg" cx="15" cy="15" r="12" data-ring></circle>
        </svg><span data-seconds>30</span></span>
      </span>
    </div>`;
  }).join('');
}

/* Tick mỗi giây: cập nhật mọi mã TOTP + vòng đếm ngược */
async function tickTotp() {
  const now = Date.now();
  const secondsLeft = 30 - (Math.floor(now / 1000) % 30);
  const fraction = secondsLeft / 30;

  for (const el of $$('.totp-code-mini[data-secret]')) {
    const code = await liveTotp(el.dataset.secret);
    if (code) el.textContent = code;
  }
  for (const ring of $$('circle[data-ring]')) {
    const C = 2 * Math.PI * 12;
    ring.style.strokeDasharray = C;
    ring.style.strokeDashoffset = C * (1 - fraction);
  }
  for (const s of $$('[data-seconds]')) s.textContent = secondsLeft;

  // generator tab
  const genSecret = $('#genSecret').value.trim();
  if (genSecret) {
    const code = await liveTotp(genSecret);
    if (code) {
      $('#genCode').textContent = code;
      const C = 2 * Math.PI * 28;
      const fg = $('#ringFg');
      fg.style.strokeDasharray = C;
      fg.style.strokeDashoffset = C * (1 - fraction);
      $('#genSeconds').textContent = secondsLeft;
    }
  }
}

/* --------------------------- pause banner --------------------------- */
let pauseInfo = null;

function showPause(info) {
  pauseInfo = info;
  $('#pauseTitle').textContent = info.title || 'Đang tạm dừng';
  $('#pauseMessage').textContent = info.message || '';
  $('#pauseAccount').textContent = info.email ? `Tài khoản: ${info.email}` : '';
  $('#pauseShotWrap').classList.toggle('hidden', !info.screenshot);
  if (info.screenshot) $('#pauseShot').src = `/screenshots/${info.screenshot}`;
  $('#secretInputWrap').classList.toggle('hidden', !info.expectSecret);
  $('#pauseSecret').value = '';
  $('#pauseBanner').classList.remove('hidden');
}

function hidePause() {
  $('#pauseBanner').classList.add('hidden');
  pauseInfo = null;
}

/* ----------------------------- socket io ---------------------------- */
const socket = io({ reconnectionAttempts: 30 });

socket.on('connect', () => {
  $('#conn').className = 'conn on';
  $('#connText').textContent = 'Đã kết nối (local)';
  refreshState();
});

socket.on('disconnect', () => {
  $('#conn').className = 'conn off';
  $('#connText').textContent = 'Mất kết nối';
});

socket.on('log', (entry) => appendLog(entry));

socket.on('status', (s) => setStatus(s));

socket.on('account', (acc) => {
  const i = STATE.accounts.findIndex((a) => a.email === acc.email);
  if (i >= 0) STATE.accounts[i] = { ...STATE.accounts[i], ...acc };
  renderAccounts();
});

socket.on('pause', (info) => showPause(info));

socket.on('resume', () => hidePause());

socket.on('finished', (summary) => {
  hidePause();
  renderAccounts();
  const ok = (summary.results || []).filter((r) => r.status === 'success').length;
  const err = (summary.results || []).length - ok;
  toast(`Hoàn tất: ${ok} thành công${err ? `, ${err} lỗi` : ''} — bấm "Tải .txt" để xuất file.`, err ? 'err' : 'ok');
});

/* ------------------------------ status ------------------------------ */
function setStatus(s) {
  STATE.status = s;
  const pill = $('#statusPill');
  pill.dataset.status = s;
  const text = { idle: 'Sẵn sàng', running: 'Đang chạy', paused: 'Tạm dừng' }[s] || s;
  $('#statusText').textContent = text;
  const busy = s !== 'idle';
  $('#runBtn').disabled = busy;
  $('#runFailBtn').disabled = busy;
}

/* ------------------------------- state ------------------------------ */
async function refreshState() {
  try {
    const res = await fetch('/api/state');
    const data = await res.json();
    STATE.accounts = data.accounts || [];
    STATE.config = data.config;
    setStatus(data.status);
    applyConfigForm();
    renderAccounts();
  } catch (err) {
    $('#conn').className = 'conn off';
    $('#connText').textContent = 'Không kết nối được server';
  }
}

function applyConfigForm() {
  const c = STATE.config;
  if (!c) return;
  $$('input[name="pwMode"]').forEach((r) => { r.checked = r.value === c.passwordMode; });
  $('#customPw').value = c.customPassword || '';
  $('#autoLen').value = String(c.autoLength);
  $('#localeSel').value = c.locale;
  $$('input[name="exportFmt"]').forEach((r) => { r.checked = r.value === c.exportFormat; });
}

/* ------------------------------- logs ------------------------------- */
function appendLog({ level, msg, ts }) {
  const box = $('#logBox');
  const wasAtBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
  const t = new Date(ts || Date.now()).toLocaleTimeString('vi-VN', { hour12: false });
  const div = document.createElement('div');
  div.className = `log-line log-${level || 'info'}`;
  div.innerHTML = `<span class="log-time">${t}</span><span>${esc(msg)}</span>`;
  box.appendChild(div);
  while (box.children.length > 1200) box.removeChild(box.firstChild);
  if (wasAtBottom) box.scrollTop = box.scrollHeight;
}

/* ------------------------------ actions ----------------------------- */
async function api(path, opts) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Lỗi HTTP ${res.status}`);
  return data;
}

async function importAccounts() {
  const text = $('#importText').value;
  if (!text.trim()) return toast('Dán hoặc nhập danh sách tài khoản trước.', 'err');
  try {
    const data = await api('/api/accounts/import', { method: 'POST', body: JSON.stringify({ text }) });
    $('#importSummary').className = 'import-summary';
    $('#importSummary').innerHTML =
      `✅ Thêm <b>${data.added}</b> tài khoản mới, cập nhật <b>${data.updated}</b> tài khoản đã có. Tổng: <b>${data.total}</b>.`;
    if (data.errors && data.errors.length) {
      $('#importErrors').className = 'import-errors';
      $('#importErrors').innerHTML = data.errors.map((e) => `<div>⚠ ${esc(e)}</div>`).join('');
    } else {
      $('#importErrors').className = 'import-errors hidden';
    }
    await refreshState();
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function runRotation(mode) {
  try {
    let emails;
    if (mode === 'fail') {
      emails = STATE.accounts
        .filter((a) => (a.status === 'error') || !a.result || (a.result && a.result.status !== 'success'))
        .map((a) => a.email);
    }
    const data = await api('/api/run', { method: 'POST', body: JSON.stringify({ emails }) });
    toast(`Đã bắt đầu luân chuyển ${data.count} tài khoản. Theo dõi cửa sổ trình duyệt Chromium!`);
    setStatus('running');
    await refreshState();
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function resumeRotation() {
  const payload = { note: '' };
  if ($('#secretInputWrap').classList.contains('hidden') === false) {
    payload.secret = $('#pauseSecret').value;
  }
  try {
    await api('/api/resume', { method: 'POST', body: JSON.stringify(payload) });
    hidePause();
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function stopRotation() {
  try {
    await api('/api/stop', { method: 'POST' });
    hidePause();
    toast('Đã gửi lệnh dừng.');
  } catch (err) {
    toast(err.message, 'err');
  }
}

async function downloadExport(format) {
  try {
    const res = await fetch(`/api/export?format=${format}`);
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      throw new Error(d.error || 'Không xuất được file');
    }
    const blob = await res.blob();
    const cd = res.headers.get('content-disposition') || '';
    const m = cd.match(/filename="?([^";]+)"?/);
    const name = m ? m[1] : `gmail-rotator-${Date.now()}.txt`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = name; a.click();
    URL.revokeObjectURL(url);
    toast(`Đã tải ${name}`);
  } catch (err) {
    toast(err.message, 'err');
  }
}

/* ---------------------------- edit modal ---------------------------- */
function openEditModal(email) {
  const a = STATE.accounts.find((x) => x.email === email);
  if (!a) return;
  const modal = document.createElement('div');
  modal.className = 'modal';
  modal.innerHTML = `
    <div class="modal-card glass">
      <button class="modal-close">✕</button>
      <h2>✏️ Sửa thủ công</h2>
      <p class="muted small">${esc(a.email)}</p>
      <div class="form-grid" style="grid-template-columns:1fr;margin:14px 0">
        <label class="field"><span>Mật khẩu hiện tại (để đăng nhập lại lần sau)</span>
          <input id="editPw" type="text" value="${esc(a.password || '')}" autocomplete="off" /></label>
        <label class="field"><span>2FA Secret (để trống nếu chưa có)</span>
          <input id="editSec" type="text" value="${esc(a.twofaSecret || '')}" placeholder="ABCD EFGH IJKL MNOP" autocomplete="off" /></label>
      </div>
      <div class="row-between">
        <button class="btn btn-danger-ghost" id="editDel">🗑 Xóa</button>
        <button class="btn btn-primary" id="editSave">💾 Lưu</button>
      </div>
    </div>`;
  document.body.appendChild(modal);
  modal.querySelector('.modal-close').onclick = () => modal.remove();
  modal.onclick = (e) => { if (e.target === modal) modal.remove(); };

  modal.querySelector('#editSave').onclick = async () => {
    try {
      await api(`/api/accounts/${encodeURIComponent(email)}`, {
        method: 'POST',
        body: JSON.stringify({
          password: modal.querySelector('#editPw').value,
          twofaSecret: modal.querySelector('#editSec').value,
        }),
      });
      modal.remove();
      await refreshState();
      toast('Đã lưu thay đổi.');
    } catch (err) { toast(err.message, 'err'); }
  };
  modal.querySelector('#editDel').onclick = async () => {
    try {
      await api(`/api/accounts/${encodeURIComponent(email)}`, { method: 'DELETE' });
      modal.remove();
      await refreshState();
      toast('Đã xóa tài khoản.');
    } catch (err) { toast(err.message, 'err'); }
  };
}

/* ----------------------------- QR modal ----------------------------- */
function openQr(email) {
  const a = STATE.accounts.find((x) => x.email === email);
  const secret = (a.result && a.result.twofaSecret) || a.twofaSecret;
  if (!secret) return;
  $('#qrLabel').textContent = email;
  $('#qrImg').src = `/api/qr?secret=${encodeURIComponent(secret)}&label=${encodeURIComponent(email)}`;
  $('#qrModal').classList.remove('hidden');
  $('#qrCopy').onclick = () => copyText(secret);
}

/* ---------------------------- delegation ---------------------------- */
document.addEventListener('click', async (e) => {
  const del = e.target.closest('.row-del');
  if (del) {
    if (!confirm(`Xóa ${del.dataset.email} khỏi danh sách?`)) return;
    try {
      await api(`/api/accounts/${encodeURIComponent(del.dataset.email)}`, { method: 'DELETE' });
      await refreshState();
    } catch (err) { toast(err.message, 'err'); }
    return;
  }
  const edit = e.target.closest('.row-edit');
  if (edit) { openEditModal(edit.dataset.email); return; }

  const pwToggle = e.target.closest('.pw-toggle');
  if (pwToggle) {
    const row = pwToggle.closest('tr');
    const a = STATE.accounts.find((x) => x.email === pwToggle.dataset.email);
    const cell = row.querySelector('.pw-cell');
    if (cell.dataset.secretShow === '1') {
      cell.dataset.secretShow = '0';
      cell.childNodes[0].textContent = a.result && a.result.newPassword ? a.result.newPassword : a.password;
    } else {
      cell.dataset.secretShow = '1';
      cell.childNodes[0].textContent = mask(a.result && a.result.newPassword ? a.result.newPassword : a.password);
    }
    return;
  }
  const pwCopy = e.target.closest('.pw-copy');
  if (pwCopy) {
    const a = STATE.accounts.find((x) => x.email === pwCopy.dataset.email);
    copyText((a.result && a.result.newPassword) || a.password || '');
    return;
  }
  const secToggle = e.target.closest('.sec-toggle');
  if (secToggle) {
    const a = STATE.accounts.find((x) => x.email === secToggle.dataset.email);
    const secret = (a.result && a.result.twofaSecret) || a.twofaSecret;
    const span = document.querySelector(`.sec-val[data-email="${CSS.escape(a.email)}"]`);
    if (span.dataset.show === '1') { span.dataset.show = '0'; span.textContent = mask(secret); }
    else { span.dataset.show = '1'; span.textContent = secret; }
    return;
  }
  const secCopy = e.target.closest('.sec-copy');
  if (secCopy) {
    const a = STATE.accounts.find((x) => x.email === secCopy.dataset.email);
    copyText((a.result && a.result.twofaSecret) || a.twofaSecret || '');
    return;
  }
  const secQr = e.target.closest('.sec-qr');
  if (secQr) { openQr(secQr.dataset.email); return; }
});

/* ------------------------------- boot ------------------------------- */
function bindEvents() {
  $('#runBtn').onclick = () => runRotation('all');
  $('#runFailBtn').onclick = () => runRotation('fail');
  $('#importBtn').onclick = importAccounts;
  $('#resumeBtn').onclick = resumeRotation;
  $('#stopBtn').onclick = stopRotation;
  $('#exportTxtBtn').onclick = () => downloadExport('txt');
  $('#exportTxtCodeBtn').onclick = () => downloadExport('txt-code');
  $('#exportCsvBtn').onclick = () => downloadExport('csv');
  $('#clearBtn').onclick = async () => {
    if (!confirm('Xóa toàn bộ danh sách tài khoản?')) return;
    try { await api('/api/accounts/clear', { method: 'POST' }); await refreshState(); }
    catch (err) { toast(err.message, 'err'); }
  };
  $('#clearLogBtn').onclick = () => { $('#logBox').innerHTML = '<div class="muted">Đã xóa nhật ký.</div>'; };
  $('#logLevel').onchange = (e) => {
    const lvl = e.target.value;
    $$('.log-line').forEach((el) => {
      el.style.display = (lvl && !el.classList.contains(`log-${lvl}`)) ? 'none' : '';
    });
  };
  $('#filterInput').oninput = renderAccounts;
  $('#filterStatus').onchange = renderAccounts;
  $('#qrClose').onclick = () => $('#qrModal').classList.add('hidden');
  $('#qrModal').onclick = (e) => { if (e.target === $('#qrModal')) $('#qrModal').classList.add('hidden'); };
  $('#genCopyBtn').onclick = () => {
    const code = $('#genCode').textContent;
    if (code && !code.includes('-')) copyText(code);
  };
  $('#genSecret').oninput = () => {
    const s = $('#genSecret').value.trim();
    $('#genStatus').textContent = s ? 'Đang theo dõi…' : 'Nhập secret để xem mã';
    if (s && !/^[A-Za-z2-7\s]+$/.test(s)) {
      $('#genStatus').textContent = 'Secret không hợp lệ (chỉ gồm A-Z, 2-7)';
    }
  };

  // tabs
  $$('.tab').forEach((tab) => {
    tab.onclick = () => {
      $$('.tab').forEach((t) => t.classList.toggle('active', t === tab));
      $$('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tab.dataset.tab}`));
    };
  });

  // config
  $('#saveConfigBtn').onclick = async () => {
    const mode = document.querySelector('input[name="pwMode"]:checked').value;
    const body = {
      passwordMode: mode,
      customPassword: $('#customPw').value,
      autoLength: Number($('#autoLen').value),
      locale: $('#localeSel').value,
      exportFormat: document.querySelector('input[name="exportFmt"]:checked').value,
    };
    try {
      const c = await api('/api/config', { method: 'POST', body: JSON.stringify(body) });
      STATE.config = c;
      $('#configMsg').className = 'import-summary';
      $('#configMsg').textContent = '✅ Đã lưu cấu hình.';
      setTimeout(() => $('#configMsg').classList.add('hidden'), 3000);
    } catch (err) {
      $('#configMsg').className = 'import-errors';
      $('#configMsg').textContent = '⚠ ' + err.message;
    }
  };

  // live hint cho custom password
  const hint = () => {
    const v = $('#customPw').value;
    const h = $('#customPwHint');
    if (!v) { h.textContent = ''; return; }
    if (v.length < 8) h.textContent = '⚠ Quá ngắn — tối thiểu 8 ký tự.';
    else h.textContent = '✓ Đủ độ dài.';
  };
  $('#customPw').oninput = hint;
  hint();

  // drag & drop file
  const dz = $('#dropZone');
  const fi = $('#fileInput');
  ['dragover', 'dragenter'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add('drag'); }));
  ['dragleave', 'drop'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove('drag'); }));
  dz.addEventListener('drop', (e) => { const f = e.dataTransfer.files[0]; if (f) readFile(f); });
  dz.addEventListener('click', () => fi.click());
  fi.addEventListener('change', () => { if (fi.files[0]) readFile(fi.files[0]); fi.value = ''; });

  function readFile(file) {
    const reader = new FileReader();
    reader.onload = () => {
      $('#importText').value = String(reader.result || '');
      toast(`Đã đọc file ${file.name}. Bấm "Phân tích & thêm".`);
    };
    reader.readAsText(file);
  }
}

bindEvents();
refreshState();
setInterval(tickTotp, 1000);
