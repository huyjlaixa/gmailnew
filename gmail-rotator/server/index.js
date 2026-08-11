'use strict';

/**
 * Gmail Password & 2FA Rotator — Server local
 * Express + Socket.IO + Playwright. Chỉ chạy trên máy cá nhân, 100% offline.
 * Không có bất kỳ server trung gian nào: mọi mật khẩu / secret / file xuất
 * chỉ nằm trên ổ cứng máy bạn (thư mục ./data).
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const cors = require('cors');
const { Server } = require('socket.io');
const QRCode = require('qrcode');

const { parseAccounts, mergeAccounts } = require('./parser');
const { generateTOTP, totpUri, timeRemaining } = require('./totp');
const { validatePassword } = require('./password');
const { buildExport } = require('./exporter');
const { RotationEngine } = require('./automation');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const ROOT = path.join(__dirname, '..');
const DATA_DIR = path.join(ROOT, 'data');
const SESSION_FILE = path.join(DATA_DIR, 'session.json');
const PUBLIC_DIR = path.join(ROOT, 'client', 'public');

const DEFAULT_CONFIG = {
  passwordMode: 'auto',        // 'auto' | 'custom'
  customPassword: '',
  autoLength: 16,
  locale: 'en-US',
  exportFormat: 'txt',         // 'txt' | 'txt-code' | 'csv'
};

// ------------------------------------------------------------------ state
let state = {
  accounts: [],      // { email, password, twofaSecret, has2fa, status, result?, error? }
  config: { ...DEFAULT_CONFIG },
  engine: null,
  status: 'idle',    // 'idle' | 'running' | 'paused'
};

function loadSession() {
  try {
    if (fs.existsSync(SESSION_FILE)) {
      const saved = JSON.parse(fs.readFileSync(SESSION_FILE, 'utf8'));
      if (Array.isArray(saved.accounts)) state.accounts = saved.accounts;
      if (saved.config) state.config = { ...DEFAULT_CONFIG, ...saved.config };
    }
  } catch (err) {
    console.error('[session] Không đọc được session.json:', err.message);
  }
}

function saveSession() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const snapshot = {
      accounts: state.accounts.map(({ password, ...rest }) => ({ ...rest, password })),
      config: state.config,
      savedAt: new Date().toISOString(),
    };
    fs.writeFileSync(SESSION_FILE, JSON.stringify(snapshot, null, 2));
  } catch (err) {
    console.error('[session] Không lưu được session.json:', err.message);
  }
}

// ------------------------------------------------------------ app / server
const app = express();
app.use(cors());
app.use(express.json({ limit: '10mb' }));

const httpServer = http.createServer(app);
const io = new Server(httpServer, { cors: { origin: '*' } });

// Emit tới tất cả client đang xem dashboard
function emit(event, payload) {
  io.emit(event, payload);
}

const engine = new RotationEngine({
  log: (level, msg) => { emit('log', { level, msg, ts: Date.now() }); },
  status: (s) => { state.status = s; emit('status', s); },
  accountUpdate: (acc) => {
    const i = state.accounts.findIndex((a) => a.email === acc.email);
    if (i >= 0) state.accounts[i] = { ...state.accounts[i], ...acc };
    else state.accounts.push(acc);
    saveSession();
    emit('account', acc);
  },
  pause: (info) => emit('pause', info),
  resume: (info) => emit('resume', info),
  finished: (summary) => { saveSession(); emit('finished', summary); },
});
state.engine = engine;

// ------------------------------------------------------------- REST API
app.get('/api/health', (_req, res) => res.json({ ok: true, status: state.status }));

app.get('/api/state', (_req, res) => {
  res.json({
    status: state.status,
    config: state.config,
    accounts: state.accounts,
    paused: !!engine._pendingPause,
  });
});

app.post('/api/accounts/import', (req, res) => {
  if (engine.running) return res.status(409).json({ error: 'Đang chạy luân chuyển — hãy dừng trước khi import.' });
  const { text } = req.body || {};
  if (!text || !String(text).trim()) return res.status(400).json({ error: 'Chưa có dữ liệu để import.' });

  const { accounts, errors } = parseAccounts(text);
  if (accounts.length === 0) {
    return res.status(400).json({ error: 'Không phân tích được tài khoản nào.', errors });
  }
  const merged = mergeAccounts(state.accounts, accounts);
  state.accounts = merged.accounts;
  saveSession();
  res.json({ added: merged.added, updated: merged.updated, total: state.accounts.length, errors });
});

app.post('/api/accounts/clear', (_req, res) => {
  if (engine.running) return res.status(409).json({ error: 'Đang chạy — hãy dừng trước.' });
  state.accounts = [];
  saveSession();
  res.json({ ok: true });
});

app.delete('/api/accounts/:email', (req, res) => {
  const email = decodeURIComponent(req.params.email).toLowerCase();
  state.accounts = state.accounts.filter((a) => a.email !== email);
  saveSession();
  res.json({ ok: true });
});

app.post('/api/accounts/:email', (req, res) => {
  const email = decodeURIComponent(req.params.email).toLowerCase();
  const acc = state.accounts.find((a) => a.email === email);
  if (!acc) return res.status(404).json({ error: 'Không tìm thấy tài khoản.' });
  const { password, twofaSecret } = req.body || {};
  if (typeof password === 'string' && password.length >= 4) acc.password = password;
  if (typeof twofaSecret === 'string') {
    acc.twofaSecret = twofaSecret.replace(/\s+/g, '').toUpperCase() || null;
    acc.has2fa = !!acc.twofaSecret;
  }
  acc.status = 'pending';
  acc.result = undefined;
  acc.error = undefined;
  saveSession();
  res.json({ ok: true });
});

app.get('/api/config', (_req, res) => res.json(state.config));

app.post('/api/config', (req, res) => {
  const body = req.body || {};
  const next = { ...state.config };

  if (body.passwordMode === 'auto' || body.passwordMode === 'custom') next.passwordMode = body.passwordMode;
  if (typeof body.customPassword === 'string') next.customPassword = body.customPassword;
  if (Number(body.autoLength) >= 8 && Number(body.autoLength) <= 64) next.autoLength = Number(body.autoLength);
  if (body.locale === 'en-US' || body.locale === 'vi-VN') next.locale = body.locale;
  if (['txt', 'txt-code', 'csv'].includes(body.exportFormat)) next.exportFormat = body.exportFormat;

  if (next.passwordMode === 'custom') {
    const err = validatePassword(next.customPassword);
    if (err) return res.status(400).json({ error: err });
  }
  state.config = next;
  saveSession();
  res.json(state.config);
});

app.post('/api/run', async (req, res) => {
  if (engine.running) return res.status(409).json({ error: 'Đã có một luân chuyển đang chạy.' });
  if (state.config.passwordMode === 'custom') {
    const err = validatePassword(state.config.customPassword);
    if (err) return res.status(400).json({ error: err + ' Vào tab Cấu hình để sửa.' });
  }
  const { emails } = req.body || {};
  let targets = state.accounts;
  if (Array.isArray(emails) && emails.length) {
    const set = new Set(emails.map((e) => String(e).toLowerCase()));
    targets = state.accounts.filter((a) => set.has(a.email));
  }
  if (targets.length === 0) return res.status(400).json({ error: 'Chưa có tài khoản nào để chạy. Hãy import trước.' });

  for (const acc of targets) { acc.status = 'queued'; acc.error = undefined; acc.result = undefined; }
  saveSession();
  res.json({ ok: true, count: targets.length });

  // Chạy nền (không await) — tiến trình đẩy qua Socket.IO
  setImmediate(() => {
    engine.start({ accounts: targets, config: { ...state.config } }).catch((err) => {
      emit('log', { level: 'error', msg: 'Lỗi nền: ' + err.message, ts: Date.now() });
    });
  });
});

app.post('/api/resume', (req, res) => {
  const { secret, note } = req.body || {};
  engine.resume({ secret, note });
  res.json({ ok: true });
});

app.post('/api/stop', (_req, res) => {
  if (engine.running) engine.stop();
  res.json({ ok: true });
});

app.get('/api/export', (req, res) => {
  const format = req.query.format || state.config.exportFormat;
  if (!['txt', 'txt-code', 'csv'].includes(format)) {
    return res.status(400).json({ error: 'Định dạng không hợp lệ: txt | txt-code | csv' });
  }
  const { filename, content } = buildExport(state.accounts
    .filter((a) => a.result && a.result.status === 'success')
    .map((a) => a.result), format);
  res.attachment(filename).send(content);
});

app.get('/api/qr', async (req, res) => {
  const secret = String(req.query.secret || '').replace(/\s+/g, '').toUpperCase();
  const label = String(req.query.label || 'account');
  if (!/^[A-Z2-7]{16,32}$/.test(secret)) {
    return res.status(400).json({ error: 'Secret không hợp lệ.' });
  }
  try {
    const png = await QRCode.toBuffer(totpUri(secret, label), {
      width: 256, margin: 1, errorCorrectionLevel: 'M',
    });
    res.type('png').send(png);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------- static
fs.mkdirSync(path.join(DATA_DIR, 'screenshots'), { recursive: true });
app.use('/screenshots', express.static(path.join(DATA_DIR, 'screenshots')));
app.use(express.static(PUBLIC_DIR));

// ------------------------------------------------------------------ boot
loadSession();

httpServer.listen(PORT, HOST, () => {
  console.log('──────────────────────────────────────────────────');
  console.log('  Gmail Password & 2FA Rotator — server local');
  console.log(`  ► Dashboard : http://localhost:${PORT}`);
  console.log(`  ► Dữ liệu   : ${DATA_DIR} (chỉ trên máy này)`);
  console.log('  100% offline — không có server trung gian.');
  console.log('──────────────────────────────────────────────────');
});

process.on('SIGINT', () => {
  if (engine.running) engine.stop();
  setTimeout(() => process.exit(0), 300);
});
