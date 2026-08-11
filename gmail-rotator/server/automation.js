'use strict';

/**
 * Động cơ tự động hoá (Playwright Chromium — chế độ hiển thị/headful).
 *
 * Luồng cho từng tài khoản:
 *   1) Đăng nhập accounts.google.com (tự điền mã TOTP nếu có secret)
 *   2) Đổi mật khẩu tại myaccount.google.com/signinoptions/password
 *   3) Bật mới 2FA Authenticator (mail:pass) hoặc thay secret 2FA (mail:pass:2fa)
 *
 * Nguyên tắc chống bot của Google (Botguard/reCAPTCHA):
 *   - Chạy Chromium CÓ GIAO DIỆN (headful) để tối đa độ tin cậy.
 *   - Khi Google yêu cầu xác minh (SMS, điện thoại, CAPTCHA, mã OTP…),
 *     động cơ TẠM DỪNG, chụp ảnh màn hình + gửi thông báo lên UI;
 *     người dùng hoàn tất thủ công trên cửa sổ trình duyệt rồi bấm Tiếp tục.
 *
 * Selector của Google thay đổi theo thời gian → mọi bước đều có fallback
 * "hoàn tất thủ công rồi Resume" để ứng dụng không bao giờ kẹt cứng.
 */

const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');
const { generateTOTP } = require('./totp');
const { generatePassword } = require('./password');

const DATA_DIR = path.join(__dirname, '..', 'data');
const SCREENSHOT_DIR = path.join(DATA_DIR, 'screenshots');

class RotationEngine {
  /**
   * @param {object} emitter  { log(level,msg), status(state), accountUpdate(acc),
   *                           pause(info), resume(info), finished(summary) }
   */
  constructor(emitter) {
    this.emitter = emitter;
    this.browser = null;
    this.running = false;
    this.paused = false;
    this.stopped = false;
    this.results = [];
    this.accounts = [];
    this.config = {};
    this._pendingPause = null; // { resolve }
    this.current = null;       // { account, page }
  }

  // ---------------------------------------------------------------- public

  async start({ accounts, config }) {
    this.running = true;
    this.stopped = false;
    this.paused = false;
    this.accounts = accounts.map((a) => ({ ...a }));
    this.config = config;
    this.results = [];
    fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

    this.log('info', `Bắt đầu luân chuyển cho ${this.accounts.length} tài khoản (chế độ mật khẩu: ${config.passwordMode === 'custom' ? 'tùy chỉnh' : 'ngẫu nhiên'}).`);
    this.emitter.status('running');

    try {
      this.browser = await chromium.launch({
        headless: process.env.HEADLESS === '1',
        args: ['--no-sandbox', '--disable-blink-features=AutomationControlled'],
      });

      for (const account of this.accounts) {
        if (this.stopped) {
          this.log('warn', 'Đã nhận lệnh dừng — bỏ qua các tài khoản còn lại.');
          break;
        }
        await this.processAccount(account);
      }
    } catch (err) {
      let msg = err.message || String(err);
      if (/executable doesn't exist|playwright.*install/i.test(msg)) {
        msg += ' — hãy chạy "npx playwright install chromium" trong thư mục gmail-rotator.';
      }
      this.log('error', `Lỗi động cơ: ${msg}`);
    } finally {
      if (this.browser) {
        try { await this.browser.close(); } catch { /* noop */ }
        this.browser = null;
      }
      // Đưa các tài khoản còn ở trạng thái "queued" về "pending"
      for (const acc of this.accounts) {
        if (acc.status === 'queued') {
          acc.status = 'pending';
          this.emitter.accountUpdate(acc);
        }
      }
      this.running = false;
      this.emitter.status('idle');
      this.emitter.finished({ results: this.results });
      this.log('info', 'Đã hoàn tất. Xem kết quả & xuất file ở tab Tài khoản.');
    }
  }

  /** Tiếp tục sau trạng thái tạm dừng. payload: { secret?, note? } */
  resume(payload = {}) {
    if (this._pendingPause) {
      const resolve = this._pendingPause.resolve;
      this._pendingPause = null;
      this.paused = false;
      this.emitter.resume(payload);
      this.log('info', payload.note ? `Tiếp tục — ghi chú: ${payload.note}` : 'Tiếp tục chạy.');
      resolve(payload);
    }
  }

  /** Dừng toàn bộ luân chuyển. */
  stop() {
    this.stopped = true;
    this.resume({ stopped: true });
  }

  // ------------------------------------------------------------- một account

  async processAccount(account) {
    const ctx = await this.browser.newContext({
      locale: this.config.locale || 'en-US',
      timezoneId: 'UTC',
      viewport: { width: 1280, height: 900 },
    });
    await ctx.addInitScript(() => {
      Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
    });
    const page = await ctx.newPage();
    page.on('dialog', (d) => d.accept().catch(() => {}));
    this.current = { account, page };

    account.status = 'running';
    account.steps = [];
    this.emitter.accountUpdate(account);
    this.log('info', `▶ ${account.email} — bắt đầu (${account.has2fa ? 'đã có 2FA' : 'chưa có 2FA'}).`);

    try {
      await this.step(page, 'Đăng nhập', () => this.login(page, account));

      const newPassword = this.config.passwordMode === 'custom'
        ? String(this.config.customPassword || '')
        : generatePassword(this.config.autoLength || 16);
      if (!newPassword || newPassword.length < 8) {
        throw new Error('Mật khẩu tùy chỉnh không hợp lệ (tối thiểu 8 ký tự). Vào Cấu hình để sửa.');
      }

      await this.step(page, 'Đổi mật khẩu', () => this.changePassword(page, account, newPassword));

      const twofa = await this.step(page, '2FA Authenticator', () =>
        this.setupTwoFA(page, account));

      const secret = twofa.secret || account.twofaSecret || '';
      const result = {
        email: account.email,
        oldPassword: account.password,
        newPassword,
        twofaSecret: secret,
        has2fa: !!secret,
        totpCode: secret ? generateTOTP(secret) : '',
        changedAt: new Date().toISOString(),
        status: 'success',
        note: twofa.note || '',
      };
      account.result = result;
      account.status = 'success';
      this.results.push(result);
      this.emitter.accountUpdate(account);
      this.log('success', `✔ ${account.email} — thành công. Mật khẩu & 2FA đã được cập nhật.`);
    } catch (err) {
      account.status = 'error';
      account.error = err.message;
      this.results.push({
        email: account.email,
        status: 'error',
        error: err.message,
        changedAt: new Date().toISOString(),
      });
      this.emitter.accountUpdate(account);
      this.log('error', `✘ ${account.email} — lỗi: ${err.message}`);
    } finally {
      await ctx.close().catch(() => {});
      this.current = null;
    }
  }

  async step(page, name, fn) {
    this.log('info', `— Bước: ${name}`);
    const t0 = Date.now();
    const result = await fn();
    this.log('info', `✓ ${name} xong (${((Date.now() - t0) / 1000).toFixed(1)}s).`);
    return result;
  }

  // ----------------------------------------------------------------- đăng nhập

  async login(page, account) {
    await page.goto('https://accounts.google.com', { waitUntil: 'domcontentloaded', timeout: 60000 });
    await page.waitForSelector('#identifierId', { timeout: 60000 });
    await page.fill('#identifierId', account.email);
    await page.click('#identifierNext');
    this.log('info', `[${account.email}] Đã nhập email, chờ màn hình mật khẩu…`);

    await page.waitForSelector('input[type="password"]', { timeout: 90000 });
    await page.fill('input[type="password"]', account.password);
    await page.click('#passwordNext');
    this.log('info', `[${account.email}] Đã nhập mật khẩu, chờ xác thực…`);

    await this.waitAfterPassword(page, account);
  }

  /** Chờ kết quả sau khi bấm "Next" mật khẩu: mã TOTP / xác minh bổ sung / thành công. */
  async waitAfterPassword(page, account) {
    const deadline = Date.now() + 90000;
    while (Date.now() < deadline) {
      const url = page.url();

      // 1) Ô nhập mã 6 số (TOTP hoặc OTP gửi về điện thoại)
      const totpInput = page.locator('#totpPin, input[type="tel"], input[autocomplete="one-time-code"]').first();
      if (await totpInput.isVisible().catch(() => false)) {
        if (account.twofaSecret) {
          const code = generateTOTP(account.twofaSecret);
          this.log('info', `[${account.email}] Nhập mã TOTP ${code} từ secret hiện có.`);
          await totpInput.fill(code);
          await page.keyboard.press('Enter');
          await this.waitForLoginSuccess(page);
          return;
        }
        await this.pause(page,
          'Google yêu cầu nhập mã xác minh 6 số nhưng tài khoản chưa có 2FA Secret.\n' +
          '👉 Nhập mã (SMS / recovery code / mã từ app xác thực) ngay trên cửa sổ trình duyệt, rồi nhấn Tiếp tục.',
          'Cần mã xác minh 2FA');
        if (this.stopped) throw new Error('Đã dừng bởi người dùng');
      }

      // 2) Màn hình "Verify it's you" / xác minh bổ sung
      const verifyHeading = page.getByRole('heading', { name: /verify it.s you|security check|xác minh/i }).first();
      if (await verifyHeading.isVisible().catch(() => false)) {
        await this.pause(page,
          'Google yêu cầu xác minh bổ sung ("Verify it’s you").\n' +
          '👉 Chọn phương thức (điện thoại, mã dự phòng…) và hoàn tất trên cửa sổ trình duyệt, rồi nhấn Tiếp tục.',
          'Xác minh bổ sung');
        if (this.stopped) throw new Error('Đã dừng bởi người dùng');
      }

      // 3) Đã đăng nhập thành công
      if (/myaccount\.google\.com/.test(url) || /mail\.google\.com/.test(url)) return;
      if (/accounts\.google\.com\/(list|signout|accountchooser)/.test(url)) return;

      await page.waitForTimeout(1500);
    }
    await this.pause(page,
      'Không xác định được trạng thái sau đăng nhập.\n👉 Kiểm tra cửa sổ trình duyệt, hoàn tất thủ công nếu cần, rồi nhấn Tiếp tục.',
      'Sau đăng nhập');
    if (this.stopped) throw new Error('Đã dừng bởi người dùng');
  }

  async waitForLoginSuccess(page) {
    const deadline = Date.now() + 45000;
    while (Date.now() < deadline) {
      const url = page.url();
      if (/myaccount\.google\.com/.test(url) || /mail\.google\.com/.test(url)) return;
      if (/accounts\.google\.com\/(list|signout|accountchooser)/.test(url)) return;

      // Màn hình "Verify it's you" xuất hiện sau khi nhập TOTP → dừng cho xác minh thủ công
      const verifyHeading = page.getByRole('heading', { name: /verify it.s you|security check|không.*(bạn|em)|xác minh/i }).first();
      if (await verifyHeading.isVisible().catch(() => false)) {
        await this.pause(page,
          'Google yêu cầu xác minh bổ sung sau khi nhập mã.\n👉 Hoàn tất xác minh trên cửa sổ trình duyệt (điện thoại / mã dự phòng…), rồi nhấn Tiếp tục.',
          'Xác minh bổ sung');
        if (this.stopped) throw new Error('Đã dừng bởi người dùng');
      }
      await page.waitForTimeout(1200);
    }
  }

  // ------------------------------------------------------------ đổi mật khẩu

  async changePassword(page, account, newPassword) {
    await page.goto('https://myaccount.google.com/signinoptions/password', {
      waitUntil: 'domcontentloaded', timeout: 60000,
    });
    await this.sleep(1800);

    // Bước 1: xác nhận lại mật khẩu hiện tại (nếu Google hỏi)
    const reauthHeading = page.getByRole('heading', { name: /confirm your password|re-enter|nhập lại|mật khẩu hiện tại/i }).first();
    const pwInput = page.locator('input[name="password"]').first();
    if (await reauthHeading.isVisible().catch(() => false) && await pwInput.isVisible().catch(() => false)) {
      this.log('info', `[${account.email}] Xác nhận lại mật khẩu hiện tại.`);
      await pwInput.fill(account.password);
      await this.clickPrimary(page);
      await page.waitForLoadState('domcontentloaded', { timeout: 30000 }).catch(() => {});
      await this.sleep(1500);
    }

    // Bước 2: form mật khẩu mới (có thể là form gộp 1 màn hình)
    const newPw = page.locator('input[name="password"]').first();
    const confirm = page.locator('input[name="confirmPassword"]').first();

    if (!(await newPw.isVisible().catch(() => false))) {
      await this.pause(page,
        'Chưa thấy biểu mẫu nhập mật khẩu mới.\n👉 Điền mật khẩu mới: "' + newPassword + '" và xác nhận ngay trên cửa sổ trình duyệt (bấm Change password / Đổi mật khẩu), rồi nhấn Tiếp tục.',
        'Đổi mật khẩu — thao tác thủ công');
      if (this.stopped) throw new Error('Đã dừng bởi người dùng');
    }

    await newPw.fill(newPassword);
    this.log('info', `[${account.email}] Đã nhập mật khẩu mới.`);
    if (await confirm.isVisible().catch(() => false)) {
      await confirm.fill(newPassword);
    }

    // Nút submit: "Change password" / "Đổi mật khẩu"
    const btn = page.getByRole('button', { name: /change password|đổi mật khẩu/i }).first();
    if (await btn.isVisible().catch(() => false)) {
      await btn.click();
    } else {
      await page.keyboard.press('Enter');
    }

    // Bước 3: chờ xác nhận thành công hoặc challenge
    await this.sleep(3000);
    const successText = page.getByText(/password has been changed|mật khẩu.*(đã|được).*(đổi|thay đổi)|password.*changed/i).first();
    if (await successText.isVisible().catch(() => false)) {
      this.log('success', `[${account.email}] Xác nhận: mật khẩu đã được đổi.`);
      return;
    }

    // Chưa xác nhận → có thể gặp "Verify it's you" hoặc form lỗi
    const verifyHeading = page.getByRole('heading', { name: /verify it.s you|security check|không.*(bạn|em)/i }).first();
    if (await verifyHeading.isVisible().catch(() => false)) {
      await this.pause(page,
        'Google yêu cầu xác minh bổ sung trước khi đổi mật khẩu.\n👉 Hoàn tất xác minh trên cửa sổ trình duyệt, sau đó nhấn Tiếp tục.',
        'Xác minh bổ sung');
      if (this.stopped) throw new Error('Đã dừng bởi người dùng');
    } else {
      await this.pause(page,
        'Trang đổi mật khẩu chưa xác nhận thành công.\n👉 Kiểm tra cửa sổ trình duyệt (có thể cần nhập lại mật khẩu mới hoặc có lỗi validate), rồi nhấn Tiếp tục.',
        'Sau đổi mật khẩu');
      if (this.stopped) throw new Error('Đã dừng bởi người dùng');
    }
  }

  // --------------------------------------------------------------------- 2FA

  async setupTwoFA(page, account) {
    await page.goto('https://myaccount.google.com/signinoptions/two-step-verification', {
      waitUntil: 'domcontentloaded', timeout: 60000,
    });
    await this.sleep(2000);

    const getStarted = page.getByRole('button', { name: /get started|bắt đầu/i }).first();
    if (await getStarted.isVisible().catch(() => false)) {
      this.log('info', `[${account.email}] 2FA chưa bật — tiến hành BẬT MỚI Authenticator.`);
      return this.enableTwoFA(page, account);
    }
    this.log('info', `[${account.email}] 2FA đã bật — tiến hành THAY secret Authenticator.`);
    return this.replaceTwoFA(page, account);
  }

  /** Bật 2FA mới cho tài khoản chỉ có mail:pass. */
  async enableTwoFA(page, account) {
    await this.clickByText(page, /get started|bắt đầu/i, 15000);

    // Có thể Google hỏi lại mật khẩu
    const pwInput = page.locator('input[name="password"]').first();
    if (await pwInput.isVisible().catch(() => false)) {
      await pwInput.fill(account.password);
      await this.clickPrimary(page);
      await this.sleep(1500);
    }

    // Google luôn yêu cầu thêm số điện thoại trước khi chọn Authenticator
    await this.pause(page,
      'Google yêu cầu thêm SỐ ĐIỆN THOẠI trước khi bật Xác minh 2 bước.\n' +
      '👉 Nhập số điện thoại, nhận và nhập mã SMS ngay trên cửa sổ trình duyệt, rồi nhấn Tiếp tục.',
      'Thêm số điện thoại (SMS)');
    if (this.stopped) throw new Error('Đã dừng bởi người dùng');

    // Sau khi xác minh điện thoại: "Choose another option" → Authenticator app
    await this.clickByText(page, /choose another option|try another way|use another option|chọn cách khác|dùng cách khác/i, 20000, false);
    await this.clickByText(page, /authenticator app|ứng dụng xác thực/i, 20000, false);
    await this.clickByText(page, /set up|thiết lập|continue|tiếp tục/i, 20000, false);

    const { secret, note } = await this.captureSecretAndConfirm(page, account);
    return { secret, note: 'Đã bật mới 2FA Authenticator. ' + (note || '') };
  }

  /** Thay secret Authenticator cho tài khoản đã có 2FA. */
  async replaceTwoFA(page, account) {
    // Dòng "Authenticator app" trong danh sách phương thức 2FA
    const row = page.locator('[role="listitem"]', { hasText: 'Authenticator app' }).first();
    let clicked = false;
    if (await row.isVisible().catch(() => false)) {
      // Icon bút chì (edit) trong row
      const edit = row.locator('button, [role="button"], [jsname]').filter({ has: page.locator('svg') }).first();
      if (await edit.isVisible().catch(() => false)) {
        await edit.click();
        clicked = true;
      }
    }
    if (!clicked) {
      const editByLabel = page.getByRole('button', { name: /edit|sửa/i }).first();
      if (await editByLabel.isVisible().catch(() => false)) { await editByLabel.click(); clicked = true; }
    }
    if (!clicked) {
      await this.pause(page,
        'Không tìm thấy nút sửa (bút chì) của mục "Authenticator app".\n' +
        '👉 Bấm bút chì cạnh "Authenticator app" trên cửa sổ trình duyệt, chọn "Add a new authenticator app", rồi nhấn Tiếp tục.',
        'Thay 2FA — thao tác thủ công');
      if (this.stopped) throw new Error('Đã dừng bởi người dùng');
    }

    await this.sleep(1200);
    // Menu: "Change phone or authenticator" → "Add a new authenticator app"
    await this.clickByText(page, /change phone or authenticator|add a new authenticator app|add authenticator|thêm.*ứng dụng xác thực/i, 20000, false);
    await this.clickByText(page, /add a new authenticator app|add authenticator|thêm.*ứng dụng xác thực/i, 20000, false);

    const { secret, note } = await this.captureSecretAndConfirm(page, account);

    // Thử xoá entry cũ (nếu danh sách hiện entry mới + entry cũ)
    let removedOld = false;
    try {
      const list = page.locator('[role="listitem"]', { hasText: 'Authenticator app' });
      const removeBtns = list.locator('button[aria-label*="remove" i], button[aria-label*="delete" i], [role="button"][aria-label*="remove" i]');
      const first = removeBtns.first();
      if (await first.isVisible({ timeout: 3000 }).catch(() => false)) {
        await first.click();
        await this.sleep(800);
        const confirmRemove = page.getByRole('button', { name: /remove|xóa|xoá|delete/i }).first();
        if (await confirmRemove.isVisible().catch(() => false)) await confirmRemove.click();
        await this.sleep(800);
        removedOld = true;
      }
    } catch { /* không bắt buộc */ }

    return {
      secret,
      note: 'Đã thay secret 2FA mới. ' + (removedOld ? 'Đã xoá entry cũ.' : 'Chưa xoá entry cũ — kiểm tra thủ công nếu cần.') + (note || ''),
    };
  }

  /** Đọc secret từ trang "Can't scan it" của Google, nhập mã xác nhận. */
  async captureSecretAndConfirm(page, account) {
    await this.clickByText(page, /can.t scan it|không quét được/i, 15000, false).catch(() => {});
    await this.sleep(1800);

    let secret = await this.readSecretFromPage(page);
    if (!secret) {
      const payload = await this.pause(page,
        'Không tự đọc được Secret Key từ trang Google.\n👉 Bấm "Can’t scan it" nếu chưa bấm, sao chép Secret Key hiển thị (dạng ABCD EFGH …) rồi DÁN vào ô "Secret Key" bên dưới và nhấn Tiếp tục.',
        'Nhập Secret Key thủ công',
        true); // expects payload.secret
      if (this.stopped) throw new Error('Đã dừng bởi người dùng');
      secret = (payload && payload.secret || '').replace(/\s+/g, '').toUpperCase();
      if (!/^[A-Z2-7]{16,32}$/.test(secret)) {
        throw new Error('Secret Key người dùng nhập không hợp lệ.');
      }
    }

    this.log('success', `[${account.email}] Secret Key 2FA mới: ${secret}`);

    // Nhập mã xác nhận sinh từ secret mới
    const code = generateTOTP(secret);
    const codeInput = page.locator('input[type="tel"], input[maxlength="6"], input[inputmode="numeric"]').first();
    if (await codeInput.isVisible().catch(() => false)) {
      await codeInput.fill(code);
      await this.sleep(500);
      await this.clickByText(page, /next|verify|confirm|tiếp tục|xác minh|hoàn tất/i, 15000, false).catch(() => {});
      await this.sleep(2500);
    } else {
      await this.pause(page,
        `Nhập mã xác nhận ${code} vào ô 6 số trên cửa sổ trình duyệt, bấm Next/Verify, rồi nhấn Tiếp tục.`,
        'Nhập mã xác nhận 2FA');
      if (this.stopped) throw new Error('Đã dừng bởi người dùng');
    }

    return { secret, note: '' };
  }

  /** Đọc secret base32 hiển thị trên trang (thường có dạng chia nhóm 4 ký tự). */
  async readSecretFromPage(page) {
    try {
      const found = await page.locator('div, span').evaluateAll((els) => {
        const re = /^[A-Za-z2-7]{16,32}$/;
        for (const el of els) {
          if (el.children.length !== 0) continue;
          const text = (el.textContent || '').trim();
          if (!text || !/\s/.test(text)) continue; // yêu cầu dạng chia nhóm "ABCD EFGH …"
          const clean = text.replace(/\s+/g, '');
          if (re.test(clean)) return clean.toUpperCase();
        }
        return null;
      });
      return found;
    } catch {
      return null;
    }
  }

  // ------------------------------------------------------------ pause/helpers

  /**
   * Tạm dừng luân chuyển, thông báo lên UI, chờ người dùng thao tác thủ công
   * trên cửa sổ trình duyệt rồi bấm "Tiếp tục" (hoặc dán dữ liệu nếu expectPayload).
   */
  async pause(page, message, title = 'Cần xác minh thủ công', expectPayload = false) {
    this.paused = true;
    const screenshot = page ? await this.screenshot(page) : null;
    this.log('warn', `⏸ TẠM DỪNG — ${title}`);
    this.emitter.status('paused');
    this.emitter.pause({
      title,
      message,
      screenshot,
      expectSecret: expectPayload,
      email: this.current ? this.current.account.email : null,
    });

    const payload = await new Promise((resolve) => {
      this._pendingPause = { resolve };
    });

    this.paused = false;
    this.emitter.status('running');
    if (this.stopped) throw new Error('Đã dừng bởi người dùng');
    return payload || {};
  }

  async screenshot(page) {
    const name = `pause-${Date.now()}.png`;
    try {
      await page.screenshot({ path: path.join(SCREENSHOT_DIR, name) });
      return name;
    } catch {
      return null;
    }
  }

  async sleep(ms) {
    await new Promise((r) => setTimeout(r, ms));
  }

  /** Bấm nút/link đầu tiên khớp text. Nếu bắt buộc mà không thấy → tạm dừng thủ công. */
  async clickByText(page, pattern, timeout = 15000, required = true) {
    const loc = page.getByRole('button', { name: pattern }).or(page.getByRole('link', { name: pattern })).first();
    try {
      await loc.waitFor({ state: 'visible', timeout });
      await loc.click();
      return true;
    } catch (err) {
      if (!required) return false;
      await this.pause(page,
        `Không tìm thấy nút "${pattern}".\n👉 Thực hiện bước này thủ công trên cửa sổ trình duyệt rồi nhấn Tiếp tục.`,
        'Thao tác thủ công');
      if (this.stopped) throw new Error('Đã dừng bởi người dùng');
      return false;
    }
  }

  /** Bấm nút submit chính của form. */
  async clickPrimary(page) {
    const btn = page.locator('button[type="submit"]').first();
    if (await btn.isVisible().catch(() => false)) { await btn.click(); return; }
    const next = page.locator('#passwordNext, #identifierNext').first();
    if (await next.isVisible().catch(() => false)) { await next.click(); return; }
    await page.keyboard.press('Enter');
  }

  log(level, msg) {
    if (this.emitter && this.emitter.log) this.emitter.log(level, msg);
  }
}

module.exports = { RotationEngine };
