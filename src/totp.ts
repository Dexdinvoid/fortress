/**
 * src/totp.ts — TOTP (Google Authenticator) Frontend (Module 1)
 *
 * Handles TOTP setup flow: QR code display, manual secret fallback,
 * OTP verification with 3-strike lockout, and disable confirmation.
 *
 * All API calls target the local dev server at /api/2fa/totp/*.
 */

/** API response envelope */
interface ApiResponse<T = unknown> {
  success: boolean;
  data: T;
  error: string | null;
}

/** TOTP generation response */
interface TOTPGenerateResponse {
  secret: string;
  otpauth_uri: string;
  qr_code_base64: string;
}

/** TOTP status response */
interface TOTPStatusResponse {
  enabled: boolean;
  enrolled_at: string | null;
}

/** Consecutive failure tracker */
let _totpFailCount = 0;
let _totpLockUntil = 0;

/**
 * Set up TOTP by generating a secret and displaying the QR code.
 *
 * POST /api/2fa/totp/generate → receives QR code + secret.
 * Renders the setup modal with QR image, manual secret, and OTP input.
 *
 * @returns Resolves when the setup modal is displayed.
 */
async function setupTOTP(): Promise<void> {
  const modal = document.getElementById('totp-setup-modal');
  const qrImg = document.getElementById('totp-qr-img') as HTMLImageElement | null;
  const secretDisplay = document.getElementById('totp-secret-display');
  const otpInput = document.getElementById('totp-otp-input') as HTMLInputElement | null;
  const statusEl = document.getElementById('totp-setup-status');

  if (!modal) return;

  // Show loading state
  modal.classList.remove('hidden');
  if (statusEl) statusEl.textContent = 'Generating TOTP secret...';

  try {
    const res = await fetch('/api/2fa/totp/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const json: ApiResponse<TOTPGenerateResponse> = await res.json();

    if (!json.success || !json.data) {
      if (statusEl) statusEl.textContent = json.error || 'Failed to generate TOTP';
      return;
    }

    const { qr_code_base64, secret } = json.data;

    // Display QR code
    if (qrImg) {
      qrImg.src = `data:image/png;base64,${qr_code_base64}`;
      qrImg.style.display = 'block';
    }

    // Display manual secret fallback
    if (secretDisplay) {
      secretDisplay.textContent = secret.match(/.{1,4}/g)?.join(' ') || secret;
    }

    // Clear and focus OTP input
    if (otpInput) {
      otpInput.value = '';
      otpInput.focus();
    }

    if (statusEl) statusEl.textContent = 'Scan the QR code with Google Authenticator';
  } catch (err) {
    if (statusEl) statusEl.textContent = 'Network error — is the server running?';
  }
}

/**
 * Enable TOTP after user enters the verification code.
 *
 * POST /api/2fa/totp/enable with the 6-digit OTP.
 * On success, updates the UI to show TOTP is active.
 *
 * @returns True if TOTP was enabled, false otherwise.
 */
async function enableTOTP(): Promise<boolean> {
  const otpInput = document.getElementById('totp-otp-input') as HTMLInputElement | null;
  const statusEl = document.getElementById('totp-setup-status');

  if (!otpInput) return false;

  const otp = otpInput.value.trim();
  if (otp.length !== 6 || !/^\d{6}$/.test(otp)) {
    if (statusEl) statusEl.textContent = 'Enter a valid 6-digit code';
    return false;
  }

  try {
    const res = await fetch('/api/2fa/totp/enable', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ otp_code: otp }),
    });
    const json: ApiResponse = await res.json();

    if (json.success) {
      if (statusEl) {
        statusEl.textContent = '✓ TOTP enabled successfully!';
        statusEl.style.color = 'var(--success)';
      }
      showToast('TOTP enabled successfully', 'success');
      setTimeout(() => {
        closeTOTPModal();
        refreshAllStatus();
      }, 1500);
      return true;
    } else {
      if (statusEl) statusEl.textContent = json.error || 'Invalid code — try again';
      return false;
    }
  } catch {
    if (statusEl) statusEl.textContent = 'Network error';
    return false;
  }
}

/**
 * Verify a TOTP code during login.
 *
 * Implements a 3-strike lockout: after 3 consecutive failures,
 * the input is locked for 30 seconds with a visible countdown.
 *
 * @param otp_code - The 6-digit OTP from the authenticator app.
 * @returns True if OTP is valid, false otherwise.
 */
async function verifyTOTPOnLogin(otp_code: string): Promise<boolean> {
  // Check lockout
  const now = Date.now();
  if (now < _totpLockUntil) {
    const remaining = Math.ceil((_totpLockUntil - now) / 1000);
    showToast(`Too many attempts. Wait ${remaining}s`, 'error');
    return false;
  }

  try {
    const res = await fetch('/api/2fa/totp/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ otp_code: otp_code.trim() }),
    });

    if (res.ok) {
      _totpFailCount = 0;
      return true;
    }

    _totpFailCount++;
    if (_totpFailCount >= 3) {
      _totpLockUntil = Date.now() + 30_000;
      _totpFailCount = 0;
      startLockoutCountdown(30);
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Disable TOTP after OTP confirmation.
 *
 * @param otp_code - The 6-digit OTP to verify before disabling.
 * @returns True if TOTP was disabled.
 */
async function disableTOTP(otp_code: string): Promise<boolean> {
  try {
    const res = await fetch('/api/2fa/totp/disable', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ otp_code }),
    });
    const json: ApiResponse = await res.json();
    if (json.success) {
      showToast('TOTP disabled', 'success');
      refreshAllStatus();
    }
    return json.success;
  } catch {
    return false;
  }
}

/**
 * Start a visual lockout countdown timer.
 *
 * @param seconds - Duration of lockout in seconds.
 */
function startLockoutCountdown(seconds: number): void {
  const el = document.getElementById('totp-lockout-timer');
  if (!el) return;

  el.style.display = 'block';
  let remaining = seconds;

  const interval = setInterval(() => {
    remaining--;
    el.textContent = `Locked — try again in ${remaining}s`;
    if (remaining <= 0) {
      clearInterval(interval);
      el.style.display = 'none';
    }
  }, 1000);

  el.textContent = `Locked — try again in ${remaining}s`;
}

/**
 * Fetch TOTP status from the server.
 *
 * @returns TOTP status object.
 */
async function getTOTPStatus(): Promise<TOTPStatusResponse> {
  try {
    const res = await fetch('/api/2fa/totp/status');
    const json: ApiResponse<TOTPStatusResponse> = await res.json();
    return json.data || { enabled: false, enrolled_at: null };
  } catch {
    return { enabled: false, enrolled_at: null };
  }
}
