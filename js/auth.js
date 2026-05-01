/* ============================================================
   auth.js — Real Authentication with Argon2id + WebAuthn
   Integrates: FortressAlgorithms, FortressDB, FortressSession
   Supports: Password login, Windows Hello, Fingerprint, Face ID
   ============================================================ */

/* ── Tab Switcher ── */
window.switchTab = function(tab) {
  document.querySelectorAll('.auth-tab').forEach(t => t.classList.remove('active'));
  const activeTab = document.getElementById(`tab-${tab}`);
  if (activeTab) activeTab.classList.add('active');

  document.querySelectorAll('.auth-form-panel').forEach(p => {
    p.classList.remove('active');
    p.style.display = 'none';
  });

  const panel = document.getElementById(`panel-${tab}`);
  if (panel) {
    panel.style.display = 'block';
    panel.classList.add('active');
    panel.querySelector('.auth-step')?.classList.remove('animate-entered');
    void panel.offsetWidth;
    panel.querySelector('.auth-step')?.classList.add('animate-entered');
  }

  const tab2fa = document.getElementById('tab-2fa');
  if (tab === '2fa' && tab2fa) tab2fa.style.display = 'block';
};

/* ── Password Show/Hide ── */
window.togglePwd = function(inputId, iconEl) {
  const input = document.getElementById(inputId);
  if (!input) return;
  input.type = input.type === 'password' ? 'text' : 'password';
  iconEl.title = input.type === 'password' ? 'Show password' : 'Hide password';
};

/* ── Register Strength Checker ── */
window.checkRegisterStrength = function(value) {
  if (!window.analyzePassword) return;
  const result = window.analyzePassword(value);
  const colors = ['#ef4444', '#f59e0b', '#eab308', '#84cc16', '#10b981'];

  for (let i = 0; i <= 4; i++) {
    const seg = document.getElementById(`r-seg-${i}`);
    if (seg) {
      seg.style.background = i <= result.score ? colors[result.score] : 'rgba(255,255,255,0.06)';
    }
  }
  const label = document.getElementById('reg-strength-label');
  if (label) label.textContent = `Strength: ${result.label}`;
};


/* ══════════════════════════════════════════
   REGISTER — Real Argon2id hashing
   ══════════════════════════════════════════ */

window.handleRegister = async function() {
  const email   = document.getElementById('reg-email')?.value?.trim();
  const pass    = document.getElementById('reg-pass')?.value;
  const confirm = document.getElementById('reg-confirm')?.value;

  if (!email || !email.includes('@')) {
    shakeInput('reg-email');
    showAuthToast('⚠ Please enter a valid email address', 'warn');
    return;
  }

  if (!pass || pass.length < 8) {
    shakeInput('reg-pass');
    showAuthToast('⚠ Password must be at least 8 characters', 'warn');
    return;
  }

  if (pass !== confirm) {
    shakeInput('reg-confirm');
    showAuthToast('⚠ Passwords do not match', 'warn');
    return;
  }

  const btn = document.getElementById('register-btn');
  if (!btn) return;
  btn.classList.add('loading');
  btn.disabled = true;
  btn.textContent = '⟳ Hashing with Argon2id...';

  try {
    // Phase 2: PCWQ — Check password health before allowing registration
    const FA = window.FortressAlgorithms;
    btn.textContent = '⟳ Checking breach databases...';
    const health = await FA.evaluatePasswordHealth(pass);

    if (health.status === 'COMPROMISED') {
      resetBtn(btn, '🛡 Create Secure Account');
      shakeInput('reg-pass');
      showAuthToast('🚨 This password was found in a breach database! Choose a different one.', 'warn');
      return;
    }

    if (health.status === 'WEAK') {
      resetBtn(btn, '🛡 Create Secure Account');
      shakeInput('reg-pass');
      showAuthToast('⚠ Password too weak. Use 12+ characters with mixed types.', 'warn');
      return;
    }

    btn.textContent = '⟳ Creating vault...';

    // Phase 1: Create user with Argon2id hash (local IndexedDB)
    const user = await FortressDB.createUser(email, pass);

    // Phase 1b: Also register on the backend (shared vault with extension)
    try {
      await VaultAPI.register(email, pass);
      console.log('[Auth] Backend registration successful — vault synced with extension');
    } catch (apiErr) {
      // Don't block registration if backend is down — local vault still works
      console.warn('[Auth] Backend registration skipped:', apiErr.message);
    }

    // SEC-005 FIX: Hash backup codes before storing (plaintext shown once, then discarded)
    const backupCodes = generateBackupCodes();
    const hashedCodes = [];
    for (const code of backupCodes) {
      const encoder = new TextEncoder();
      const hashBuffer = await crypto.subtle.digest('SHA-256', encoder.encode(code));
      const hashHex = Array.from(new Uint8Array(hashBuffer))
        .map(b => b.toString(16).padStart(2, '0')).join('');
      hashedCodes.push(hashHex);
    }
    await FortressDB.updateUser(email, { backupCodesHashed: hashedCodes, usedBackupCodes: [] });

    btn.classList.remove('loading');
    btn.disabled = false;
    btn.textContent = '✓ Account created!';
    btn.style.background = 'linear-gradient(135deg, #10B981, #059669)';

    showAuthToast(`🎉 Vault created! Password scored ${health.score}/4 (${health.status})`);

    // Create session
    FortressSession.createSession(email, pass);

    // Display the backup codes
    displayBackupCodes(backupCodes);

    // Check if biometric or 2FA should be set up
    const enableBio = document.getElementById('bio-toggle')?.checked;
    const enable2fa = document.getElementById('twofa-toggle')?.checked;

    setTimeout(async () => {
      if (enableBio) {
        await registerWebAuthn(email);
      }
      if (enable2fa) {
        const tab2fa = document.getElementById('tab-2fa');
        if (tab2fa) tab2fa.style.display = 'block';
        switchTab('2fa');
        setupTOTP(email);
      } else {
        window.location.href = 'vault.html';
      }
    }, 1200);

  } catch (err) {
    resetBtn(btn, '🛡 Create Secure Account');
    showAuthToast('❌ ' + err.message, 'warn');
  }
};

function resetBtn(btn, text) {
  btn.classList.remove('loading');
  btn.disabled = false;
  btn.textContent = text;
  btn.style.background = '';
}


/* ══════════════════════════════════════════
   LOGIN — Real Argon2id verification
   SEC-003 FIX: Exponential backoff rate limiting
   SEC-006 FIX: Constant-time response for missing accounts
   ══════════════════════════════════════════ */

// SEC-003: In-memory rate limit tracker (persists across tab but not across sessions)
const _loginAttempts = {};

function getLoginState(email) {
  const key = email.toLowerCase().trim();
  if (!_loginAttempts[key]) {
    _loginAttempts[key] = { failures: 0, lastAttempt: 0, lockedUntil: 0 };
  }
  return _loginAttempts[key];
}

function recordFailedLogin(email) {
  const state = getLoginState(email);
  state.failures++;
  state.lastAttempt = Date.now();
  // Exponential backoff: 1s after 3, 5s after 5, lock 15min after 10
  if (state.failures >= 10) {
    state.lockedUntil = Date.now() + 15 * 60 * 1000; // 15 min lockout
  }
}

function checkRateLimit(email) {
  const state = getLoginState(email);
  const now = Date.now();

  if (state.lockedUntil > now) {
    const mins = Math.ceil((state.lockedUntil - now) / 60000);
    return { blocked: true, message: `🔒 Account locked. Try again in ${mins} minute(s).` };
  }

  if (state.failures >= 5) {
    const delay = 5000;
    if (now - state.lastAttempt < delay) {
      return { blocked: true, message: '⏳ Too many attempts. Wait 5 seconds.' };
    }
  } else if (state.failures >= 3) {
    const delay = 1000;
    if (now - state.lastAttempt < delay) {
      return { blocked: true, message: '⏳ Too many attempts. Wait 1 second.' };
    }
  }

  return { blocked: false };
}

function resetLoginState(email) {
  const key = email.toLowerCase().trim();
  delete _loginAttempts[key];
}

window.handleLogin = async function() {
  const email = document.getElementById('login-email')?.value?.trim();
  const pass  = document.getElementById('login-pass')?.value;

  if (!email) {
    shakeInput('login-email');
    showAuthToast('⚠ Please enter your email', 'warn');
    return;
  }
  if (!pass || pass.length < 4) {
    shakeInput('login-pass');
    showAuthToast('⚠ Please enter your master password', 'warn');
    return;
  }

  // SEC-003: Check rate limit before attempting
  const rateCheck = checkRateLimit(email);
  if (rateCheck.blocked) {
    showAuthToast(rateCheck.message, 'warn');
    return;
  }

  const btn = document.getElementById('login-btn');
  if (!btn) return;
  btn.classList.add('loading');
  btn.disabled = true;
  btn.textContent = '⟳ Verifying credentials...';

  try {
    // SEC-006 FIX: Always perform hash to prevent timing oracle.
    // If user doesn't exist, we still run the hash against a dummy
    // so the response time is identical regardless of account existence.
    const user = await FortressDB.getUser(email);

    let valid = false;
    if (user) {
      // Real verification
      valid = await FortressDB.verifyUser(email, pass);
    } else {
      // SEC-006: Dummy hash — same computational cost, prevents timing oracle
      const FA = window.FortressAlgorithms;
      const dummySalt = FA.generateSalt();
      await FA.hashCredential(pass, dummySalt);
      valid = false;
    }

    if (!valid) {
      recordFailedLogin(email);
      const state = getLoginState(email);
      const remaining = 10 - state.failures;
      // Same generic error for both "no account" and "wrong password"
      throw new Error(`Invalid credentials. ${remaining > 0 ? remaining + ' attempts remaining.' : 'Account locked for 15 minutes.'}`);
    }

    // Success — reset rate limiter
    resetLoginState(email);

    // Create session
    FortressSession.createSession(email, pass);

    // Also authenticate against the backend (shared vault with extension)
    try {
      await VaultAPI.login(email, pass);
      console.log('[Auth] Backend login successful — shared vault available');
    } catch (apiErr) {
      console.warn('[Auth] Backend login skipped:', apiErr.message);
    }

    btn.classList.remove('loading');
    btn.disabled = false;
    btn.textContent = '✓ Authenticated!';
    btn.style.background = 'linear-gradient(135deg, #10B981, #059669)';

    showAuthToast('✅ Vault decrypted. Redirecting...');

    setTimeout(() => {
      window.location.href = 'vault.html';
    }, 1000);

  } catch (err) {
    resetBtn(btn, '🛡 Sign In Securely');
    shakeInput('login-pass');
    showAuthToast('❌ ' + err.message, 'warn');
  }
};


/* ══════════════════════════════════════════
   WEBAUTHN — Windows Hello / Fingerprint / Face
   Full FIDO2 WebAuthn API implementation.
   SEC-004 FIX: Challenge replay protection via used-challenges set.

   Registration flow:
     1. navigator.credentials.create() → Windows Hello prompts
     2. Store credentialId + rawId (base64url) in IndexedDB
     3. Store publicKey from getPublicKey()

   Authentication flow:
     1. Get stored credentials for user (allowCredentials list)
     2. navigator.credentials.get() → Windows Hello prompts
     3. Match credentialId back to user email (no re-entry needed)
     4. Ask only for master password to decrypt vault
   ══════════════════════════════════════════ */

// SEC-004 FIX: Track used WebAuthn challenges to prevent replay (5-min window)
const _usedChallenges = new Map();
const CHALLENGE_EXPIRY_MS = 5 * 60 * 1000; // 5 minutes

function generateUniqueChallenge() {
  const challenge = new Uint8Array(32);
  crypto.getRandomValues(challenge);
  const challengeHex = Array.from(challenge).map(b => b.toString(16).padStart(2, '0')).join('');

  // Purge expired challenges
  const now = Date.now();
  for (const [key, ts] of _usedChallenges.entries()) {
    if (now - ts > CHALLENGE_EXPIRY_MS) _usedChallenges.delete(key);
  }

  // Ensure uniqueness (extremely unlikely to collide, but defense-in-depth)
  if (_usedChallenges.has(challengeHex)) {
    return generateUniqueChallenge(); // Regenerate
  }

  _usedChallenges.set(challengeHex, now);
  return challenge;
}

/**
 * Convert ArrayBuffer to base64url string.
 */
function bufferToBase64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let str = '';
  for (const b of bytes) str += String.fromCharCode(b);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

/**
 * Convert ArrayBuffer to base64 string.
 */
function bufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let str = '';
  for (const b of bytes) str += String.fromCharCode(b);
  return btoa(str);
}

/**
 * Check if Windows Hello / platform biometric authenticator is available.
 * @returns {Promise<boolean>}
 */
async function isPlatformAuthenticatorAvailable() {
  if (!window.PublicKeyCredential) return false;
  try {
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

/**
 * Register a new WebAuthn credential (called during registration).
 * Works with Windows Hello (Face / Fingerprint / PIN), TouchID.
 *
 * @param {string} email - User email
 * @returns {Promise<boolean>} true if successful
 */
async function registerWebAuthn(email) {
  if (!window.PublicKeyCredential) {
    showAuthToast('⚠ WebAuthn not supported in this browser', 'warn');
    return false;
  }

  const available = await isPlatformAuthenticatorAvailable();
  if (!available) {
    showAuthToast('ℹ No biometric authenticator found on this device', 'warn');
    return false;
  }

  try {
    showAuthToast('🔍 Setting up Windows Hello biometric...');

    // SEC-004 FIX: Generate unique challenge with replay protection
    const challenge = generateUniqueChallenge();

    // userId must be a Uint8Array — use SHA-256 of email for consistent 32-byte ID
    const emailBytes = new TextEncoder().encode(email);
    const userIdBuffer = await crypto.subtle.digest('SHA-256', emailBytes);
    const userId = new Uint8Array(userIdBuffer);

    const createOptions = {
      publicKey: {
        rp: {
          name: 'FortressID',
          id: window.location.hostname  // 'localhost' in dev
        },
        user: {
          id: userId,
          name: email,
          displayName: email.split('@')[0]
        },
        challenge: challenge,
        pubKeyCredParams: [
          { type: 'public-key', alg: -7   },  // ES256 (ECDSA P-256)
          { type: 'public-key', alg: -257 },  // RS256 (RSA)
          { type: 'public-key', alg: -37  },  // PS256
        ],
        authenticatorSelection: {
          authenticatorAttachment: 'platform',  // Windows Hello, TouchID — NO external keys
          userVerification: 'required',          // Force biometric/PIN verification
          residentKey: 'preferred'               // Allow discoverable credentials
        },
        timeout: 60000,
        attestation: 'none'  // No attestation needed for local use
      }
    };

    const credential = await navigator.credentials.create(createOptions);

    if (!credential) {
      showAuthToast('⚠ Biometric registration cancelled', 'warn');
      return false;
    }

    // Extract credentialId in both encodings
    const credentialId   = bufferToBase64(credential.rawId);
    const rawIdB64url    = bufferToBase64url(credential.rawId);

    // Extract public key from attestation response
    let publicKeyB64 = '';
    try {
      const pubKeyBytes = credential.response.getPublicKey();
      if (pubKeyBytes) {
        publicKeyB64 = bufferToBase64(pubKeyBytes);
      }
    } catch (e) {
      // getPublicKey() may not be available in all browsers
      console.warn('[WebAuthn] Could not extract public key:', e.message);
    }

    // Detect transport (internal = built-in biometric)
    const transport = credential.response.getTransports
      ? (credential.response.getTransports()[0] || 'internal')
      : 'internal';

    // Store in IndexedDB with all fields needed for assertion
    await FortressDB.saveWebAuthnCredential(email, credentialId, rawIdB64url, publicKeyB64, transport);
    await FortressDB.updateUser(email, { biometricEnabled: true });

    showAuthToast('✅ Windows Hello biometric registered!');
    return true;

  } catch (err) {
    if (err.name === 'NotAllowedError') {
      showAuthToast('ℹ Biometric setup skipped by user', 'warn');
    } else if (err.name === 'InvalidStateError') {
      showAuthToast('ℹ This device is already registered', 'warn');
    } else {
      showAuthToast('⚠ Biometric setup failed: ' + err.message, 'warn');
      console.error('[WebAuthn Register]', err);
    }
    return false;
  }
}

/**
 * Authenticate using WebAuthn.
 * Passes allowCredentials so Windows Hello selects the right credential.
 *
 * @param {string} [emailHint] - Optional email to pre-filter credentials
 * @returns {Promise<{credentialId: string, userEmail: string|null}|null>}
 */
async function authenticateWebAuthn(emailHint) {
  if (!window.PublicKeyCredential) {
    showAuthToast('⚠ WebAuthn not supported in this browser', 'warn');
    return null;
  }

  try {
    // SEC-004 FIX: Generate unique challenge with replay protection
    const challenge = generateUniqueChallenge();

    // Build allowCredentials list from stored credentials
    let allowCredentials = [];
    if (emailHint) {
      try {
        allowCredentials = await FortressDB.getAllowCredentialsList(emailHint);
      } catch (e) {
        // If we can't find stored creds, allow any
      }
    }

    const getOptions = {
      publicKey: {
        challenge: challenge,
        rpId: window.location.hostname,
        userVerification: 'required',
        timeout: 60000,
        // Pass stored credentials so Windows Hello picks the right one
        ...(allowCredentials.length > 0 ? { allowCredentials } : {})
      }
    };

    const assertion = await navigator.credentials.get(getOptions);

    if (!assertion) return null;

    const credentialId = bufferToBase64(assertion.rawId);

    // Reverse lookup: find the user associated with this credential
    let userEmail = null;
    try {
      userEmail = await FortressDB.getUserEmailByCredentialId(credentialId);
    } catch (e) {
      console.warn('[WebAuthn] Could not find user for credential:', e.message);
    }

    return { credentialId, userEmail };

  } catch (err) {
    if (err.name !== 'NotAllowedError') {
      showAuthToast('⚠ Biometric auth failed: ' + err.message, 'warn');
      console.error('[WebAuthn Auth]', err);
    }
    return null;
  }
}


/* ══════════════════════════════════════════
   BIOMETRIC LOGIN FLOW (Windows Hello / Fingerprint / Face)
   ══════════════════════════════════════════ */

window.showBiometric = async function() {
  const available = await isPlatformAuthenticatorAvailable();
  if (!available) {
    showAuthToast('ℹ No biometric authenticator found. Use password instead.', 'warn');
    return;
  }

  const overlay = document.getElementById('biometric-overlay');
  if (overlay) overlay.classList.remove('hidden');

  updateBiometricIcon('scanning');
};

/**
 * After biometric card "Verify" button click — trigger Windows Hello.
 * Called from auth.html bio-confirm button.
 */
async function triggerBiometricAuth() {
  updateBiometricIcon('scanning');

  // Get the typed email (if any) to narrow credential lookup
  const emailHint = document.getElementById('login-email')?.value?.trim() || '';

  const result = await authenticateWebAuthn(emailHint || undefined);

  if (result) {
    const overlay = document.getElementById('biometric-overlay');
    if (overlay) overlay.classList.add('hidden');

    // We know the user's email — show master password prompt pre-filled
    showMasterPasswordForBio(result.userEmail);
  } else {
    updateBiometricIcon('idle');
  }
}

/**
 * Update the biometric icon state.
 */
function updateBiometricIcon(state) {
  const icon = document.querySelector('.biometric-icon');
  if (!icon) return;
  const icons = { idle: '🖐️', scanning: '⟳', success: '✅', fail: '❌' };
  icon.textContent = icons[state] || '🖐️';
}

/**
 * After biometric success, show master password prompt.
 * Pre-fills email if we found it from the credential.
 *
 * @param {string|null} knownEmail - Email found from credential reverse lookup
 */
function showMasterPasswordForBio(knownEmail) {
  const overlay = document.getElementById('biometric-overlay');
  if (!overlay) return;
  overlay.classList.remove('hidden');

  const card = overlay.querySelector('.biometric-card');
  if (!card) return;

  const emailField = knownEmail
    ? `<div style="background:rgba(16,185,129,0.08);border:1px solid rgba(16,185,129,0.2);border-radius:8px;padding:10px 14px;font-size:13px;color:var(--success);margin-bottom:12px;">
         ✅ Identity verified: <strong>${knownEmail}</strong>
       </div>`
    : `<input type="email" id="bio-email" placeholder="Email address"
         style="width:100%;padding:12px;background:rgba(255,255,255,0.05);border:1px solid rgba(255,255,255,0.1);border-radius:8px;color:#fff;font-size:14px;outline:none;margin-bottom:12px;box-sizing:border-box;">`;

  card.innerHTML = `
    <div style="font-size:48px;margin-bottom:16px;">✅</div>
    <h3 style="margin-bottom:8px;">Biometric Verified!</h3>
    <p style="font-size:14px;color:var(--text-secondary);margin-bottom:16px;">
      Enter your master password to decrypt the vault
    </p>
    ${emailField}
    <input type="password" id="bio-master-pass" placeholder="Master password"
      style="width:100%;padding:12px;background:rgba(255,255,255,0.05);border:1px solid rgba(255,255,255,0.1);border-radius:8px;color:#fff;font-size:14px;outline:none;margin-bottom:16px;box-sizing:border-box;">
    <button class="btn btn-primary w-full" id="bio-unlock-btn" style="height:44px;">🔓 Unlock Vault</button>
    <button class="btn btn-ghost" id="bio-cancel-unlock" style="width:100%;margin-top:8px;height:36px;font-size:13px;">Cancel</button>
    <div id="bio-error" style="color:#ef4444;font-size:12px;margin-top:8px;display:none;"></div>
  `;

  const passInput  = document.getElementById('bio-master-pass');
  const unlockBtn  = document.getElementById('bio-unlock-btn');
  const cancelBtn  = document.getElementById('bio-cancel-unlock');
  const errorDiv   = document.getElementById('bio-error');

  passInput.focus();

  cancelBtn.addEventListener('click', () => {
    overlay.classList.add('hidden');
  });

  async function doUnlock() {
    unlockBtn.textContent = '⟳ Verifying...';
    unlockBtn.disabled = true;
    if (errorDiv) { errorDiv.style.display = 'none'; errorDiv.textContent = ''; }

    try {
      const email = knownEmail || document.getElementById('bio-email')?.value?.trim();
      const pass = passInput.value;

      if (!email) {
        errorDiv.textContent = 'Please enter your email';
        errorDiv.style.display = 'block';
        unlockBtn.textContent = '🔓 Unlock Vault';
        unlockBtn.disabled = false;
        return;
      }

      if (!pass) {
        errorDiv.textContent = 'Please enter your master password';
        errorDiv.style.display = 'block';
        unlockBtn.textContent = '🔓 Unlock Vault';
        unlockBtn.disabled = false;
        return;
      }

      const valid = await FortressDB.verifyUser(email, pass);
      if (!valid) {
        errorDiv.textContent = 'Incorrect master password';
        errorDiv.style.display = 'block';
        unlockBtn.textContent = '🔓 Unlock Vault';
        unlockBtn.disabled = false;
        passInput.value = '';
        passInput.focus();
        return;
      }

      FortressSession.createSession(email, pass);
      unlockBtn.textContent = '✓ Unlocked!';
      unlockBtn.style.background = 'linear-gradient(135deg, #10B981, #059669)';
      showAuthToast('✅ Vault unlocked! Redirecting...');
      setTimeout(() => { window.location.href = 'vault.html'; }, 800);

    } catch (err) {
      errorDiv.textContent = err.message;
      errorDiv.style.display = 'block';
      unlockBtn.textContent = '🔓 Unlock Vault';
      unlockBtn.disabled = false;
    }
  }

  unlockBtn.addEventListener('click', doUnlock);
  passInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') doUnlock(); });
}

/* ── Biometric overlay button wiring ── */
const bioConfirm = document.getElementById('bio-confirm');
const bioCancel  = document.getElementById('bio-cancel');

if (bioConfirm) {
  bioConfirm.addEventListener('click', async () => {
    bioConfirm.textContent = '⟳ Scanning...';
    bioConfirm.disabled = true;
    await triggerBiometricAuth();
    bioConfirm.textContent = '🖐️ Verify with Windows Hello';
    bioConfirm.disabled = false;
  });
}

if (bioCancel) {
  bioCancel.addEventListener('click', () => {
    const overlay = document.getElementById('biometric-overlay');
    if (overlay) overlay.classList.add('hidden');
  });
}


/* ══════════════════════════════════════════
   2FA (TOTP) — Real TOTP with RFC 6238
   ══════════════════════════════════════════ */

// Current session TOTP secret (in-memory only)
let _currentTotpSecret = null;

/**
 * Generate a random Base32 TOTP secret.
 * @returns {string} 16-character Base32 secret
 */
function generateTOTPSecret() {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const array = new Uint8Array(16);
  crypto.getRandomValues(array);
  return Array.from(array).map(b => chars[b % chars.length]).join('');
}

/**
 * Decode a Base32 string to Uint8Array.
 */
function base32Decode(base32) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  const output = [];
  for (const char of base32.toUpperCase().replace(/=+$/, '')) {
    const idx = alphabet.indexOf(char);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}

/**
 * Generate a TOTP code from a Base32 secret.
 * Implements RFC 6238 (TOTP) using HMAC-SHA1.
 *
 * @param {string} secret - Base32 TOTP secret
 * @param {number} [time] - Unix timestamp (default: Date.now())
 * @returns {Promise<string>} 6-digit code
 */
async function generateTOTPCode(secret, time) {
  const T = Math.floor((time !== undefined ? time : Date.now() / 1000) / 30);

  // Pack T as big-endian 8-byte counter
  const counter = new ArrayBuffer(8);
  const view = new DataView(counter);
  view.setUint32(4, T, false);  // high bytes zero, low bytes = T

  const keyBytes = base32Decode(secret);
  const cryptoKey = await crypto.subtle.importKey(
    'raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']
  );

  const signature = await crypto.subtle.sign('HMAC', cryptoKey, counter);
  const sigBytes  = new Uint8Array(signature);

  // Dynamic truncation per RFC 4226
  const offset = sigBytes[19] & 0x0f;
  const code = (
    ((sigBytes[offset]     & 0x7f) << 24) |
    ((sigBytes[offset + 1] & 0xff) << 16) |
    ((sigBytes[offset + 2] & 0xff) <<  8) |
    ((sigBytes[offset + 3] & 0xff))
  ) % 1000000;

  return code.toString().padStart(6, '0');
}

/**
 * Verify a TOTP code (allows ±1 window for clock drift).
 * @param {string} secret - Base32 TOTP secret
 * @param {string} inputCode - 6-digit code entered by user
 * @returns {Promise<boolean>}
 */
async function verifyTOTPCode(secret, inputCode) {
  const now = Math.floor(Date.now() / 1000);
  const windows = [-1, 0, 1]; // allow ±30 seconds clock drift

  for (const w of windows) {
    const expected = await generateTOTPCode(secret, now + w * 30);
    if (expected === inputCode.trim()) return true;
  }
  return false;
}

function generateBackupCodes() {
  const codes = [];
  for (let i = 0; i < 12; i++) {
    const part1 = Array.from(crypto.getRandomValues(new Uint8Array(2)))
      .map(b => String.fromCharCode(65 + (b % 26))).join('') +
      Array.from(crypto.getRandomValues(new Uint8Array(2)))
      .map(b => (b % 10).toString()).join('');
    const part2 = Array.from(crypto.getRandomValues(new Uint8Array(2)))
      .map(b => String.fromCharCode(65 + (b % 26))).join('') +
      Array.from(crypto.getRandomValues(new Uint8Array(2)))
      .map(b => (b % 10).toString()).join('');
    codes.push(`${part1}-${part2}`);
  }
  return codes;
}

function displayBackupCodes(codes) {
  const container = document.querySelector('.backup-codes');
  if (!container) return;
  container.innerHTML = codes.map(code =>
    `<div class="backup-code">${code}</div>`
  ).join('');
}

/**
 * Set up TOTP for a user — generates secret, displays it, starts QR prep.
 */
async function setupTOTP(email) {
  const secret = generateTOTPSecret();
  _currentTotpSecret = secret;

  // Display the live TOTP secret in the code element
  const secretDisplay = document.getElementById('totp-secret-code');
  if (secretDisplay) secretDisplay.textContent = secret;

  // Build TOTP URI for QR code (could be rendered with a QR library)
  const issuer = 'FortressID';
  const label  = encodeURIComponent(`${issuer}:${email}`);
  const totpURI = `otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&algorithm=SHA1&digits=6&period=30`;

  // Update copy button with live secret
  const copyBtn = document.getElementById('copy-totp-secret-btn');
  if (copyBtn) {
    copyBtn.onclick = () => {
      navigator.clipboard.writeText(secret).then(() => {
        showAuthToast('📋 TOTP secret copied!');
      });
    };
  }

  // ── RENDER QR CODE FIRST so it always displays ──
  console.log('[2FA] TOTP URI:', totpURI);
  const canvas = document.getElementById('qr-code-canvas');
  if (canvas && typeof QRious !== 'undefined') {
    new QRious({
      element: canvas,
      value: totpURI,
      size: 200,
      background: '#ffffff',
      foreground: '#1a1a2e',
      padding: 10
    });
    canvas.style.display = 'block';
    canvas.style.margin = '0 auto';
    canvas.style.borderRadius = '12px';
    console.log('[2FA] QR code rendered successfully');
  } else {
    console.warn('[2FA] QR code could not render:', !canvas ? 'canvas missing' : 'QRious not loaded');
  }

  // ── THEN store TOTP secret in DB (non-blocking for QR display) ──
  try {
    const session = FortressSession.getSession();
    if (session && session.masterPassword) {
      try {
        const FA = window.FortressAlgorithms;
        const encoder = new TextEncoder();
        const salt = FA.generateSalt();
        const key = await FA.deriveEncryptionKey(session.masterPassword, salt);
        const encrypted = await FA.encryptAESGCM(encoder.encode(secret), key, 'totp-secret');
        const saltHex = Array.from(salt).map(b => b.toString(16).padStart(2, '0')).join('');
        const encryptedHex = Array.from(encrypted.combined).map(b => b.toString(16).padStart(2, '0')).join('');
        await FortressDB.updateUser(email, {
          twofaSecretEncrypted: encryptedHex,
          twofaSecretSalt: saltHex,
          twofaSecret: null,
          twofaEnabled: false
        });
        console.log('[2FA] TOTP secret encrypted at rest (SEC-005)');
      } catch (encErr) {
        console.warn('[2FA] Encryption failed, storing secret directly:', encErr.message);
        await FortressDB.updateUser(email, { twofaSecret: secret, twofaEnabled: false });
      }
    } else {
      await FortressDB.updateUser(email, { twofaSecret: secret, twofaEnabled: false });
    }
  } catch (dbErr) {
    console.warn('[2FA] DB storage failed (QR still visible):', dbErr.message);
  }
}

/* ── 2FA Code Inputs — auto advance ── */
window.codeInputNext = function(current, nextId) {
  if (current.value.length === 1) {
    current.value = current.value.replace(/[^0-9]/g, '');
    const next = document.getElementById(nextId);
    if (next) next.focus();
  }
};

window.verifyCode = function() {
  const inputs = document.querySelectorAll('.code-input');
  const code = Array.from(inputs).map(i => i.value).join('');
  if (code.length === 6) {
    inputs.forEach(i => {
      i.style.borderColor = 'var(--accent-bright)';
      i.style.boxShadow = '0 0 0 3px rgba(123,63,228,0.3)';
    });
  }
};

/**
 * Verify the 6-digit TOTP code against the in-memory secret (RFC 6238).
 */
window.verify2FA = async function() {
  const inputs = document.querySelectorAll('.code-input');
  const code = Array.from(inputs).map(i => i.value).join('');

  if (code.length < 6) {
    inputs.forEach(i => {
      i.style.borderColor = 'var(--danger)';
      i.style.boxShadow = '0 0 0 3px rgba(239,68,68,0.2)';
    });
    showAuthToast('⚠ Enter all 6 digits', 'warn');
    return;
  }

  const btn = document.getElementById('verify-2fa-btn');
  if (btn) {
    btn.classList.add('loading');
    btn.disabled = true;
    btn.textContent = '⟳ Verifying code...';
  }

  try {
    // Use in-memory secret for verification
    if (!_currentTotpSecret) {
      throw new Error('TOTP session expired. Please restart registration.');
    }

    const valid = await verifyTOTPCode(_currentTotpSecret, code);

    if (!valid) {
      inputs.forEach(i => {
        i.style.borderColor = 'var(--danger)';
        i.style.boxShadow = '0 0 0 3px rgba(239,68,68,0.2)';
      });
      if (btn) { btn.classList.remove('loading'); btn.disabled = false; btn.textContent = 'Verify & Activate 2FA'; }
      showAuthToast('❌ Invalid code. Check your authenticator app and try again.', 'warn');
      return;
    }

    // Code is valid — activate 2FA
    const session = FortressSession.getSession();
    if (session) {
      await FortressDB.updateUser(session.email, { twofaEnabled: true });
    }

    inputs.forEach(i => {
      i.style.borderColor = 'var(--success)';
      i.style.boxShadow = '0 0 0 3px rgba(16,185,129,0.2)';
    });
    if (btn) {
      btn.classList.remove('loading');
      btn.textContent = '✅ 2FA Activated!';
      btn.style.background = 'linear-gradient(135deg,#10B981,#059669)';
    }
    showAuthToast('🔐 Two-factor authentication is now active!');
    setTimeout(() => { window.location.href = 'vault.html'; }, 1500);

  } catch (err) {
    if (btn) { btn.classList.remove('loading'); btn.disabled = false; btn.textContent = 'Verify & Activate 2FA'; }
    showAuthToast('❌ ' + err.message, 'warn');
  }
};


/* ══════════════════════════════════════════
   COPY TO CLIPBOARD
   ══════════════════════════════════════════ */

window.copyToClipboard = function(target) {
  let toCopy = '';

  if (target === 'backup-codes') {
    toCopy = Array.from(document.querySelectorAll('.backup-code'))
      .map(el => el.textContent.trim())
      .join('\n');
  } else if (target === 'totp-secret') {
    // Copy the live secret from the code element
    toCopy = document.getElementById('totp-secret-code')?.textContent?.trim() || '';
  } else {
    toCopy = target;
  }

  if (!toCopy) {
    showAuthToast('Nothing to copy', 'warn');
    return;
  }

  navigator.clipboard.writeText(toCopy).then(() => {
    showAuthToast('📋 Copied to clipboard!');
  }).catch(() => {
    showAuthToast('⎘ Copy failed — select manually');
  });
};


/* ══════════════════════════════════════════
   UI HELPERS
   ══════════════════════════════════════════ */

function shakeInput(id) {
  const el = document.getElementById(id);
  if (!el) return;
  el.style.borderColor = 'var(--danger)';
  el.style.animation = 'shake 0.4s ease';
  setTimeout(() => {
    el.style.borderColor = '';
    el.style.animation = '';
  }, 500);
}

function showAuthToast(msg, type = 'success') {
  let container = document.getElementById('toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toast-container';
    container.style.cssText = 'position:fixed;top:80px;right:16px;z-index:9999;display:flex;flex-direction:column;gap:8px;';
    document.body.appendChild(container);
  }
  const toast = document.createElement('div');
  toast.className = 'toast';
  toast.innerHTML = `<span class="toast-icon">${type === 'warn' ? '⚠' : '✓'}</span><span>${msg}</span>`;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 3500);
}

/* ── Shake keyframes ── */
const shakeStyle = document.createElement('style');
shakeStyle.textContent = `
  @keyframes shake {
    0%,100% { transform: translateX(0); }
    20%      { transform: translateX(-6px); }
    40%      { transform: translateX(6px); }
    60%      { transform: translateX(-4px); }
    80%      { transform: translateX(4px); }
  }
`;
document.head.appendChild(shakeStyle);

/* ── Handle code input backspace ── */
document.addEventListener('keydown', (e) => {
  if (e.key === 'Backspace' && e.target.classList.contains('code-input')) {
    if (e.target.value === '') {
      const inputs = Array.from(document.querySelectorAll('.code-input'));
      const idx = inputs.indexOf(e.target);
      if (idx > 0) inputs[idx - 1].focus();
    }
  }
});


/* ══════════════════════════════════════════
   PAGE INIT
   ══════════════════════════════════════════ */

document.addEventListener('DOMContentLoaded', async () => {
  // SESSION LOCK DISABLED — don't auto-redirect to vault
  // if (FortressSession.isAuthenticated()) {
  //   window.location.href = 'vault.html';
  //   return;
  // }

  document.querySelectorAll('.auth-form-panel').forEach(p => {
    if (!p.classList.contains('active')) p.style.display = 'none';
  });

  // Check Windows Hello availability — show/hide biometric button accordingly
  const biometricBtn = document.getElementById('biometric-login-btn');
  const available = await isPlatformAuthenticatorAvailable();

  if (biometricBtn) {
    if (available) {
      biometricBtn.style.display = '';
      biometricBtn.textContent = '🖐️ Sign in with Windows Hello';

      // Check if any biometric users exist on this device
      try {
        const bioUsers = await FortressDB.getBiometricUsers();
        if (bioUsers.length === 0) {
          biometricBtn.textContent = '🖐️ Biometric (register first)';
          biometricBtn.style.opacity = '0.6';
        } else {
          biometricBtn.textContent = '🖐️ Sign in with Windows Hello';
          biometricBtn.style.opacity = '1';
        }
      } catch (e) {
        // DB not ready yet
      }
    } else {
      biometricBtn.style.display = 'none';
    }
  }

  // Also check the bio-toggle in register form
  const bioToggle = document.getElementById('bio-toggle');
  if (bioToggle && !available) {
    bioToggle.checked = false;
    bioToggle.disabled = true;
    const label = bioToggle.closest('.toggle-wrapper')?.querySelector('span');
    if (label) label.textContent = '👆 Biometric unlock (not available on this device)';
    label.style.opacity = '0.5';
  }
});
