/**
 * src/recovery.ts — Account Recovery Frontend (Module 3)
 *
 * Handles recovery key generation/display, recovery flow initiation
 * (email + recovery key), and password reset completion.
 */

/** Recovery key status */
interface RecoveryStatus {
  has_key: boolean;
  created_at: string | null;
}

/**
 * Generate a new recovery key and display it to the user.
 *
 * POST /api/2fa/recovery/generate-key → returns formatted key.
 * Displays the key masked with a reveal toggle + copy button.
 * Shows a warning to store the key offline.
 *
 * @returns Resolves when the key is displayed.
 */
async function generateRecoveryKey(): Promise<void> {
  const keyDisplay = document.getElementById('recovery-key-display');
  const statusEl = document.getElementById('recovery-status');

  if (!keyDisplay) return;

  keyDisplay.textContent = 'Generating...';

  try {
    const res = await fetch('/api/2fa/recovery/generate-key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const json = await res.json();

    if (!json.success || !json.data) {
      keyDisplay.textContent = json.error || 'Failed to generate key';
      return;
    }

    const key: string = json.data.recovery_key;

    // Store for copy action
    (window as any).__recoveryKey = key;

    // Display masked by default
    keyDisplay.textContent = key.replace(/[A-F0-9]/gi, '●');
    keyDisplay.dataset.revealed = 'false';
    keyDisplay.dataset.key = key;

    // Show reveal toggle
    const revealBtn = document.getElementById('recovery-reveal-btn');
    if (revealBtn) revealBtn.style.display = 'inline-flex';

    // Show copy button
    const copyBtn = document.getElementById('recovery-copy-btn');
    if (copyBtn) copyBtn.style.display = 'inline-flex';

    if (statusEl) {
      statusEl.textContent = '⚠ Store this key offline. It cannot be shown again.';
      statusEl.style.color = 'var(--warning)';
    }

    showToast('Recovery key generated — save it now!', 'success');
  } catch {
    keyDisplay.textContent = 'Network error';
  }
}

/**
 * Toggle recovery key visibility (masked/revealed).
 */
function toggleRecoveryKeyReveal(): void {
  const keyDisplay = document.getElementById('recovery-key-display');
  const revealBtn = document.getElementById('recovery-reveal-btn');
  if (!keyDisplay) return;

  const isRevealed = keyDisplay.dataset.revealed === 'true';
  const key = keyDisplay.dataset.key || '';

  if (isRevealed) {
    keyDisplay.textContent = key.replace(/[A-F0-9]/gi, '●');
    keyDisplay.dataset.revealed = 'false';
    if (revealBtn) revealBtn.textContent = '👁 Reveal';
  } else {
    keyDisplay.textContent = key;
    keyDisplay.dataset.revealed = 'true';
    if (revealBtn) revealBtn.textContent = '🔒 Hide';
  }
}

/**
 * Copy the recovery key to clipboard.
 */
async function copyRecoveryKey(): Promise<void> {
  const key: string = (window as any).__recoveryKey;
  if (!key) return;

  try {
    await navigator.clipboard.writeText(key);
    showToast('Recovery key copied', 'success');
  } catch {
    showToast('Copy failed', 'error');
  }
}

/**
 * Start the account recovery flow.
 *
 * Renders a recovery form: email + recovery key input.
 * POST /api/2fa/recovery/initiate → shows "check your email" state.
 *
 * @returns Resolves when the flow is initiated.
 */
async function startRecoveryFlow(): Promise<void> {
  const emailInput = document.getElementById('recovery-email') as HTMLInputElement | null;
  const statusEl = document.getElementById('recovery-flow-status');

  if (!emailInput) return;

  const email = emailInput.value.trim();
  if (!email) {
    if (statusEl) statusEl.textContent = 'Enter your email address';
    return;
  }

  try {
    const res = await fetch('/api/2fa/recovery/initiate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    });
    const json = await res.json();

    if (json.success) {
      // Show step 2: recovery key + new password
      const step1 = document.getElementById('recovery-step-1');
      const step2 = document.getElementById('recovery-step-2');
      if (step1) step1.style.display = 'none';
      if (step2) step2.style.display = 'block';

      // Store token for dev (in prod it'd come via email link)
      if (json.data?.token) {
        (window as any).__recoveryToken = json.data.token;
      }

      if (statusEl) statusEl.textContent = 'Check your email for the recovery link';
    } else {
      if (statusEl) statusEl.textContent = json.error || 'Email not found';
    }
  } catch {
    if (statusEl) statusEl.textContent = 'Network error';
  }
}

/**
 * Complete the recovery: verify key + reset password.
 *
 * @returns True if recovery completed successfully.
 */
async function completeRecovery(): Promise<boolean> {
  const keyInput = document.getElementById('recovery-key-input') as HTMLInputElement | null;
  const pwInput = document.getElementById('recovery-new-password') as HTMLInputElement | null;
  const statusEl = document.getElementById('recovery-flow-status');

  if (!keyInput || !pwInput) return false;

  const recoveryKey = keyInput.value.trim();
  const newPassword = pwInput.value;
  const token = (window as any).__recoveryToken || '';

  if (!recoveryKey || !newPassword) {
    if (statusEl) statusEl.textContent = 'Fill in all fields';
    return false;
  }

  if (newPassword.length < 8) {
    if (statusEl) statusEl.textContent = 'Password must be at least 8 characters';
    return false;
  }

  try {
    const res = await fetch('/api/2fa/recovery/complete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        token,
        recovery_key: recoveryKey,
        new_password: newPassword,
      }),
    });
    const json = await res.json();

    if (json.success) {
      showToast('Account recovered! Please log in.', 'success');
      setTimeout(() => {
        window.location.href = 'auth.html';
      }, 2000);
      return true;
    } else {
      if (statusEl) statusEl.textContent = json.error || 'Recovery failed — check your key';
      return false;
    }
  } catch {
    if (statusEl) statusEl.textContent = 'Network error';
    return false;
  }
}

/**
 * Fetch recovery key status.
 *
 * @returns Recovery status object.
 */
async function getRecoveryStatus(): Promise<RecoveryStatus> {
  try {
    const res = await fetch('/api/2fa/recovery/status');
    const json = await res.json();
    return json.data || { has_key: false, created_at: null };
  } catch {
    return { has_key: false, created_at: null };
  }
}
