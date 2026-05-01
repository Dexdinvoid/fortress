/**
 * src/twoFactorManager.ts — 2FA Manager Page Controller (Module 5)
 *
 * Orchestrates all 2FA modules on the standalone 2fa-manager.html page.
 * Imports and wires: totp.ts, backupCodes.ts, recovery.ts, auditLog.ts.
 * Fetches all statuses in parallel on page load via Promise.all().
 * Handles modal open/close, loading spinners, and toast notifications.
 */

/* ── Global helpers (used by all modules) ────────────────────── */

/**
 * Show a toast notification.
 *
 * @param msg  - The message to display.
 * @param type - 'success' | 'error' | 'loading'
 */
function showToast(msg: string, type: string = 'success'): void {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const toast = document.createElement('div');
  toast.className = 'toast';
  const icon = type === 'error' ? '⚠' : type === 'loading' ? '⟳' : '✓';
  toast.innerHTML = `<span class="toast-icon">${icon}</span><span>${msg}</span>`;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 4000);
}

/**
 * Close the TOTP setup modal.
 */
function closeTOTPModal(): void {
  const modal = document.getElementById('totp-setup-modal');
  if (modal) modal.classList.add('hidden');
}

/**
 * Close the TOTP disable modal.
 */
function closeTOTPDisableModal(): void {
  const modal = document.getElementById('totp-disable-modal');
  if (modal) modal.classList.add('hidden');
}

/**
 * Open the TOTP disable confirmation modal.
 */
function openTOTPDisableModal(): void {
  const modal = document.getElementById('totp-disable-modal');
  if (modal) modal.classList.remove('hidden');
  const input = document.getElementById('totp-disable-otp') as HTMLInputElement | null;
  if (input) { input.value = ''; input.focus(); }
}

/**
 * Handle TOTP disable form submission.
 */
async function handleDisableTOTP(): Promise<void> {
  const input = document.getElementById('totp-disable-otp') as HTMLInputElement | null;
  if (!input) return;
  const success = await disableTOTP(input.value.trim());
  if (success) closeTOTPDisableModal();
}

/* ── Refresh all statuses ────────────────────────────────────── */

/**
 * Fetch status for all 2FA sections in parallel and update UI.
 *
 * Uses Promise.all() for concurrent fetching of:
 *   - TOTP status
 *   - Backup code status
 *   - Recovery key status
 *   - Audit log (first page)
 *   - Suspicious events check
 */
async function refreshAllStatus(): Promise<void> {
  try {
    const [totpStatus, backupStatus, recoveryStatus] = await Promise.all([
      getTOTPStatus(),
      getBackupCodeStatus(),
      getRecoveryStatus(),
    ]);

    // ── Update TOTP card ──
    const totpBadge = document.getElementById('totp-status-badge');
    const totpDate = document.getElementById('totp-enrolled-date');
    const totpSetupBtn = document.getElementById('totp-setup-btn');
    const totpDisableBtn = document.getElementById('totp-disable-btn');

    if (totpBadge) {
      if (totpStatus.enabled) {
        totpBadge.className = 'status-badge status-active';
        totpBadge.textContent = 'Enabled';
      } else {
        totpBadge.className = 'status-badge status-inactive';
        totpBadge.textContent = 'Disabled';
      }
    }
    if (totpDate) {
      totpDate.textContent = totpStatus.enrolled_at
        ? `Enrolled: ${new Date(totpStatus.enrolled_at).toLocaleDateString()}`
        : 'Not enrolled';
    }
    if (totpSetupBtn) totpSetupBtn.style.display = totpStatus.enabled ? 'none' : 'inline-flex';
    if (totpDisableBtn) totpDisableBtn.style.display = totpStatus.enabled ? 'inline-flex' : 'none';

    // ── Update global status bar ──
    const globalBadge = document.getElementById('global-2fa-badge');
    if (globalBadge) {
      if (totpStatus.enabled) {
        globalBadge.className = 'status-badge status-active';
        globalBadge.innerHTML = '🛡 2FA Active';
      } else {
        globalBadge.className = 'status-badge status-inactive';
        globalBadge.innerHTML = '⚠ 2FA Disabled';
      }
    }

    // ── Update backup codes card ──
    updateBackupCodesUI(backupStatus);

    // ── Update recovery card ──
    const recoveryBadge = document.getElementById('recovery-key-status');
    const recoveryDate = document.getElementById('recovery-key-date');
    const genBtn = document.getElementById('recovery-generate-btn');

    if (recoveryBadge) {
      recoveryBadge.textContent = recoveryStatus.has_key ? 'Set' : 'Not set';
      recoveryBadge.className = recoveryStatus.has_key
        ? 'status-badge status-active'
        : 'status-badge status-inactive';
    }
    if (recoveryDate) {
      recoveryDate.textContent = recoveryStatus.created_at
        ? `Created: ${new Date(recoveryStatus.created_at).toLocaleDateString()}`
        : '';
    }
    if (genBtn) {
      genBtn.textContent = recoveryStatus.has_key ? '🔄 Regenerate' : '🗝 Generate Recovery Key';
    }

    // ── Load audit log ──
    loadAuditLog(0);

  } catch (err) {
    console.error('[2FA Manager] Failed to refresh status:', err);
  }
}

/* ── Page initialization ─────────────────────────────────────── */

document.addEventListener('DOMContentLoaded', () => {
  refreshAllStatus();
});
