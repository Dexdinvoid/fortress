/**
 * src/backupCodes.ts — Backup Codes Frontend (Module 2)
 *
 * Displays, generates, downloads, and copies single-use backup codes.
 * Codes are formatted as XXXX-XXXX in a styled 2-column grid.
 * Includes "Download as .txt" and "Copy all" actions.
 */

/** Backup code status response */
interface BackupCodeStatus {
  total: number;
  used: number;
  remaining: number;
  last_generated_at: string | null;
}

/**
 * Generate new backup codes and display them in the UI.
 *
 * POST /api/2fa/backup/generate → returns plaintext code list.
 * Displays codes in a styled 2-column monospace grid with download
 * and copy buttons. Shows a warning that codes won't be shown again.
 *
 * @returns Resolves when codes are displayed.
 */
async function showBackupCodes(): Promise<void> {
  const container = document.getElementById('backup-codes-grid');
  const statusEl = document.getElementById('backup-status');
  const warningEl = document.getElementById('backup-warning');
  const actionsEl = document.getElementById('backup-actions');

  if (!container) return;

  container.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);">Generating codes...</div>';

  try {
    const res = await fetch('/api/2fa/backup/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    const json = await res.json();

    if (!json.success || !json.data) {
      container.innerHTML = `<div style="color:var(--danger)">${json.error || 'Failed to generate codes'}</div>`;
      return;
    }

    const codes: string[] = json.data.codes;

    // Render 2-column grid
    container.innerHTML = codes.map((code: string, i: number) =>
      `<div class="backup-code-item">
        <span class="backup-code-index">${i + 1}.</span>
        <code class="backup-code-value">${code}</code>
      </div>`
    ).join('');

    // Show warning banner
    if (warningEl) warningEl.style.display = 'flex';

    // Show download/copy actions
    if (actionsEl) actionsEl.style.display = 'flex';

    // Store codes temporarily for download/copy
    (window as any).__backupCodes = codes;

    showToast(`${codes.length} backup codes generated`, 'success');
  } catch {
    container.innerHTML = '<div style="color:var(--danger)">Network error</div>';
  }
}

/**
 * Download backup codes as a plain text file.
 *
 * Creates a Blob with all codes and triggers a client-side download
 * named "FortressID-backup-codes.txt".
 */
function downloadBackupCodes(): void {
  const codes: string[] = (window as any).__backupCodes;
  if (!codes || codes.length === 0) return;

  const header = '═══════════════════════════════════\n  FortressID — Backup Recovery Codes\n  Generated: ' + new Date().toISOString() + '\n═══════════════════════════════════\n\n';
  const footer = '\n\n⚠ Each code can only be used ONCE.\n⚠ Store these codes in a safe place.\n⚠ These codes cannot be shown again.\n';
  const content = header + codes.map((c: string, i: number) => `  ${String(i + 1).padStart(2, ' ')}. ${c}`).join('\n') + footer;

  const blob = new Blob([content], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'FortressID-backup-codes.txt';
  a.click();
  URL.revokeObjectURL(url);

  showToast('Backup codes downloaded', 'success');
}

/**
 * Copy all backup codes to the clipboard.
 */
async function copyBackupCodes(): Promise<void> {
  const codes: string[] = (window as any).__backupCodes;
  if (!codes || codes.length === 0) return;

  const text = codes.join('\n');
  try {
    await navigator.clipboard.writeText(text);
    showToast('Codes copied to clipboard', 'success');
  } catch {
    // Fallback for older browsers
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    showToast('Codes copied', 'success');
  }
}

/**
 * Fetch backup code status from the server.
 *
 * @returns Backup code status object.
 */
async function getBackupCodeStatus(): Promise<BackupCodeStatus> {
  try {
    const res = await fetch('/api/2fa/backup/status');
    const json = await res.json();
    return json.data || { total: 0, used: 0, remaining: 0, last_generated_at: null };
  } catch {
    return { total: 0, used: 0, remaining: 0, last_generated_at: null };
  }
}

/**
 * Update the backup codes card UI with current status.
 *
 * @param status - The backup code status object.
 */
function updateBackupCodesUI(status: BackupCodeStatus): void {
  const remainingEl = document.getElementById('backup-remaining');
  const totalEl = document.getElementById('backup-total');
  const dateEl = document.getElementById('backup-generated-date');
  const warningBanner = document.getElementById('backup-depleted-warning');

  if (remainingEl) remainingEl.textContent = String(status.remaining);
  if (totalEl) totalEl.textContent = String(status.total);
  if (dateEl) {
    dateEl.textContent = status.last_generated_at
      ? new Date(status.last_generated_at).toLocaleDateString()
      : 'Never';
  }

  // Show warning if no codes remain
  if (warningBanner) {
    warningBanner.style.display = status.total > 0 && status.remaining === 0 ? 'flex' : 'none';
  }
}
