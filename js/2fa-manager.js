/* ============================================================
   js/2fa-manager.js — Compiled 2FA Manager Frontend Bundle
   Combines: totp.ts, backupCodes.ts, recovery.ts, auditLog.ts,
   twoFactorManager.ts into a single browser-ready JS file.
   ============================================================ */

/* ── Toast helper ────────────────────────────────────────────── */
function showToast(msg, type) {
  type = type || 'success';
  var container = document.getElementById('toast-container');
  if (!container) return;
  var toast = document.createElement('div');
  toast.className = 'toast';
  var icon = type === 'error' ? '\u26A0' : type === 'loading' ? '\u27F3' : '\u2713';
  toast.innerHTML = '<span class="toast-icon">' + icon + '</span><span>' + msg + '</span>';
  container.appendChild(toast);
  setTimeout(function() { toast.remove(); }, 4000);
}

/* ═══════════════════════════════════════════════════════════════
   MODULE 1 — TOTP (Google Authenticator)
   ═══════════════════════════════════════════════════════════════ */
var _totpFailCount = 0;
var _totpLockUntil = 0;

async function setupTOTP() {
  var modal = document.getElementById('totp-setup-modal');
  var qrImg = document.getElementById('totp-qr-img');
  var secretDisplay = document.getElementById('totp-secret-display');
  var otpInput = document.getElementById('totp-otp-input');
  var statusEl = document.getElementById('totp-setup-status');
  if (!modal) return;
  modal.classList.remove('hidden');
  if (statusEl) statusEl.textContent = 'Generating TOTP secret...';
  try {
    var res = await fetch('/api/2fa/totp/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    var json = await res.json();
    if (!json.success || !json.data) {
      if (statusEl) statusEl.textContent = json.error || 'Failed to generate TOTP';
      return;
    }
    if (qrImg) {
      qrImg.src = 'data:image/png;base64,' + json.data.qr_code_base64;
      qrImg.style.display = 'block';
    }
    if (secretDisplay) {
      secretDisplay.textContent = json.data.secret.match(/.{1,4}/g).join(' ');
    }
    if (otpInput) { otpInput.value = ''; otpInput.focus(); }
    if (statusEl) statusEl.textContent = 'Scan the QR code with Google Authenticator';
  } catch(e) {
    if (statusEl) statusEl.textContent = 'Network error \u2014 is the server running?';
  }
}

async function enableTOTP() {
  var otpInput = document.getElementById('totp-otp-input');
  var statusEl = document.getElementById('totp-setup-status');
  if (!otpInput) return false;
  var otp = otpInput.value.trim();
  if (otp.length !== 6 || !/^\d{6}$/.test(otp)) {
    if (statusEl) statusEl.textContent = 'Enter a valid 6-digit code';
    return false;
  }
  try {
    var res = await fetch('/api/2fa/totp/enable', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ otp_code: otp })
    });
    var json = await res.json();
    if (json.success) {
      if (statusEl) { statusEl.textContent = '\u2713 TOTP enabled successfully!'; statusEl.style.color = 'var(--success)'; }
      showToast('TOTP enabled successfully', 'success');
      setTimeout(function() { closeTOTPModal(); refreshAllStatus(); }, 1500);
      return true;
    } else {
      if (statusEl) statusEl.textContent = json.error || 'Invalid code \u2014 try again';
      return false;
    }
  } catch(e) {
    if (statusEl) statusEl.textContent = 'Network error';
    return false;
  }
}

async function verifyTOTPOnLogin(otp_code) {
  var now = Date.now();
  if (now < _totpLockUntil) {
    var remaining = Math.ceil((_totpLockUntil - now) / 1000);
    showToast('Too many attempts. Wait ' + remaining + 's', 'error');
    return false;
  }
  try {
    var res = await fetch('/api/2fa/totp/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ otp_code: otp_code.trim() })
    });
    if (res.ok) { _totpFailCount = 0; return true; }
    _totpFailCount++;
    if (_totpFailCount >= 3) {
      _totpLockUntil = Date.now() + 30000;
      _totpFailCount = 0;
      startLockoutCountdown(30);
    }
    return false;
  } catch(e) { return false; }
}

async function disableTOTP(otp_code) {
  try {
    var res = await fetch('/api/2fa/totp/disable', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ otp_code: otp_code })
    });
    var json = await res.json();
    if (json.success) { showToast('TOTP disabled', 'success'); refreshAllStatus(); }
    return json.success;
  } catch(e) { return false; }
}

function startLockoutCountdown(seconds) {
  var el = document.getElementById('totp-lockout-timer');
  if (!el) return;
  el.style.display = 'block';
  var remaining = seconds;
  var interval = setInterval(function() {
    remaining--;
    el.textContent = 'Locked \u2014 try again in ' + remaining + 's';
    if (remaining <= 0) { clearInterval(interval); el.style.display = 'none'; }
  }, 1000);
  el.textContent = 'Locked \u2014 try again in ' + remaining + 's';
}

async function getTOTPStatus() {
  try {
    var res = await fetch('/api/2fa/totp/status');
    var json = await res.json();
    return json.data || { enabled: false, enrolled_at: null };
  } catch(e) { return { enabled: false, enrolled_at: null }; }
}

function closeTOTPModal() {
  var modal = document.getElementById('totp-setup-modal');
  if (modal) modal.classList.add('hidden');
}

function closeTOTPDisableModal() {
  var modal = document.getElementById('totp-disable-modal');
  if (modal) modal.classList.add('hidden');
}

function openTOTPDisableModal() {
  var modal = document.getElementById('totp-disable-modal');
  if (modal) modal.classList.remove('hidden');
  var input = document.getElementById('totp-disable-otp');
  if (input) { input.value = ''; input.focus(); }
}

async function handleDisableTOTP() {
  var input = document.getElementById('totp-disable-otp');
  if (!input) return;
  var success = await disableTOTP(input.value.trim());
  if (success) closeTOTPDisableModal();
}

/* ═══════════════════════════════════════════════════════════════
   MODULE 2 — Backup Codes
   ═══════════════════════════════════════════════════════════════ */
async function showBackupCodes() {
  var container = document.getElementById('backup-codes-grid');
  var warningEl = document.getElementById('backup-warning');
  var actionsEl = document.getElementById('backup-actions');
  if (!container) return;
  container.innerHTML = '<div style="text-align:center;padding:20px;color:var(--text-muted);grid-column:span 2;">Generating codes...</div>';
  try {
    var res = await fetch('/api/2fa/backup/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    var json = await res.json();
    if (!json.success || !json.data) {
      container.innerHTML = '<div style="color:var(--danger);grid-column:span 2;">' + (json.error || 'Failed') + '</div>';
      return;
    }
    var codes = json.data.codes;
    container.innerHTML = codes.map(function(code, i) {
      return '<div class="backup-code-item"><span class="backup-code-index">' + (i+1) + '.</span><code class="backup-code-value">' + code + '</code></div>';
    }).join('');
    if (warningEl) warningEl.style.display = 'flex';
    if (actionsEl) actionsEl.style.display = 'flex';
    window.__backupCodes = codes;
    showToast(codes.length + ' backup codes generated', 'success');
  } catch(e) {
    container.innerHTML = '<div style="color:var(--danger);grid-column:span 2;">Network error</div>';
  }
}

function downloadBackupCodes() {
  var codes = window.__backupCodes;
  if (!codes || !codes.length) return;
  var header = '=======================================\n  FortressID Backup Recovery Codes\n  Generated: ' + new Date().toISOString() + '\n=======================================\n\n';
  var footer = '\n\nEach code can only be used ONCE.\nStore these codes in a safe place.\nThese codes cannot be shown again.\n';
  var content = header + codes.map(function(c, i) { return '  ' + String(i+1).padStart(2,' ') + '. ' + c; }).join('\n') + footer;
  var blob = new Blob([content], { type: 'text/plain' });
  var url = URL.createObjectURL(blob);
  var a = document.createElement('a');
  a.href = url;
  a.download = 'FortressID-backup-codes.txt';
  a.click();
  URL.revokeObjectURL(url);
  showToast('Backup codes downloaded', 'success');
}

async function copyBackupCodes() {
  var codes = window.__backupCodes;
  if (!codes || !codes.length) return;
  try {
    await navigator.clipboard.writeText(codes.join('\n'));
    showToast('Codes copied to clipboard', 'success');
  } catch(e) {
    var ta = document.createElement('textarea');
    ta.value = codes.join('\n');
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    showToast('Codes copied', 'success');
  }
}

async function getBackupCodeStatus() {
  try {
    var res = await fetch('/api/2fa/backup/status');
    var json = await res.json();
    return json.data || { total: 0, used: 0, remaining: 0, last_generated_at: null };
  } catch(e) { return { total: 0, used: 0, remaining: 0, last_generated_at: null }; }
}

function updateBackupCodesUI(status) {
  var remainingEl = document.getElementById('backup-remaining');
  var totalEl = document.getElementById('backup-total');
  var dateEl = document.getElementById('backup-generated-date');
  var warningBanner = document.getElementById('backup-depleted-warning');
  if (remainingEl) remainingEl.textContent = String(status.remaining);
  if (totalEl) totalEl.textContent = String(status.total);
  if (dateEl) dateEl.textContent = status.last_generated_at ? new Date(status.last_generated_at).toLocaleDateString() : 'Never';
  if (warningBanner) warningBanner.style.display = status.total > 0 && status.remaining === 0 ? 'flex' : 'none';
}

/* ═══════════════════════════════════════════════════════════════
   MODULE 3 — Recovery
   ═══════════════════════════════════════════════════════════════ */
async function generateRecoveryKey() {
  var keyDisplay = document.getElementById('recovery-key-display');
  var statusEl = document.getElementById('recovery-status');
  if (!keyDisplay) return;
  keyDisplay.textContent = 'Generating...';
  try {
    var res = await fetch('/api/2fa/recovery/generate-key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    });
    var json = await res.json();
    if (!json.success || !json.data) { keyDisplay.textContent = json.error || 'Failed'; return; }
    var key = json.data.recovery_key;
    window.__recoveryKey = key;
    keyDisplay.textContent = key.replace(/[A-F0-9]/gi, '\u25CF');
    keyDisplay.dataset.revealed = 'false';
    keyDisplay.dataset.key = key;
    var revealBtn = document.getElementById('recovery-reveal-btn');
    if (revealBtn) revealBtn.style.display = 'inline-flex';
    var copyBtn = document.getElementById('recovery-copy-btn');
    if (copyBtn) copyBtn.style.display = 'inline-flex';
    if (statusEl) { statusEl.textContent = '\u26A0 Store this key offline. It cannot be shown again.'; statusEl.style.color = 'var(--warning)'; }
    showToast('Recovery key generated \u2014 save it now!', 'success');
    refreshAllStatus();
  } catch(e) { keyDisplay.textContent = 'Network error'; }
}

function toggleRecoveryKeyReveal() {
  var keyDisplay = document.getElementById('recovery-key-display');
  var revealBtn = document.getElementById('recovery-reveal-btn');
  if (!keyDisplay) return;
  var isRevealed = keyDisplay.dataset.revealed === 'true';
  var key = keyDisplay.dataset.key || '';
  if (isRevealed) {
    keyDisplay.textContent = key.replace(/[A-F0-9]/gi, '\u25CF');
    keyDisplay.dataset.revealed = 'false';
    if (revealBtn) revealBtn.textContent = '\uD83D\uDC41 Reveal';
  } else {
    keyDisplay.textContent = key;
    keyDisplay.dataset.revealed = 'true';
    if (revealBtn) revealBtn.textContent = '\uD83D\uDD12 Hide';
  }
}

async function copyRecoveryKey() {
  var key = window.__recoveryKey;
  if (!key) return;
  try { await navigator.clipboard.writeText(key); showToast('Recovery key copied', 'success'); }
  catch(e) { showToast('Copy failed', 'error'); }
}

async function startRecoveryFlow() {
  var emailInput = document.getElementById('recovery-email');
  var statusEl = document.getElementById('recovery-flow-status');
  if (!emailInput) return;
  var email = emailInput.value.trim();
  if (!email) { if (statusEl) statusEl.textContent = 'Enter your email address'; return; }
  try {
    var res = await fetch('/api/2fa/recovery/initiate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: email })
    });
    var json = await res.json();
    if (json.success) {
      var step1 = document.getElementById('recovery-step-1');
      var step2 = document.getElementById('recovery-step-2');
      if (step1) step1.style.display = 'none';
      if (step2) step2.style.display = 'block';
      if (json.data && json.data.token) window.__recoveryToken = json.data.token;
      if (statusEl) statusEl.textContent = 'Check your email for the recovery link';
    } else {
      if (statusEl) statusEl.textContent = json.error || 'Email not found';
    }
  } catch(e) { if (statusEl) statusEl.textContent = 'Network error'; }
}

async function completeRecovery() {
  var keyInput = document.getElementById('recovery-key-input');
  var pwInput = document.getElementById('recovery-new-password');
  var statusEl = document.getElementById('recovery-flow-status');
  if (!keyInput || !pwInput) return false;
  var recoveryKey = keyInput.value.trim();
  var newPassword = pwInput.value;
  var token = window.__recoveryToken || '';
  if (!recoveryKey || !newPassword) { if (statusEl) statusEl.textContent = 'Fill in all fields'; return false; }
  if (newPassword.length < 8) { if (statusEl) statusEl.textContent = 'Password must be at least 8 characters'; return false; }
  try {
    var res = await fetch('/api/2fa/recovery/complete', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: token, recovery_key: recoveryKey, new_password: newPassword })
    });
    var json = await res.json();
    if (json.success) {
      showToast('Account recovered! Please log in.', 'success');
      setTimeout(function() { window.location.href = 'auth.html'; }, 2000);
      return true;
    } else {
      if (statusEl) statusEl.textContent = json.error || 'Recovery failed';
      return false;
    }
  } catch(e) { if (statusEl) statusEl.textContent = 'Network error'; return false; }
}

async function getRecoveryStatus() {
  try {
    var res = await fetch('/api/2fa/recovery/status');
    var json = await res.json();
    return json.data || { has_key: false, created_at: null };
  } catch(e) { return { has_key: false, created_at: null }; }
}

/* ═══════════════════════════════════════════════════════════════
   MODULE 4 — Audit Log
   ═══════════════════════════════════════════════════════════════ */
var EVENT_LABELS = {
  'TOTP_SETUP': '\uD83D\uDD10 TOTP Setup',
  'TOTP_VERIFY_SUCCESS': '\u2713 TOTP Verified',
  'TOTP_VERIFY_FAIL': '\u2715 TOTP Failed',
  'TOTP_DISABLED': '\uD83D\uDD13 TOTP Disabled',
  'BACKUP_CODE_USED': '\uD83D\uDD11 Backup Code Used',
  'BACKUP_CODE_GENERATED': '\uD83D\uDD04 Codes Generated',
  'RECOVERY_INITIATED': '\uD83D\uDCE7 Recovery Initiated',
  'RECOVERY_COMPLETED': '\u267B Recovery Completed',
  'RECOVERY_KEY_GENERATED': '\uD83D\uDDDD Recovery Key Generated'
};
var _auditPage = 0;
var AUDIT_PAGE_SIZE = 20;

async function loadAuditLog(page) {
  _auditPage = page || 0;
  var tableBody = document.getElementById('audit-table-body');
  var paginationEl = document.getElementById('audit-pagination');
  var warningEl = document.getElementById('audit-suspicious-warning');
  if (!tableBody) return;
  tableBody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--text-muted);">Loading audit log...</td></tr>';
  try {
    var results = await Promise.all([
      fetch('/api/2fa/audit?limit=' + AUDIT_PAGE_SIZE + '&offset=' + (_auditPage * AUDIT_PAGE_SIZE)),
      fetch('/api/2fa/audit/suspicious')
    ]);
    var logJson = await results[0].json();
    var suspiciousJson = await results[1].json();
    var entries = (logJson.data && logJson.data.entries) || [];
    var totalCount = (logJson.data && logJson.data.total) || 0;
    var suspicious = suspiciousJson.data || [];

    if (warningEl) {
      if (suspicious.length > 0) {
        warningEl.style.display = 'flex';
        var ips = [];
        suspicious.forEach(function(s) { if (ips.indexOf(s.ip_address) === -1) ips.push(s.ip_address); });
        warningEl.innerHTML = '<span style="font-size:18px;">\u26A0</span><div><strong>Suspicious Login Attempts Detected</strong><div style="font-size:var(--text-xs);color:var(--text-muted);margin-top:2px;">' + suspicious.length + ' failed attempts in the last 10 minutes from ' + ips.join(', ') + '</div></div>';
      } else {
        warningEl.style.display = 'none';
      }
    }

    if (entries.length === 0) {
      tableBody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--text-muted);">No audit events recorded</td></tr>';
    } else {
      tableBody.innerHTML = entries.map(function(entry) {
        var label = EVENT_LABELS[entry.event_type] || entry.event_type;
        var statusClass = entry.success ? 'audit-success' : 'audit-failure';
        var statusIcon = entry.success ? '\u2713' : '\u2715';
        var timeAgo = formatTimeAgo(entry.timestamp);
        var device = parseUserAgent(entry.user_agent);
        return '<tr class="' + statusClass + '"><td class="audit-event">' + label + '</td><td class="audit-status">' + statusIcon + '</td><td class="audit-ip">' + (entry.ip_address || '\u2014') + '</td><td class="audit-device">' + device + '</td><td class="audit-time" title="' + new Date(entry.timestamp).toLocaleString() + '">' + timeAgo + '</td></tr>';
      }).join('');
    }

    if (paginationEl) {
      var totalPages = Math.ceil(totalCount / AUDIT_PAGE_SIZE);
      paginationEl.innerHTML = '<button class="btn btn-ghost btn-sm" ' + (_auditPage <= 0 ? 'disabled' : '') + ' onclick="loadAuditLog(' + (_auditPage - 1) + ')">\u2190 Previous</button><span style="font-size:var(--text-xs);color:var(--text-muted);">Page ' + (_auditPage + 1) + ' of ' + Math.max(1, totalPages) + '</span><button class="btn btn-ghost btn-sm" ' + (_auditPage >= totalPages - 1 ? 'disabled' : '') + ' onclick="loadAuditLog(' + (_auditPage + 1) + ')">Next \u2192</button>';
    }
  } catch(e) {
    tableBody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--danger);">Failed to load audit log</td></tr>';
  }
}

function formatTimeAgo(isoString) {
  var diff = Date.now() - new Date(isoString).getTime();
  var seconds = Math.floor(diff / 1000);
  var minutes = Math.floor(seconds / 60);
  var hours = Math.floor(minutes / 60);
  var days = Math.floor(hours / 24);
  if (seconds < 60) return 'Just now';
  if (minutes < 60) return minutes + 'm ago';
  if (hours < 24) return hours + 'h ago';
  if (days < 30) return days + 'd ago';
  return new Date(isoString).toLocaleDateString();
}

function parseUserAgent(ua) {
  if (!ua) return '\u2014';
  if (ua.indexOf('Chrome') > -1) return 'Chrome';
  if (ua.indexOf('Firefox') > -1) return 'Firefox';
  if (ua.indexOf('Safari') > -1) return 'Safari';
  if (ua.indexOf('Edge') > -1) return 'Edge';
  if (ua.indexOf('server') > -1) return 'Server';
  return ua.substring(0, 20) + '...';
}

/* ═══════════════════════════════════════════════════════════════
   PAGE CONTROLLER — Refresh All Status
   ═══════════════════════════════════════════════════════════════ */
async function refreshAllStatus() {
  try {
    var results = await Promise.all([getTOTPStatus(), getBackupCodeStatus(), getRecoveryStatus()]);
    var totpStatus = results[0];
    var backupStatus = results[1];
    var recoveryStatus = results[2];

    // TOTP card
    var totpBadge = document.getElementById('totp-status-badge');
    var totpDate = document.getElementById('totp-enrolled-date');
    var totpSetupBtn = document.getElementById('totp-setup-btn');
    var totpDisableBtn = document.getElementById('totp-disable-btn');
    if (totpBadge) {
      if (totpStatus.enabled) { totpBadge.className = 'status-badge status-active'; totpBadge.textContent = 'Enabled'; }
      else { totpBadge.className = 'status-badge status-inactive'; totpBadge.textContent = 'Disabled'; }
    }
    if (totpDate) totpDate.textContent = totpStatus.enrolled_at ? 'Enrolled: ' + new Date(totpStatus.enrolled_at).toLocaleDateString() : 'Not enrolled';
    if (totpSetupBtn) totpSetupBtn.style.display = totpStatus.enabled ? 'none' : 'inline-flex';
    if (totpDisableBtn) totpDisableBtn.style.display = totpStatus.enabled ? 'inline-flex' : 'none';

    // Global badge
    var globalBadge = document.getElementById('global-2fa-badge');
    if (globalBadge) {
      if (totpStatus.enabled) { globalBadge.className = 'status-badge status-active'; globalBadge.innerHTML = '\uD83D\uDEE1 2FA Active'; }
      else { globalBadge.className = 'status-badge status-inactive'; globalBadge.innerHTML = '\u26A0 2FA Disabled'; }
    }

    // Backup codes
    updateBackupCodesUI(backupStatus);

    // Recovery
    var recoveryBadge = document.getElementById('recovery-key-status');
    var recoveryDate = document.getElementById('recovery-key-date');
    var genBtn = document.getElementById('recovery-generate-btn');
    if (recoveryBadge) {
      recoveryBadge.textContent = recoveryStatus.has_key ? 'Set' : 'Not set';
      recoveryBadge.className = recoveryStatus.has_key ? 'status-badge status-active' : 'status-badge status-inactive';
    }
    if (recoveryDate) recoveryDate.textContent = recoveryStatus.created_at ? 'Created: ' + new Date(recoveryStatus.created_at).toLocaleDateString() : '';
    if (genBtn) genBtn.textContent = recoveryStatus.has_key ? '\uD83D\uDD04 Regenerate' : '\uD83D\uDDDD Generate Recovery Key';

    // Audit log
    loadAuditLog(0);
  } catch(err) { console.error('[2FA Manager] Refresh failed:', err); }
}

/* ── Init ── */
document.addEventListener('DOMContentLoaded', function() { refreshAllStatus(); });
