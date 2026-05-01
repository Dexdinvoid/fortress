/* ============================================================
   vault.js — Real Encrypted Vault with IndexedDB Storage
   All passwords AES-256-GCM encrypted. No hardcoded data.
   ============================================================ */

let currentFilter = 'all';
let currentSearch = '';
let vaultEntries = [];

/* ══════════════════════════════════════════
   LOAD & RENDER VAULT FROM INDEXEDDB
   ══════════════════════════════════════════ */

async function loadVault() {
  const email = FortressSession.getUserEmail();
  if (!email) return;

  try {
    // Load local entries from IndexedDB
    vaultEntries = await FortressDB.getEntries(email);

    // Also load remote entries from Pinata backend (shared with extension)
    if (typeof VaultAPI !== 'undefined' && VaultAPI.isLoggedIn()) {
      try {
        const remoteEntries = await VaultAPI.listEntries();
        // Merge: add remote entries that aren't in local DB (by domain)
        const localDomains = new Set(vaultEntries.map(e => e.domain));
        for (const remote of remoteEntries) {
          if (!localDomains.has(remote.domain)) {
            // Create a display-compatible entry from remote data
            vaultEntries.push({
              id: remote.id,
              userId: email.toLowerCase(),
              domain: remote.domain,
              username: remote.username_hint || '••••',
              encryptedPassword: null,
              emoji: FortressDB.domainEmoji(remote.domain),
              healthStatus: 'UNKNOWN',
              healthScore: 0,
              createdAt: new Date(remote.created_at).getTime() || Date.now(),
              updatedAt: new Date(remote.updated_at).getTime() || Date.now(),
              _remote: true,      // Flag: stored on Pinata
              _cid: remote.cid,   // IPFS content hash
            });
          }
        }
        console.log(`[Vault] Merged ${remoteEntries.length} remote entries`);
      } catch (apiErr) {
        console.warn('[Vault] Remote sync skipped:', apiErr.message);
      }
    }

    updateStats();
    renderVault(getFilteredEntries());
  } catch (err) {
    console.error('[Vault] Load failed:', err);
    showVaultToast('❌ Failed to load vault: ' + err.message);
  }
}

function updateStats() {
  const total = vaultEntries.length;
  const strong = vaultEntries.filter(e => e.healthStatus === 'SECURE' || e.healthScore >= 3).length;
  const weak = vaultEntries.filter(e => e.healthStatus === 'WEAK' || e.healthStatus === 'FAIR').length;
  const breached = vaultEntries.filter(e => e.healthStatus === 'COMPROMISED').length;

  const statTotal = document.getElementById('stat-total');
  const statStrong = document.getElementById('stat-strong');
  const statWeak = document.getElementById('stat-weak');
  const statBreach = document.getElementById('stat-breach');

  if (statTotal) statTotal.textContent = total;
  if (statStrong) statStrong.textContent = strong;
  if (statWeak) statWeak.textContent = weak;
  if (statBreach) statBreach.textContent = breached;

  // Update filter tab counts
  const fAll = document.getElementById('f-all');
  const fWeak = document.getElementById('f-weak');
  const fBreach = document.getElementById('f-breach');

  if (fAll) fAll.textContent = `All (${total})`;
  if (fWeak) fWeak.textContent = `⚠ Weak (${weak})`;
  if (fBreach) fBreach.textContent = `🔴 Breached (${breached})`;
}

/* ── Map health status to display ── */
function healthToDisplay(entry) {
  if (entry.healthStatus === 'COMPROMISED') return { key: 'breach', label: 'Breached', color: 'var(--danger)' };
  if (entry.healthStatus === 'WEAK')        return { key: 'weak', label: 'Weak', color: 'var(--warning)' };
  if (entry.healthStatus === 'FAIR')        return { key: 'weak', label: 'Fair', color: '#eab308' };
  return { key: 'strong', label: 'Strong', color: 'var(--success)' };
}

function timeAgo(timestamp) {
  const diff = Date.now() - timestamp;
  const minutes = Math.floor(diff / 60000);
  const hours = Math.floor(diff / 3600000);
  const days = Math.floor(diff / 86400000);

  if (minutes < 1) return 'Just now';
  if (minutes < 60) return `${minutes} min ago`;
  if (hours < 24) return `${hours} hours ago`;
  if (days < 30) return `${days} days ago`;
  if (days < 365) return `${Math.floor(days / 30)} months ago`;
  return `${Math.floor(days / 365)} years ago`;
}

/* ── Render Vault List ── */
function renderVault(entries) {
  const list  = document.getElementById('vault-list');
  const empty = document.getElementById('empty-state');
  if (!list) return;

  list.innerHTML = '';

  if (!entries.length) {
    list.style.display = 'none';
    if (empty) empty.style.display = 'block';
    return;
  }

  list.style.display = 'flex';
  if (empty) empty.style.display = 'none';

  entries.forEach((entry, idx) => {
    const h = healthToDisplay(entry);

    const el = document.createElement('div');
    el.className = 'vault-entry';
    el.style.animationDelay = `${idx * 0.04}s`;

    // Build encrypted password preview (first 8 hex chars)
    const encPreview = entry.encryptedPassword ? entry.encryptedPassword.substring(0, 20) + '…' : '[IPFS Blob]';

    el.innerHTML = `
      <div class="entry-favicon" style="background:rgba(123,63,228,0.12);border:1px solid rgba(123,63,228,0.2);">
        ${entry.emoji}
      </div>
      <div class="entry-info">
        <div class="entry-domain">${entry.domain}</div>
        <div class="entry-username">${entry.username}</div>
      </div>
      <span class="badge" style="font-size:10px;padding:3px 10px;${
        h.key === 'breach'
          ? 'background:rgba(239,68,68,0.12);border-color:rgba(239,68,68,0.3);color:var(--danger)'
          : h.key === 'weak'
          ? 'background:rgba(245,158,11,0.12);border-color:rgba(245,158,11,0.3);color:var(--warning)'
          : 'background:rgba(16,185,129,0.12);border-color:rgba(16,185,129,0.3);color:var(--success)'
      }">${h.label}</span>
      <div class="entry-health ${h.key}"></div>
      <div class="entry-updated">${timeAgo(entry.updatedAt)}</div>
      <div class="entry-actions">
        <button class="btn-icon" onclick="viewPassword('${entry.id}')" title="View encrypted/decrypted" style="font-size:14px">👁</button>
        <button class="btn-icon" onclick="copyVaultEntry('${entry.id}')" title="Copy password" style="font-size:14px">⎘</button>
        <button class="btn-icon" onclick="editEntry('${entry.id}')" title="Edit" style="font-size:14px">✎</button>
        <button class="btn-icon" onclick="deleteEntry('${entry.id}')" title="Delete" style="font-size:14px;color:var(--danger)">✕</button>
      </div>
    `;
    list.appendChild(el);
  });
}

function getFilteredEntries() {
  return vaultEntries.filter(entry => {
    let matchesFilter = true;
    if (currentFilter === 'weak') matchesFilter = entry.healthStatus === 'WEAK' || entry.healthStatus === 'FAIR';
    else if (currentFilter === 'breach') matchesFilter = entry.healthStatus === 'COMPROMISED';
    else if (currentFilter === 'strong') matchesFilter = entry.healthStatus === 'SECURE';

    const matchesSearch = !currentSearch ||
      entry.domain.includes(currentSearch.toLowerCase()) ||
      entry.username.toLowerCase().includes(currentSearch.toLowerCase());

    return matchesFilter && matchesSearch;
  });
}

/* ── Filter & Search ── */
window.setFilter = function(filter, btn) {
  currentFilter = filter;
  document.querySelectorAll('.filter-tab').forEach(t => t.classList.remove('active'));
  if (btn) btn.classList.add('active');
  renderVault(getFilteredEntries());
};

window.filterVault = function(query) {
  currentSearch = query.trim();
  renderVault(getFilteredEntries());
};


/* ══════════════════════════════════════════
   ENTRY ACTIONS — Real decrypt, copy, delete
   ══════════════════════════════════════════ */

async function getDecryptedPassword(entry, masterPassword) {
  if (entry._remote) {
    const auth = VaultAPI.getAuth();
    if (!auth) throw new Error("API not authenticated");
    const blob = await VaultAPI.fetchBlob(entry._cid);
    const cred = await VaultCrypto.decryptCredential(blob, masterPassword, auth.salt);
    return { password: cred.password, blob: blob };
  } else {
    const password = await FortressDB.decryptEntryPassword(entry, masterPassword);
    return { password: password, blob: entry.encryptedPassword };
  }
}

/**
 * View password — shows encrypted hex and decrypted plaintext.
 */
window.viewPassword = async function(id) {
  const entry = vaultEntries.find(e => e.id === id);
  if (!entry) return;

  const masterPassword = FortressSession.getMasterPassword();

  // Create a modal showing encrypted → decrypted
  const modal = document.createElement('div');
  modal.className = 'modal-overlay';
  modal.id = 'view-pwd-modal';
  modal.innerHTML = `
    <div class="modal" style="max-width:500px;">
      <div class="modal-header">
        <h3 style="font-size:var(--text-lg)">${entry.emoji} ${entry.domain}</h3>
        <button class="modal-close" onclick="document.getElementById('view-pwd-modal').remove()">✕</button>
      </div>
      <div style="margin-bottom:16px;">
        <label style="font-size:12px;color:var(--text-muted);display:block;margin-bottom:4px;">Username</label>
        <div style="font-family:var(--font-mono);font-size:14px;color:var(--text-primary);">${entry.username}</div>
      </div>
      <div style="margin-bottom:16px;">
        <label style="font-size:12px;color:var(--text-muted);display:block;margin-bottom:4px;">🔒 Encrypted Password ${entry._remote ? '(IPFS Blob)' : '(AES-256-GCM)'}</label>
        <div id="enc-pw-display" style="font-family:var(--font-mono);font-size:11px;color:#ef4444;word-break:break-all;background:rgba(239,68,68,0.05);padding:10px;border-radius:6px;border:1px solid rgba(239,68,68,0.15);max-height:60px;overflow-y:auto;">
          ${entry.encryptedPassword || 'Fetching from Pinata IPFS...'}
        </div>
      </div>
      <div style="margin-bottom:16px;">
        <label style="font-size:12px;color:var(--text-muted);display:block;margin-bottom:4px;">🔓 Decrypted Password</label>
        <div id="decrypted-display" style="font-family:var(--font-mono);font-size:16px;color:var(--success);background:rgba(16,185,129,0.05);padding:12px;border-radius:6px;border:1px solid rgba(16,185,129,0.15);">
          ⟳ Decrypting...
        </div>
      </div>
      <div style="margin-bottom:12px;">
        <label style="font-size:12px;color:var(--text-muted);display:block;margin-bottom:4px;">Health Status</label>
        <div style="font-size:14px;">${entry.healthStatus} · Score: ${entry.healthScore}/4 · Entropy: ${entry.entropy || 0} bits</div>
      </div>
      <div style="display:flex;gap:8px;">
        <button class="btn btn-primary" style="flex:1" onclick="copyDecryptedPassword('${entry.id}')">📋 Copy Password</button>
        <button class="btn btn-ghost" onclick="document.getElementById('view-pwd-modal').remove()">Close</button>
      </div>
      <p style="font-size:11px;color:var(--text-muted);margin-top:12px;text-align:center;">⏱ Password will be hidden in 30 seconds</p>
    </div>
  `;

  document.body.appendChild(modal);
  modal.addEventListener('click', (e) => {
    if (e.target === modal) modal.remove();
  });

  // Decrypt and display
  try {
    const result = await getDecryptedPassword(entry, masterPassword);
    
    const encDisplay = document.getElementById('enc-pw-display');
    if (encDisplay && entry._remote) encDisplay.textContent = result.blob;

    const display = document.getElementById('decrypted-display');
    if (display) display.textContent = result.password;

    // Auto-hide after 30 seconds
    setTimeout(() => {
      if (display) display.textContent = '••••••••••••';
    }, 30000);
  } catch (err) {
    console.error('[Vault] Decryption failed:', err);
    const display = document.getElementById('decrypted-display');
    if (display) {
      display.textContent = '❌ Decryption failed: ' + err.message;
      display.style.color = 'var(--danger)';
    }
  }
};

/**
 * Copy decrypted password to clipboard.
 */
window.copyDecryptedPassword = async function(id) {
  const entry = vaultEntries.find(e => e.id === id);
  if (!entry) return;

  const masterPassword = FortressSession.getMasterPassword();

  try {
    const result = await getDecryptedPassword(entry, masterPassword);
    await navigator.clipboard.writeText(result.password);
    showVaultToast(`📋 Password for ${entry.domain} copied!`);

    // Clear clipboard after 30 seconds
    setTimeout(() => {
      navigator.clipboard.writeText('').catch(() => {});
    }, 30000);
  } catch (err) {
    showVaultToast('❌ Failed to decrypt: ' + err.message);
  }
};

window.copyVaultEntry = async function(id) {
  await copyDecryptedPassword(id);
};

window.editEntry = function(id) {
  const entry = vaultEntries.find(e => e.id === id);
  if (!entry) return;

  // Open add modal with pre-filled data
  openAddModal(entry);
};

window.deleteEntry = async function(id) {
  const entry = vaultEntries.find(e => e.id === id);
  if (!entry) return;

  if (!confirm(`Delete the password for ${entry.domain}?`)) return;

  try {
    if (entry._remote) {
      await VaultAPI.deleteEntry(entry.id);
    } else {
      await FortressDB.deleteEntry(id);
      // Try to delete from remote if exists
      if (typeof VaultAPI !== 'undefined' && VaultAPI.isLoggedIn()) {
        try {
          const remoteEntries = await VaultAPI.listEntries();
          const remote = remoteEntries.find(r => r.domain === entry.domain);
          if (remote) await VaultAPI.deleteEntry(remote.id);
        } catch(e) {}
      }
    }

    vaultEntries = vaultEntries.filter(e => e.id !== id);
    updateStats();
    renderVault(getFilteredEntries());
    showVaultToast(`🗑 Deleted entry for ${entry.domain}`);
  } catch (err) {
    showVaultToast('❌ Delete failed: ' + err.message);
  }
};


/* ══════════════════════════════════════════
   ADD / EDIT ENTRY MODAL
   ══════════════════════════════════════════ */

function openAddModal(editEntry = null) {
  // Remove existing
  const existing = document.getElementById('add-entry-modal');
  if (existing) existing.remove();

  const isEdit = !!editEntry;

  const modal = document.createElement('div');
  modal.className = 'modal-overlay';
  modal.id = 'add-entry-modal';
  modal.innerHTML = `
    <div class="modal" style="max-width:460px;">
      <div class="modal-header">
        <h3 style="font-size:var(--text-lg)">${isEdit ? '✎ Edit' : '➕ Add'} Password</h3>
        <button class="modal-close" onclick="document.getElementById('add-entry-modal').remove()">✕</button>
      </div>
      <div style="display:flex;flex-direction:column;gap:14px;">
        <div>
          <label style="font-size:12px;color:var(--text-muted);display:block;margin-bottom:4px;">Website / Domain</label>
          <input type="text" id="entry-domain" class="input" placeholder="e.g. github.com" value="${isEdit ? editEntry.domain : ''}" style="height:40px;">
        </div>
        <div>
          <label style="font-size:12px;color:var(--text-muted);display:block;margin-bottom:4px;">Username / Email</label>
          <input type="text" id="entry-username" class="input" placeholder="e.g. user@email.com" value="${isEdit ? editEntry.username : ''}" style="height:40px;">
        </div>
        <div>
          <label style="font-size:12px;color:var(--text-muted);display:block;margin-bottom:4px;">Password</label>
          <div style="position:relative;">
            <input type="password" id="entry-password" class="input" placeholder="Enter or generate password" style="height:40px;padding-right:80px;">
            <button onclick="fillGeneratedPassword()" style="position:absolute;right:4px;top:50%;transform:translateY(-50%);background:rgba(123,63,228,0.2);border:1px solid rgba(123,63,228,0.3);border-radius:6px;color:var(--accent-bright);padding:4px 10px;font-size:11px;cursor:pointer;">Generate</button>
          </div>
        </div>
        <div id="entry-health-preview" style="display:none;padding:10px;background:rgba(255,255,255,0.02);border:1px solid var(--border-subtle);border-radius:8px;">
          <span id="entry-health-text" style="font-size:12px;color:var(--text-muted);">Checking password health...</span>
        </div>
        <div style="display:flex;gap:8px;">
          <button class="btn btn-primary" style="flex:1" onclick="saveNewEntry('${isEdit ? editEntry.id : ''}')" id="save-entry-btn">
            ${isEdit ? '💾 Update Entry' : '🔐 Encrypt & Save'}
          </button>
          <button class="btn btn-ghost" onclick="document.getElementById('add-entry-modal').remove()">Cancel</button>
        </div>
      </div>
    </div>
  `;

  document.body.appendChild(modal);
  modal.addEventListener('click', (e) => {
    if (e.target === modal) modal.remove();
  });

  // Live password health check
  const pwdInput = document.getElementById('entry-password');
  let healthTimeout;
  pwdInput.addEventListener('input', () => {
    clearTimeout(healthTimeout);
    const preview = document.getElementById('entry-health-preview');
    const text = document.getElementById('entry-health-text');
    if (pwdInput.value.length >= 4) {
      preview.style.display = 'block';
      text.textContent = '⟳ Analyzing...';
      healthTimeout = setTimeout(async () => {
        const FA = window.FortressAlgorithms;
        const health = await FA.evaluatePasswordHealth(pwdInput.value);
        const colors = { COMPROMISED: '#ef4444', WEAK: '#f59e0b', FAIR: '#eab308', SECURE: '#10b981' };
        text.innerHTML = `<span style="color:${colors[health.status]};font-weight:600;">${health.status}</span> · Score: ${health.score}/4 · ${health.entropy} bits entropy`;
      }, 500);
    } else {
      preview.style.display = 'none';
    }
  });
}

window.fillGeneratedPassword = function() {
  const pwd = window.generatePassword ? generatePassword() : null;
  if (pwd) {
    const input = document.getElementById('entry-password');
    if (input) {
      input.type = 'text';
      input.value = pwd;
      input.dispatchEvent(new Event('input'));
    }
  }
};

window.saveNewEntry = async function(editId) {
  const domain = document.getElementById('entry-domain')?.value?.trim();
  const username = document.getElementById('entry-username')?.value?.trim();
  const password = document.getElementById('entry-password')?.value;

  if (!domain) { showVaultToast('⚠ Please enter a domain', 'warn'); return; }
  if (!username) { showVaultToast('⚠ Please enter a username', 'warn'); return; }
  if (!password) { showVaultToast('⚠ Please enter a password', 'warn'); return; }

  const masterPassword = FortressSession.getMasterPassword();

  const btn = document.getElementById('save-entry-btn');
  if (btn) { btn.textContent = '⟳ Encrypting...'; btn.disabled = true; }

  try {
    const email = FortressSession.getUserEmail();

    if (editId) {
      // Update existing entry
      await FortressDB.updateEntry(editId, { domain, username, password }, masterPassword);
      showVaultToast(`✅ ${domain} updated and re-encrypted!`);
    } else {
      // Create new entry locally
      await FortressDB.saveEntry(email, domain, username, password, masterPassword);

      // Also upload to Pinata backend (shared with extension)
      if (typeof VaultAPI !== 'undefined' && VaultAPI.isLoggedIn()) {
        try {
          const auth = VaultAPI.getAuth();
          const blob = await VaultCrypto.encryptCredential(
            { username, password, domain },
            masterPassword,
            auth.salt
          );
          const hint = username.substring(0, 2) + '***';
          await VaultAPI.uploadEntry(blob, domain, hint);
          console.log(`[Vault] ${domain} synced to Pinata`);
        } catch (apiErr) {
          console.warn('[Vault] Pinata sync skipped:', apiErr.message);
        }
      }

      showVaultToast(`🔐 ${domain} encrypted and saved to vault!`);
    }

    document.getElementById('add-entry-modal')?.remove();
    await loadVault();

  } catch (err) {
    showVaultToast('❌ ' + err.message);
    if (btn) { btn.textContent = editId ? '💾 Update Entry' : '🔐 Encrypt & Save'; btn.disabled = false; }
  }
};

window.openAddEntry = function() {
  openAddModal();
};


/* ══════════════════════════════════════════
   PASSWORD GENERATOR MODAL
   ══════════════════════════════════════════ */

const CHARSETS = {
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lower: 'abcdefghijklmnopqrstuvwxyz',
  nums:  '0123456789',
  syms:  '!@#$%^&*()-_=+[]{}|;:,.<>?'
};

window.openGenModal = function() {
  const modal = document.getElementById('gen-modal');
  if (modal) {
    modal.classList.remove('hidden');
    generatePassword();
  }
};

window.closeGenModal = function() {
  const modal = document.getElementById('gen-modal');
  if (modal) modal.classList.add('hidden');
};

window.generatePassword = function() {
  const len    = parseInt(document.getElementById('pass-length')?.value || 16);
  const upper  = document.getElementById('gen-upper')?.checked;
  const lower  = document.getElementById('gen-lower')?.checked;
  const nums   = document.getElementById('gen-nums')?.checked;
  const syms   = document.getElementById('gen-syms')?.checked;

  let charset = '';
  if (upper) charset += CHARSETS.upper;
  if (lower) charset += CHARSETS.lower;
  if (nums)  charset += CHARSETS.nums;
  if (syms)  charset += CHARSETS.syms;
  if (!charset) charset = CHARSETS.lower;

  const array = new Uint32Array(len);
  crypto.getRandomValues(array);
  const pwd = Array.from(array).map(n => charset[n % charset.length]).join('');

  const output = document.getElementById('gen-output');
  if (output) {
    output.textContent = pwd;
    output.style.color = 'var(--accent-bright)';
  }

  if (window.updateGenStrength) window.updateGenStrength(pwd);

  return pwd;
};

window.updateLen = function(val) {
  const display = document.getElementById('len-display');
  if (display) display.textContent = val;
  generatePassword();
};

window.copyGenPassword = function() {
  const output = document.getElementById('gen-output');
  if (!output || output.textContent === 'Click to generate →') {
    generatePassword();
    return;
  }
  navigator.clipboard.writeText(output.textContent).then(() => {
    showVaultToast('📋 Password copied to clipboard!');
    output.style.color = 'var(--success)';
    setTimeout(() => { output.style.color = 'var(--accent-bright)'; }, 1000);
  }).catch(() => {
    showVaultToast('⎘ Copy: ' + output.textContent.slice(0, 20) + '…');
  });
};


/* ══════════════════════════════════════════
   TOAST & INIT
   ══════════════════════════════════════════ */

function showVaultToast(msg) {
  let container = document.getElementById('toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toast-container';
    container.style.cssText = 'position:fixed;top:16px;right:16px;z-index:9999;display:flex;flex-direction:column;gap:8px;';
    document.body.appendChild(container);
  }
  const toast = document.createElement('div');
  toast.className = 'toast';
  toast.innerHTML = `<span class="toast-icon">✓</span><span>${msg}</span>`;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 3500);
}

/* ── Close modals on overlay click ── */
document.addEventListener('DOMContentLoaded', async () => {
  const modal = document.getElementById('gen-modal');
  if (modal) {
    modal.addEventListener('click', (e) => {
      if (e.target === modal) closeGenModal();
    });
  }

  // Auth guard
  if (!FortressSession.guard()) return;

  // Callback for session restore
  window._onSessionRestored = async () => {
    await loadVault();
    FortressSession.updateSidebar();
  };

  // Load vault data
  await loadVault();
  FortressSession.updateSidebar();
});
