/**
 * popup.js — Extension toolbar popup controller.
 *
 * Manages 4 states: loading → logged_out → locked → unlocked.
 * Handles login/register from popup, vault unlock, lock, and logout.
 */

const API_BASE = 'http://localhost:8001';

// ── State management ────────────────────────────────────────

function showState(stateId) {
  document.querySelectorAll('.state').forEach(el => el.style.display = 'none');
  document.getElementById('state-' + stateId).style.display = 'block';
}

async function refreshState() {
  chrome.runtime.sendMessage({ type: 'GET_STATUS' }, (status) => {
    if (chrome.runtime.lastError || !status) {
      showState('logged-out');
      return;
    }

    switch (status.state) {
      case 'unlocked':
        showState('unlocked');
        loadVaultStats();
        break;
      case 'locked':
        showState('locked');
        break;
      default:
        showState('logged-out');
    }
  });
}

// ── Vault stats ─────────────────────────────────────────────

async function loadVaultStats() {
  try {
    const auth = await getStoredAuth();
    if (!auth) return;

    // Get entry count
    const entries = await fetch(API_BASE + '/api/vault/all', {
      headers: { 'Authorization': 'Bearer ' + auth.token },
    });
    if (entries.ok) {
      const data = await entries.json();
      document.getElementById('vault-count').textContent = data.length;
    }

    // Get storage usage
    const storage = await fetch(API_BASE + '/api/vault/storage', {
      headers: { 'Authorization': 'Bearer ' + auth.token },
    });
    if (storage.ok) {
      const data = await storage.json();
      document.getElementById('storage-usage').textContent = data.used + '/100';
    }
  } catch (err) {
    console.error('Failed to load stats:', err);
  }
}

function getStoredAuth() {
  return new Promise((resolve) => {
    chrome.storage.local.get(['token', 'userId', 'salt'], (result) => {
      resolve(result.token ? result : null);
    });
  });
}

// ── Login ───────────────────────────────────────────────────

document.getElementById('btn-login').addEventListener('click', async () => {
  const email = document.getElementById('auth-email').value.trim();
  const password = document.getElementById('auth-password').value;
  const errorEl = document.getElementById('auth-error');

  if (!email || !password) {
    errorEl.textContent = 'Enter email and password';
    errorEl.style.display = 'block';
    return;
  }

  errorEl.style.display = 'none';

  chrome.runtime.sendMessage({
    type: 'LOGIN',
    email: email,
    password: password,
  }, (res) => {
    if (res && res.success) {
      refreshState();
    } else {
      errorEl.textContent = res?.error || 'Login failed';
      errorEl.style.display = 'block';
    }
  });
});

// ── Register ────────────────────────────────────────────────

document.getElementById('btn-register').addEventListener('click', async () => {
  const email = document.getElementById('auth-email').value.trim();
  const password = document.getElementById('auth-password').value;
  const errorEl = document.getElementById('auth-error');

  if (!email || !password) {
    errorEl.textContent = 'Enter email and password';
    errorEl.style.display = 'block';
    return;
  }

  if (password.length < 8) {
    errorEl.textContent = 'Password must be at least 8 characters';
    errorEl.style.display = 'block';
    return;
  }

  errorEl.style.display = 'none';

  chrome.runtime.sendMessage({
    type: 'REGISTER',
    email: email,
    password: password,
  }, (res) => {
    if (res && res.success) {
      refreshState();
    } else {
      errorEl.textContent = res?.error || 'Registration failed';
      errorEl.style.display = 'block';
    }
  });
});

// ── Unlock ──────────────────────────────────────────────────

document.getElementById('btn-unlock').addEventListener('click', () => {
  const password = document.getElementById('unlock-password').value;
  const errorEl = document.getElementById('unlock-error');

  if (!password) {
    errorEl.textContent = 'Enter your master password';
    errorEl.style.display = 'block';
    return;
  }

  chrome.runtime.sendMessage({
    type: 'UNLOCK_VAULT',
    masterPassword: password,
  }, (res) => {
    if (res && res.success) {
      refreshState();
    } else {
      errorEl.textContent = 'Invalid master password';
      errorEl.style.display = 'block';
    }
  });
});

document.getElementById('unlock-password').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') document.getElementById('btn-unlock').click();
});

// ── Lock ────────────────────────────────────────────────────

document.getElementById('btn-lock').addEventListener('click', () => {
  chrome.runtime.sendMessage({ type: 'LOCK_VAULT' }, () => {
    refreshState();
  });
});

// ── Logout ──────────────────────────────────────────────────

function handleLogout() {
  chrome.runtime.sendMessage({ type: 'LOCK_VAULT' });
  chrome.storage.local.remove(['token', 'userId', 'salt', 'masterKey'], () => {
    refreshState();
  });
}

document.getElementById('btn-logout').addEventListener('click', handleLogout);
document.getElementById('btn-logout-locked').addEventListener('click', handleLogout);

// ── Enter key on login form ─────────────────────────────────

document.getElementById('auth-password').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') document.getElementById('btn-login').click();
});

// ── Init ────────────────────────────────────────────────────

refreshState();
