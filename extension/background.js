/**
 * background.js — Service worker for FortressID Vault extension.
 *
 * Self-contained: includes crypto, API client, and vault state management.
 * Manifest V3 service workers can't dynamically import, so all code is inlined.
 *
 * Handles:
 * - External messages from FortressID web app (login/logout sync)
 * - Internal messages from content script (save, lookup, unlock, lock, decrypt)
 * - In-memory vault key management with auto-lock after 5 minutes
 * - Badge icon state (locked/unlocked)
 */

// ════════════════════════════════════════════════════════════
// CRYPTO — AES-256-CBC + PBKDF2 (Web Crypto API)
// ════════════════════════════════════════════════════════════

const PBKDF2_ITERATIONS = 100000;
const KEY_LENGTH = 256;
const IV_LENGTH = 16;

async function deriveKey(masterPassword, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    'raw', enc.encode(masterPassword), 'PBKDF2', false, ['deriveBits', 'deriveKey']
  );
  const saltBytes = new Uint8Array(salt.match(/.{1,2}/g).map(b => parseInt(b, 16)));
  return await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltBytes, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-CBC', length: KEY_LENGTH },
    true, ['encrypt', 'decrypt']
  );
}

async function encrypt(plaintext, key) {
  const enc = new TextEncoder();
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, enc.encode(plaintext));
  const combined = new Uint8Array(iv.length + ciphertext.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(ciphertext), iv.length);
  return btoa(String.fromCharCode(...combined));
}

async function decrypt(ciphertextB64, key) {
  const raw = Uint8Array.from(atob(ciphertextB64), c => c.charCodeAt(0));
  const iv = raw.slice(0, IV_LENGTH);
  const ciphertext = raw.slice(IV_LENGTH);
  const plain = await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, key, ciphertext);
  return new TextDecoder().decode(plain);
}

async function exportKey(key) {
  const raw = await crypto.subtle.exportKey('raw', key);
  return btoa(String.fromCharCode(...new Uint8Array(raw)));
}

async function importKey(keyB64) {
  const raw = Uint8Array.from(atob(keyB64), c => c.charCodeAt(0));
  return await crypto.subtle.importKey(
    'raw', raw, { name: 'AES-CBC', length: KEY_LENGTH }, true, ['encrypt', 'decrypt']
  );
}

// ════════════════════════════════════════════════════════════
// API CLIENT — Backend communication
// ════════════════════════════════════════════════════════════

const API_BASE = 'http://localhost:8001';

async function uploadVault(token, encryptedBlob, domain, usernameHint) {
  const res = await fetch(API_BASE + '/api/vault/upload', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
    body: JSON.stringify({ encrypted_blob: encryptedBlob, domain, username_hint: usernameHint || '' }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Upload failed');
  }
  return await res.json();
}

async function lookupVault(token, domain) {
  const res = await fetch(API_BASE + '/api/vault/lookup?domain=' + encodeURIComponent(domain), {
    headers: { 'Authorization': 'Bearer ' + token },
  });
  if (!res.ok) return { exists: false };
  return await res.json();
}

async function loginUser(email, password) {
  const res = await fetch(API_BASE + '/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Login failed');
  }
  return await res.json();
}

async function registerUser(email, password) {
  const res = await fetch(API_BASE + '/api/auth/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Registration failed');
  }
  return await res.json();
}

// ════════════════════════════════════════════════════════════
// VAULT STATE — In-memory key management
// ════════════════════════════════════════════════════════════

let _derivedKeyB64 = null;
let _lastActivity = Date.now();
const AUTO_LOCK_MS = 5 * 60 * 1000; // 5 minutes

function getAuthState() {
  return new Promise((resolve) => {
    chrome.storage.local.get(['token', 'userId', 'salt'], (result) => {
      resolve(result.token && result.userId ? result : null);
    });
  });
}

// ════════════════════════════════════════════════════════════
// MESSAGE HANDLERS — External (web app) + Internal (content script, popup)
// ════════════════════════════════════════════════════════════

// External: FortressID web app login/logout sync
chrome.runtime.onMessageExternal.addListener((msg, sender, sendResponse) => {
  if (msg.type === 'VAULT_LOGIN') {
    chrome.storage.local.set({ token: msg.token, userId: msg.userId, salt: msg.salt }, () => {
      updateBadge('locked');
      sendResponse({ success: true });
    });
    return true;
  }
  if (msg.type === 'VAULT_LOGOUT') {
    _derivedKeyB64 = null;
    chrome.storage.local.remove(['token', 'userId', 'salt'], () => {
      updateBadge('logged_out');
      sendResponse({ success: true });
    });
    return true;
  }
});

// Internal: content script + popup
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  _lastActivity = Date.now();

  switch (msg.type) {
    case 'SAVE_CREDENTIALS':
      handleSave(msg.payload).then(sendResponse);
      return true;

    case 'CHECK_VAULT':
      handleLookup(msg.domain).then(sendResponse);
      return true;

    case 'UNLOCK_VAULT':
      handleUnlock(msg.masterPassword).then(sendResponse);
      return true;

    case 'LOCK_VAULT':
      handleLock();
      sendResponse({ success: true });
      return false;

    case 'GET_STATUS':
      handleStatus().then(sendResponse);
      return true;

    case 'LOGIN':
      handleLoginMsg(msg.email, msg.password).then(sendResponse);
      return true;

    case 'REGISTER':
      handleRegisterMsg(msg.email, msg.password).then(sendResponse);
      return true;

    case 'DECRYPT_BLOB':
      handleDecrypt(msg.blob).then(sendResponse);
      return true;
  }
});

// ── Handler implementations ─────────────────────────────────

async function handleSave(payload) {
  const auth = await getAuthState();
  if (!auth) return { error: 'NOT_LOGGED_IN' };
  if (!_derivedKeyB64) return { error: 'VAULT_LOCKED' };

  try {
    const key = await importKey(_derivedKeyB64);
    const plaintext = JSON.stringify({
      username: payload.username,
      password: payload.password,
      domain: payload.domain,
      savedAt: new Date().toISOString(),
    });
    const encryptedBlob = await encrypt(plaintext, key);
    const hint = payload.username ? payload.username.substring(0, 2) + '***' : '';
    const result = await uploadVault(auth.token, encryptedBlob, payload.domain, hint);
    return { success: true, cid: result.cid, domain: result.domain };
  } catch (err) {
    console.error('[FortressID] Save failed:', err);
    return { error: err.message || 'Save failed' };
  }
}

async function handleLookup(domain) {
  const auth = await getAuthState();
  if (!auth) return { exists: false };
  try {
    return await lookupVault(auth.token, domain);
  } catch (_) {
    return { exists: false };
  }
}

async function handleUnlock(masterPassword) {
  const auth = await getAuthState();
  if (!auth) return { error: 'NOT_LOGGED_IN' };

  try {
    const key = await deriveKey(masterPassword, auth.salt);
    _derivedKeyB64 = await exportKey(key);
    _lastActivity = Date.now();
    chrome.alarms.create('vault-auto-lock', { periodInMinutes: 1 });
    updateBadge('unlocked');
    return { success: true };
  } catch (err) {
    return { error: 'Key derivation failed' };
  }
}

function handleLock() {
  _derivedKeyB64 = null;
  chrome.alarms.clear('vault-auto-lock');
  updateBadge('locked');
}

async function handleStatus() {
  const auth = await getAuthState();
  if (!auth) return { state: 'logged_out' };
  if (!_derivedKeyB64) return { state: 'locked', userId: auth.userId };
  return { state: 'unlocked', userId: auth.userId };
}

async function handleDecrypt(blob) {
  if (!_derivedKeyB64) return { error: 'VAULT_LOCKED' };
  try {
    const key = await importKey(_derivedKeyB64);
    const plaintext = await decrypt(blob, key);
    return { success: true, plaintext };
  } catch (err) {
    return { error: 'Decryption failed' };
  }
}

async function handleLoginMsg(email, password) {
  try {
    const result = await loginUser(email, password);
    chrome.storage.local.set({ token: result.token, userId: result.user_id, salt: result.salt });
    updateBadge('locked');
    return { success: true, userId: result.user_id, salt: result.salt };
  } catch (err) {
    return { error: err.message };
  }
}

async function handleRegisterMsg(email, password) {
  try {
    const result = await registerUser(email, password);
    chrome.storage.local.set({ token: result.token, userId: result.user_id, salt: result.salt });
    updateBadge('locked');
    return { success: true, userId: result.user_id, salt: result.salt };
  } catch (err) {
    return { error: err.message };
  }
}

// ════════════════════════════════════════════════════════════
// AUTO-LOCK + BADGE
// ════════════════════════════════════════════════════════════

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === 'vault-auto-lock' && _derivedKeyB64 && Date.now() - _lastActivity > AUTO_LOCK_MS) {
    handleLock();
    console.log('[FortressID] Vault auto-locked (5 min inactivity)');
  }
});

function updateBadge(state) {
  const configs = {
    unlocked:   { text: '',   color: '#10B981', title: 'FortressID — Vault Unlocked' },
    locked:     { text: '🔒', color: '#F59E0B', title: 'FortressID — Vault Locked' },
    logged_out: { text: '!',  color: '#EF4444', title: 'FortressID — Not Logged In' },
  };
  const c = configs[state] || configs.logged_out;
  chrome.action.setBadgeText({ text: c.text });
  chrome.action.setBadgeBackgroundColor({ color: c.color });
  chrome.action.setTitle({ title: c.title });
}

// Init badge on install
chrome.runtime.onInstalled.addListener(() => {
  getAuthState().then(auth => updateBadge(auth ? 'locked' : 'logged_out'));
});
