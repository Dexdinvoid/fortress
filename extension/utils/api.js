/**
 * utils/api.js — Backend API client for the extension.
 *
 * All calls go to the FortressID backend (port 8001).
 * JWT token is read from chrome.storage.local (set by web app on login).
 */

const API_BASE = 'http://localhost:8001';

/**
 * Get current auth state from chrome.storage.local.
 *
 * @returns {Promise<{token: string, userId: string, salt: string}|null>}
 */
async function getAuthState() {
  return new Promise((resolve) => {
    chrome.storage.local.get(['token', 'userId', 'salt'], (result) => {
      if (result.token && result.userId) {
        resolve(result);
      } else {
        resolve(null);
      }
    });
  });
}

/**
 * Upload encrypted vault entry to backend → Pinata.
 *
 * @param {string} token - JWT auth token.
 * @param {string} encryptedBlob - Base64 encrypted credentials.
 * @param {string} domain - Website domain.
 * @param {string} usernameHint - First 2 chars + '***'.
 * @returns {Promise<{cid: string, domain: string}>}
 */
async function uploadVault(token, encryptedBlob, domain, usernameHint) {
  const res = await fetch(API_BASE + '/api/vault/upload', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + token,
    },
    body: JSON.stringify({
      encrypted_blob: encryptedBlob,
      domain: domain,
      username_hint: usernameHint || '',
    }),
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || 'Upload failed');
  }

  return await res.json();
}

/**
 * Look up vault entry for a domain (autofill check).
 *
 * @param {string} token - JWT auth token.
 * @param {string} domain - Website domain to check.
 * @returns {Promise<{exists: boolean, cid?: string, salt?: string}>}
 */
async function lookupVault(token, domain) {
  const res = await fetch(
    API_BASE + '/api/vault/lookup?domain=' + encodeURIComponent(domain),
    {
      headers: { 'Authorization': 'Bearer ' + token },
    }
  );

  if (!res.ok) return { exists: false };
  return await res.json();
}

/**
 * Get all vault entries for the dashboard.
 *
 * @param {string} token - JWT auth token.
 * @returns {Promise<Array>}
 */
async function getAllVaultEntries(token) {
  const res = await fetch(API_BASE + '/api/vault/all', {
    headers: { 'Authorization': 'Bearer ' + token },
  });
  if (!res.ok) return [];
  return await res.json();
}

/**
 * Delete a vault entry.
 *
 * @param {string} token - JWT auth token.
 * @param {string} entryId - Vault entry ID.
 * @returns {Promise<boolean>}
 */
async function deleteVaultEntry(token, entryId) {
  const res = await fetch(API_BASE + '/api/vault/' + entryId, {
    method: 'DELETE',
    headers: { 'Authorization': 'Bearer ' + token },
  });
  return res.ok;
}

/**
 * Get Pinata storage usage.
 *
 * @param {string} token - JWT auth token.
 * @returns {Promise<{used: number, limit: number}>}
 */
async function getStorageUsage(token) {
  const res = await fetch(API_BASE + '/api/vault/storage', {
    headers: { 'Authorization': 'Bearer ' + token },
  });
  if (!res.ok) return { used: 0, limit: 100 };
  return await res.json();
}

/**
 * Register a new user.
 *
 * @param {string} email
 * @param {string} password
 * @returns {Promise<{token: string, user_id: string, salt: string}>}
 */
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

/**
 * Log in a user.
 *
 * @param {string} email
 * @param {string} password
 * @returns {Promise<{token: string, user_id: string, salt: string}>}
 */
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
