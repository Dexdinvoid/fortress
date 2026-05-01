/* ============================================================
   vault-api.js — REST client for the FortressID FastAPI backend.

   Connects the web app to the SAME backend the extension uses,
   so both clients share a single vault on Pinata IPFS.

   Backend runs on port 8001 (FastAPI / uvicorn).
   ============================================================ */

const VaultAPI = (() => {
  const API_BASE = 'http://localhost:8001';

  // ── Session storage keys ──────────────────────────────────
  const TOKEN_KEY   = 'fortress_api_token';
  const USER_ID_KEY = 'fortress_api_user_id';
  const SALT_KEY    = 'fortress_api_salt';
  const EMAIL_KEY   = 'fortress_api_email';

  // ── Auth helpers ──────────────────────────────────────────

  function storeAuth(token, userId, email, salt) {
    sessionStorage.setItem(TOKEN_KEY, token);
    sessionStorage.setItem(USER_ID_KEY, userId);
    sessionStorage.setItem(EMAIL_KEY, email);
    sessionStorage.setItem(SALT_KEY, salt);
  }

  function getAuth() {
    const token = sessionStorage.getItem(TOKEN_KEY);
    if (!token) return null;
    return {
      token,
      userId: sessionStorage.getItem(USER_ID_KEY),
      email:  sessionStorage.getItem(EMAIL_KEY),
      salt:   sessionStorage.getItem(SALT_KEY),
    };
  }

  function clearAuth() {
    sessionStorage.removeItem(TOKEN_KEY);
    sessionStorage.removeItem(USER_ID_KEY);
    sessionStorage.removeItem(EMAIL_KEY);
    sessionStorage.removeItem(SALT_KEY);
  }

  function isLoggedIn() {
    return !!sessionStorage.getItem(TOKEN_KEY);
  }

  // ── Auth endpoints ────────────────────────────────────────

  /**
   * Register a new user on the backend.
   * @param {string} email
   * @param {string} password - Master password
   * @returns {Promise<{token, user_id, email, salt}>}
   */
  async function register(email, password) {
    const res = await fetch(`${API_BASE}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Registration failed');
    }

    const data = await res.json();
    storeAuth(data.token, data.user_id, data.email, data.salt);
    console.log('[VaultAPI] Registered + authenticated:', data.email);
    return data;
  }

  /**
   * Login to the backend.
   * @param {string} email
   * @param {string} password
   * @returns {Promise<{token, user_id, email, salt}>}
   */
  async function login(email, password) {
    const res = await fetch(`${API_BASE}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Login failed');
    }

    const data = await res.json();
    storeAuth(data.token, data.user_id, data.email, data.salt);
    console.log('[VaultAPI] Authenticated:', data.email);
    return data;
  }

  function logout() {
    clearAuth();
    console.log('[VaultAPI] Logged out');
  }

  // ── Vault endpoints ───────────────────────────────────────

  /**
   * Upload an encrypted credential blob to Pinata via the backend.
   * @param {string} encryptedBlob - Base64 encrypted data
   * @param {string} domain - Website domain
   * @param {string} usernameHint - First 2 chars + '***'
   * @returns {Promise<{cid, domain}>}
   */
  async function uploadEntry(encryptedBlob, domain, usernameHint) {
    const auth = getAuth();
    if (!auth) throw new Error('Not authenticated');

    const res = await fetch(`${API_BASE}/api/vault/upload`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${auth.token}`,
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

    const data = await res.json();
    console.log(`[VaultAPI] Uploaded → CID: ${data.cid} (${domain})`);
    return data;
  }

  /**
   * Check if saved credentials exist for a domain.
   * @param {string} domain
   * @returns {Promise<{exists, cid?, salt?, entry_id?}>}
   */
  async function lookupEntry(domain) {
    const auth = getAuth();
    if (!auth) return { exists: false };

    try {
      const res = await fetch(
        `${API_BASE}/api/vault/lookup?domain=${encodeURIComponent(domain)}`,
        { headers: { 'Authorization': `Bearer ${auth.token}` } }
      );
      if (!res.ok) return { exists: false };
      return await res.json();
    } catch {
      return { exists: false };
    }
  }

  /**
   * List all vault entries for the authenticated user.
   * @returns {Promise<Array<{id, domain, cid, username_hint, created_at, updated_at}>>}
   */
  async function listEntries() {
    const auth = getAuth();
    if (!auth) throw new Error('Not authenticated');

    const res = await fetch(`${API_BASE}/api/vault/all`, {
      headers: { 'Authorization': `Bearer ${auth.token}` },
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Failed to list entries');
    }

    return await res.json();
  }

  /**
   * Delete a vault entry (unpins from Pinata + removes from DB).
   * @param {string} entryId
   * @returns {Promise<{deleted, domain}>}
   */
  async function deleteEntry(entryId) {
    const auth = getAuth();
    if (!auth) throw new Error('Not authenticated');

    const res = await fetch(`${API_BASE}/api/vault/${entryId}`, {
      method: 'DELETE',
      headers: { 'Authorization': `Bearer ${auth.token}` },
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || 'Delete failed');
    }

    return await res.json();
  }

  /**
   * Fetch an encrypted blob from Pinata by CID.
   * @param {string} cid - IPFS content hash
   * @returns {Promise<string>} Base64 encrypted blob
   */
  async function fetchBlob(cid) {
    const auth = getAuth();
    if (!auth) throw new Error('Not authenticated');

    const res = await fetch(`${API_BASE}/api/vault/blob/${cid}`, {
      headers: { 'Authorization': `Bearer ${auth.token}` },
    });

    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Failed to fetch CID ${cid}`);
    }

    return await res.json(); // The FastAPI proxy returns the string directly as JSON string
  }

  /**
   * Get Pinata storage usage.
   * @returns {Promise<{used, limit}>}
   */
  async function getStorageUsage() {
    const auth = getAuth();
    if (!auth) return { used: 0, limit: 100 };

    try {
      const res = await fetch(`${API_BASE}/api/vault/storage`, {
        headers: { 'Authorization': `Bearer ${auth.token}` },
      });
      if (!res.ok) return { used: 0, limit: 100 };
      return await res.json();
    } catch {
      return { used: 0, limit: 100 };
    }
  }

  // ── Public API ────────────────────────────────────────────
  return {
    // Auth
    register,
    login,
    logout,
    getAuth,
    isLoggedIn,
    // Vault
    uploadEntry,
    lookupEntry,
    listEntries,
    deleteEntry,
    fetchBlob,
    getStorageUsage,
  };
})();

window.VaultAPI = VaultAPI;
