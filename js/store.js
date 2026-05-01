/* ============================================================
   store.js — IndexedDB Storage Engine for FortressID
   All vault passwords are AES-256-GCM encrypted.
   Master password is NEVER stored — only the hash + salt.
   ============================================================ */

const FortressDB = (() => {
  const DB_NAME = 'FortressID';
  const DB_VERSION = 1;
  let _db = null;

  /**
   * Open (or create) the IndexedDB database.
   * Object stores:
   *   users           — { email, hashHex, saltHex, createdAt, biometricEnabled, faceEnabled }
   *   vault_entries   — { id, userId, domain, username, encryptedPassword, salt, aad, emoji, health, createdAt, updatedAt }
   *   webauthn_creds  — { id, userId, credentialId, rawId, userEmail, publicKey, createdAt }
   */
  function open() {
    if (_db) return Promise.resolve(_db);

    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);

      request.onupgradeneeded = (event) => {
        const db = event.target.result;

        // Users store
        if (!db.objectStoreNames.contains('users')) {
          const users = db.createObjectStore('users', { keyPath: 'email' });
          users.createIndex('email', 'email', { unique: true });
        }

        // Vault entries store
        if (!db.objectStoreNames.contains('vault_entries')) {
          const vault = db.createObjectStore('vault_entries', { keyPath: 'id' });
          vault.createIndex('userId', 'userId', { unique: false });
          vault.createIndex('domain', 'domain', { unique: false });
        }

        // WebAuthn credentials
        if (!db.objectStoreNames.contains('webauthn_creds')) {
          const creds = db.createObjectStore('webauthn_creds', { keyPath: 'id' });
          creds.createIndex('userId', 'userId', { unique: false });
          // Index by credentialId for reverse lookup (biometric → user)
          creds.createIndex('credentialId', 'credentialId', { unique: false });
        }
      };

      request.onsuccess = (event) => {
        _db = event.target.result;
        resolve(_db);
      };

      request.onerror = (event) => {
        reject(new Error('IndexedDB open failed: ' + event.target.error));
      };
    });
  }

  /* ── Helper: run a transaction ── */
  async function tx(storeName, mode, callback) {
    const db = await open();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction(storeName, mode);
      const store = transaction.objectStore(storeName);
      const result = callback(store);

      transaction.oncomplete = () => resolve(result._result);
      transaction.onerror = (e) => reject(e.target.error);

      // For single get/put/delete operations
      if (result instanceof IDBRequest) {
        result.onsuccess = () => resolve(result.result);
        result.onerror = (e) => reject(e.target.error);
      }
    });
  }

  /* ══════════════════════════════════════════
     USER OPERATIONS
     ══════════════════════════════════════════ */

  /**
   * Create a new user account.
   * Hashes the password with Argon2id (simulated via PBKDF2).
   * @param {string} email
   * @param {string} password - Plaintext master password
   * @returns {Promise<object>} The created user record
   */
  async function createUser(email, password) {
    const db = await open();

    // Check if user already exists
    const existing = await getUser(email);
    if (existing) {
      throw new Error('An account with this email already exists');
    }

    // Hash password with FortressAlgorithms (Phase 1: Argon2id)
    const FA = window.FortressAlgorithms;
    const hashResult = await FA.hashCredential(password);

    const user = {
      email: email.toLowerCase().trim(),
      hashHex: hashResult.hash,
      saltHex: hashResult.salt,
      params: hashResult.params,
      biometricEnabled: false,
      faceEnabled: false,
      twofaEnabled: false,
      twofaSecret: null,
      backupCodes: null,
      createdAt: Date.now(),
      updatedAt: Date.now()
    };

    return new Promise((resolve, reject) => {
      const transaction = db.transaction('users', 'readwrite');
      const store = transaction.objectStore('users');
      const request = store.put(user);
      request.onsuccess = () => resolve(user);
      request.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Get a user by email.
   * @param {string} email
   * @returns {Promise<object|null>}
   */
  async function getUser(email) {
    const db = await open();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction('users', 'readonly');
      const store = transaction.objectStore('users');
      const request = store.get(email.toLowerCase().trim());
      request.onsuccess = () => resolve(request.result || null);
      request.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Update user fields.
   * @param {string} email
   * @param {object} updates
   */
  async function updateUser(email, updates) {
    const db = await open();
    const user = await getUser(email);
    if (!user) throw new Error('User not found');

    Object.assign(user, updates, { updatedAt: Date.now() });

    return new Promise((resolve, reject) => {
      const transaction = db.transaction('users', 'readwrite');
      const store = transaction.objectStore('users');
      const request = store.put(user);
      request.onsuccess = () => resolve(user);
      request.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Verify a password against a stored user.
   * @param {string} email
   * @param {string} password
   * @returns {Promise<boolean>}
   */
  async function verifyUser(email, password) {
    const user = await getUser(email);
    if (!user) return false;

    const FA = window.FortressAlgorithms;
    return FA.verifyCredential(password, user.hashHex, user.saltHex, user.params);
  }


  /* ══════════════════════════════════════════
     VAULT ENTRY OPERATIONS
     All passwords encrypted with AES-256-GCM
     ══════════════════════════════════════════ */

  /**
   * Generate a unique ID for vault entries.
   */
  function generateId() {
    const array = new Uint8Array(16);
    crypto.getRandomValues(array);
    return Array.from(array).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  /**
   * Determine an emoji for a domain.
   */
  function domainEmoji(domain) {
    const map = {
      'github': '🌐', 'google': '📧', 'gmail': '📧', 'linkedin': '💼',
      'amazon': '🛍', 'twitter': '🐦', 'x.com': '🐦', 'paypal': '💳',
      'dropbox': '☁', 'spotify': '🎵', 'facebook': '🔵', 'meta': '🔵',
      'steam': '🎮', 'discord': '💬', 'reddit': '🔴', 'netflix': '🎬',
      'apple': '🍎', 'microsoft': '💻', 'chase': '🏦', 'bank': '🏦',
      'instagram': '📸', 'youtube': '▶', 'twitch': '🟣', 'slack': '💬',
      'notion': '📝', 'figma': '🎨', 'aws': '☁', 'azure': '☁',
      'digitalocean': '💻', 'vercel': '▲', 'netlify': '🌐',
    };
    const key = Object.keys(map).find(k => domain.toLowerCase().includes(k));
    return key ? map[key] : '🔐';
  }

  /**
   * Save an encrypted vault entry.
   * @param {string} userId - User email
   * @param {string} domain - Website domain
   * @param {string} username - Username/email for the site
   * @param {string} password - Plaintext password (will be encrypted)
   * @param {string} masterPassword - User's master password for encryption
   * @returns {Promise<object>} The saved entry (without plaintext)
   */
  async function saveEntry(userId, domain, username, password, masterPassword) {
    const db = await open();
    const FA = window.FortressAlgorithms;

    // Encrypt the password with AES-256-GCM
    const encoder = new TextEncoder();
    const passwordBytes = encoder.encode(password);
    const salt = FA.generateSalt();
    const key = await FA.deriveEncryptionKey(masterPassword, salt);

    const aad = JSON.stringify({ domain, username, userId });
    const encrypted = await FA.encryptAESGCM(passwordBytes, key, aad);

    const saltHex = Array.from(salt).map(b => b.toString(16).padStart(2, '0')).join('');
    const encryptedHex = Array.from(encrypted.combined).map(b => b.toString(16).padStart(2, '0')).join('');

    // Evaluate password health
    const health = await FA.evaluatePasswordHealth(password);

    const entry = {
      id: generateId(),
      userId: userId.toLowerCase(),
      domain: domain.toLowerCase().trim(),
      username: username.trim(),
      encryptedPassword: encryptedHex,
      encryptionSalt: saltHex,
      encryptionAAD: aad,
      emoji: domainEmoji(domain),
      healthStatus: health.status,
      healthScore: health.score,
      entropy: health.entropy,
      breachCount: health.breachCount,
      createdAt: Date.now(),
      updatedAt: Date.now()
    };

    return new Promise((resolve, reject) => {
      const transaction = db.transaction('vault_entries', 'readwrite');
      const store = transaction.objectStore('vault_entries');
      const request = store.put(entry);
      request.onsuccess = () => resolve(entry);
      request.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Get all vault entries for a user.
   * @param {string} userId
   * @returns {Promise<Array>}
   */
  async function getEntries(userId) {
    const db = await open();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction('vault_entries', 'readonly');
      const store = transaction.objectStore('vault_entries');
      const index = store.index('userId');
      const request = index.getAll(userId.toLowerCase());
      request.onsuccess = () => resolve(request.result || []);
      request.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Get a single vault entry by ID.
   * @param {string} entryId
   * @returns {Promise<object|null>}
   */
  async function getEntry(entryId) {
    const db = await open();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction('vault_entries', 'readonly');
      const store = transaction.objectStore('vault_entries');
      const request = store.get(entryId);
      request.onsuccess = () => resolve(request.result || null);
      request.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Decrypt a vault entry's password.
   * @param {object} entry - The vault entry object
   * @param {string} masterPassword - User's master password
   * @returns {Promise<string>} Decrypted password
   */
  async function decryptEntryPassword(entry, masterPassword) {
    const FA = window.FortressAlgorithms;

    // Reconstruct encrypted bytes from hex
    const encryptedBytes = new Uint8Array(
      entry.encryptedPassword.match(/.{1,2}/g).map(b => parseInt(b, 16))
    );
    const salt = new Uint8Array(
      entry.encryptionSalt.match(/.{1,2}/g).map(b => parseInt(b, 16))
    );

    const key = await FA.deriveEncryptionKey(masterPassword, salt);
    const decrypted = await FA.decryptAESGCM(encryptedBytes, key, entry.encryptionAAD);

    return new TextDecoder().decode(decrypted);
  }

  /**
   * Update a vault entry (re-encrypt if password changed).
   */
  async function updateEntry(entryId, updates, masterPassword) {
    const db = await open();
    const entry = await getEntry(entryId);
    if (!entry) throw new Error('Entry not found');

    // If password is being updated, re-encrypt
    if (updates.password && masterPassword) {
      const FA = window.FortressAlgorithms;
      const encoder = new TextEncoder();
      const passwordBytes = encoder.encode(updates.password);
      const salt = FA.generateSalt();
      const key = await FA.deriveEncryptionKey(masterPassword, salt);

      const aad = JSON.stringify({
        domain: updates.domain || entry.domain,
        username: updates.username || entry.username,
        userId: entry.userId
      });

      const encrypted = await FA.encryptAESGCM(passwordBytes, key, aad);
      const saltHex = Array.from(salt).map(b => b.toString(16).padStart(2, '0')).join('');
      const encryptedHex = Array.from(encrypted.combined).map(b => b.toString(16).padStart(2, '0')).join('');

      const health = await FA.evaluatePasswordHealth(updates.password);

      entry.encryptedPassword = encryptedHex;
      entry.encryptionSalt = saltHex;
      entry.encryptionAAD = aad;
      entry.healthStatus = health.status;
      entry.healthScore = health.score;
      entry.entropy = health.entropy;
      entry.breachCount = health.breachCount;
      delete updates.password;
    }

    // Apply non-password updates
    if (updates.domain) entry.domain = updates.domain;
    if (updates.username) entry.username = updates.username;
    entry.updatedAt = Date.now();

    return new Promise((resolve, reject) => {
      const transaction = db.transaction('vault_entries', 'readwrite');
      const store = transaction.objectStore('vault_entries');
      const request = store.put(entry);
      request.onsuccess = () => resolve(entry);
      request.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Delete a vault entry.
   * @param {string} entryId
   * @returns {Promise<void>}
   */
  async function deleteEntry(entryId) {
    const db = await open();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction('vault_entries', 'readwrite');
      const store = transaction.objectStore('vault_entries');
      const request = store.delete(entryId);
      request.onsuccess = () => resolve();
      request.onerror = (e) => reject(e.target.error);
    });
  }


  /* ══════════════════════════════════════════
     WEBAUTHN CREDENTIAL STORAGE
     ══════════════════════════════════════════ */

  /**
   * Save a WebAuthn credential record.
   * Stores both credentialId (base64) and rawId (base64url)
   * so we can pass allowCredentials on future assertions.
   *
   * @param {string} userId      - User email
   * @param {string} credentialId - base64 credential ID
   * @param {string} rawIdB64url  - base64url raw ID (for allowCredentials)
   * @param {string} publicKey    - base64 DER-encoded public key
   * @param {string} [transport]  - authenticator transport hint
   */
  async function saveWebAuthnCredential(userId, credentialId, rawIdB64url, publicKey, transport) {
    const db = await open();
    const record = {
      id: credentialId,          // IDB key
      credentialId: credentialId,
      rawIdB64url: rawIdB64url,  // needed for allowCredentials
      userId: userId.toLowerCase(),
      userEmail: userId.toLowerCase(),
      publicKey: publicKey || '',
      transport: transport || 'internal',
      createdAt: Date.now()
    };

    return new Promise((resolve, reject) => {
      const transaction = db.transaction('webauthn_creds', 'readwrite');
      const store = transaction.objectStore('webauthn_creds');
      const request = store.put(record);
      request.onsuccess = () => resolve(record);
      request.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Get all WebAuthn credentials for a user.
   * @param {string} userId
   * @returns {Promise<Array>}
   */
  async function getWebAuthnCredentials(userId) {
    const db = await open();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction('webauthn_creds', 'readonly');
      const store = transaction.objectStore('webauthn_creds');
      const index = store.index('userId');
      const request = index.getAll(userId.toLowerCase());
      request.onsuccess = () => resolve(request.result || []);
      request.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Find the user email associated with a credential ID.
   * Used after WebAuthn assertion to identify who just authenticated,
   * so we don't need to ask for email again.
   *
   * @param {string} credentialId - base64 credential ID from assertion
   * @returns {Promise<string|null>} User email or null if not found
   */
  async function getUserEmailByCredentialId(credentialId) {
    const db = await open();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction('webauthn_creds', 'readonly');
      const store = transaction.objectStore('webauthn_creds');
      const index = store.index('credentialId');
      const request = index.get(credentialId);
      request.onsuccess = () => {
        const record = request.result;
        resolve(record ? record.userEmail : null);
      };
      request.onerror = (e) => reject(e.target.error);
    });
  }

  /**
   * Get all stored credential IDs for a user (for allowCredentials list).
   * @param {string} userId
   * @returns {Promise<Array<{id: string, type: string, transports: string[]}>>}
   */
  async function getAllowCredentialsList(userId) {
    const creds = await getWebAuthnCredentials(userId);
    return creds.map(cred => ({
      id: _base64urlToUint8Array(cred.rawIdB64url || cred.credentialId),
      type: 'public-key',
      transports: [cred.transport || 'internal']
    }));
  }

  /**
   * Convert a base64url string to Uint8Array (for allowCredentials).
   */
  function _base64urlToUint8Array(base64url) {
    // Convert base64url to base64
    const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
    const padded = base64.padEnd(base64.length + (4 - base64.length % 4) % 4, '=');
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  /**
   * Get all stored emails that have biometric credentials.
   * Used on the login page to detect if any biometric user exists.
   * @returns {Promise<string[]>}
   */
  async function getBiometricUsers() {
    const db = await open();
    return new Promise((resolve, reject) => {
      const transaction = db.transaction('webauthn_creds', 'readonly');
      const store = transaction.objectStore('webauthn_creds');
      const request = store.getAll();
      request.onsuccess = () => {
        const emails = [...new Set((request.result || []).map(r => r.userEmail).filter(Boolean))];
        resolve(emails);
      };
      request.onerror = (e) => reject(e.target.error);
    });
  }


  /* ── Public API ── */
  return {
    open,
    // Users
    createUser,
    getUser,
    updateUser,
    verifyUser,
    // Vault
    generateId,
    domainEmoji,
    saveEntry,
    getEntries,
    getEntry,
    decryptEntryPassword,
    updateEntry,
    deleteEntry,
    // WebAuthn
    saveWebAuthnCredential,
    getWebAuthnCredentials,
    getUserEmailByCredentialId,
    getAllowCredentialsList,
    getBiometricUsers
  };

})();

window.FortressDB = FortressDB;
