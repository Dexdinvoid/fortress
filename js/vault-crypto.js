/* ============================================================
   vault-crypto.js — Shared encryption/decryption matching the
   Chrome extension's PBKDF2 + AES-256-CBC scheme.

   This ensures blobs encrypted by the extension can be decrypted
   by the web app and vice versa — enabling a shared Pinata vault.

   Scheme:
     Key derivation:  PBKDF2 (100k iterations, SHA-256, 256-bit key)
     Encryption:      AES-256-CBC with random 16-byte IV
     Blob format:     Base64( IV || ciphertext )
   ============================================================ */

const VaultCrypto = (() => {
  const PBKDF2_ITERATIONS = 100000;
  const KEY_LENGTH = 256;
  const IV_LENGTH = 16;

  /**
   * Derive an AES-256-CBC key from a master password + hex salt.
   * Matches the extension's deriveKey() exactly.
   *
   * @param {string} masterPassword - User's master password
   * @param {string} saltHex - 32-char hex salt (from backend)
   * @returns {Promise<CryptoKey>}
   */
  async function deriveKey(masterPassword, saltHex) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      enc.encode(masterPassword),
      'PBKDF2',
      false,
      ['deriveBits', 'deriveKey']
    );

    const saltBytes = new Uint8Array(
      saltHex.match(/.{1,2}/g).map(b => parseInt(b, 16))
    );

    return await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations: PBKDF2_ITERATIONS,
        hash: 'SHA-256',
      },
      keyMaterial,
      { name: 'AES-CBC', length: KEY_LENGTH },
      true,
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Encrypt plaintext with AES-256-CBC.
   * Output: Base64( 16-byte-IV || ciphertext )
   * Matches the extension's encrypt() exactly.
   *
   * @param {string} plaintext - Data to encrypt
   * @param {CryptoKey} key - AES-CBC key from deriveKey()
   * @returns {Promise<string>} Base64 encoded blob
   */
  async function encrypt(plaintext, key) {
    const enc = new TextEncoder();
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-CBC', iv },
      key,
      enc.encode(plaintext)
    );

    // Combine IV + ciphertext
    const combined = new Uint8Array(iv.length + ciphertext.byteLength);
    combined.set(iv, 0);
    combined.set(new Uint8Array(ciphertext), iv.length);

    return btoa(String.fromCharCode(...combined));
  }

  /**
   * Decrypt a Base64 blob (IV + ciphertext) with AES-256-CBC.
   * Matches the extension's decrypt() exactly.
   *
   * @param {string} ciphertextB64 - Base64 encoded blob
   * @param {CryptoKey} key - AES-CBC key from deriveKey()
   * @returns {Promise<string>} Decrypted plaintext
   */
  async function decrypt(ciphertextB64, key) {
    const raw = Uint8Array.from(atob(ciphertextB64), c => c.charCodeAt(0));
    const iv = raw.slice(0, IV_LENGTH);
    const ciphertext = raw.slice(IV_LENGTH);

    const plain = await crypto.subtle.decrypt(
      { name: 'AES-CBC', iv },
      key,
      ciphertext
    );

    return new TextDecoder().decode(plain);
  }

  /**
   * Encrypt a credential object for Pinata storage.
   *
   * @param {object} credential - { username, password, domain }
   * @param {string} masterPassword - User's master password
   * @param {string} saltHex - User's salt from backend
   * @returns {Promise<string>} Base64 encrypted blob
   */
  async function encryptCredential(credential, masterPassword, saltHex) {
    const key = await deriveKey(masterPassword, saltHex);
    const plaintext = JSON.stringify({
      username: credential.username,
      password: credential.password,
      domain: credential.domain,
      savedAt: new Date().toISOString(),
    });
    return await encrypt(plaintext, key);
  }

  /**
   * Decrypt a credential blob from Pinata.
   *
   * @param {string} encryptedBlob - Base64 blob from Pinata
   * @param {string} masterPassword - User's master password
   * @param {string} saltHex - User's salt from backend
   * @returns {Promise<{username, password, domain, savedAt}>}
   */
  async function decryptCredential(encryptedBlob, masterPassword, saltHex) {
    const key = await deriveKey(masterPassword, saltHex);
    const plaintext = await decrypt(encryptedBlob, key);
    return JSON.parse(plaintext);
  }

  // ── Public API ────────────────────────────────────────────
  return {
    deriveKey,
    encrypt,
    decrypt,
    encryptCredential,
    decryptCredential,
  };
})();

window.VaultCrypto = VaultCrypto;
