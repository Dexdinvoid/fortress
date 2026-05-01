/**
 * utils/crypto.ts — Client-side AES-256-CBC encryption using Web Crypto API.
 *
 * PBKDF2 key derivation (100,000 iterations) + AES-256-CBC encrypt/decrypt.
 * Zero external dependencies — pure Web Crypto API.
 * The master password NEVER leaves the browser.
 */

const PBKDF2_ITERATIONS = 100000;
const KEY_LENGTH = 256; // bits
const IV_LENGTH = 16;   // bytes

/**
 * Derive an AES-256 key from a master password and salt.
 *
 * @param masterPassword - The user's master password (plaintext).
 * @param salt - Hex-encoded salt from the server (unique per user).
 * @returns A CryptoKey usable for AES-256-CBC encrypt/decrypt.
 */
async function deriveKey(masterPassword, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(masterPassword),
    "PBKDF2",
    false,
    ["deriveBits", "deriveKey"]
  );

  // Convert hex salt to Uint8Array
  const saltBytes = new Uint8Array(
    salt.match(/.{1,2}/g).map((byte) => parseInt(byte, 16))
  );

  return await crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-CBC", length: KEY_LENGTH },
    true, // extractable for export to base64
    ["encrypt", "decrypt"]
  );
}

/**
 * Encrypt plaintext with AES-256-CBC.
 *
 * Generates a random 16-byte IV, prepends it to the ciphertext,
 * and returns the result as a base64 string.
 *
 * @param plaintext - The data to encrypt (JSON string of credentials).
 * @param key - The AES CryptoKey from deriveKey().
 * @returns Base64-encoded string: base64(IV + ciphertext).
 */
async function encrypt(plaintext, key) {
  const enc = new TextEncoder();
  const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-CBC", iv: iv },
    key,
    enc.encode(plaintext)
  );

  // Prepend IV to ciphertext
  const combined = new Uint8Array(iv.length + ciphertext.byteLength);
  combined.set(iv, 0);
  combined.set(new Uint8Array(ciphertext), iv.length);

  return btoa(String.fromCharCode(...combined));
}

/**
 * Decrypt a base64(IV + ciphertext) string with AES-256-CBC.
 *
 * @param ciphertextB64 - Base64-encoded IV+ciphertext from encrypt().
 * @param key - The AES CryptoKey from deriveKey().
 * @returns Decrypted plaintext string.
 */
async function decrypt(ciphertextB64, key) {
  const raw = Uint8Array.from(atob(ciphertextB64), (c) => c.charCodeAt(0));

  // Extract IV (first 16 bytes) and ciphertext (rest)
  const iv = raw.slice(0, IV_LENGTH);
  const ciphertext = raw.slice(IV_LENGTH);

  const plainBuffer = await crypto.subtle.decrypt(
    { name: "AES-CBC", iv: iv },
    key,
    ciphertext
  );

  return new TextDecoder().decode(plainBuffer);
}

/**
 * Export a CryptoKey to base64 for temporary storage in chrome.storage.
 *
 * @param key - The CryptoKey to export.
 * @returns Base64-encoded raw key bytes.
 */
async function exportKey(key) {
  const raw = await crypto.subtle.exportKey("raw", key);
  return btoa(String.fromCharCode(...new Uint8Array(raw)));
}

/**
 * Import a base64-encoded key back into a CryptoKey.
 *
 * @param keyB64 - Base64-encoded raw key from exportKey().
 * @returns A CryptoKey usable for encrypt/decrypt.
 */
async function importKey(keyB64) {
  const raw = Uint8Array.from(atob(keyB64), (c) => c.charCodeAt(0));
  return await crypto.subtle.importKey(
    "raw",
    raw,
    { name: "AES-CBC", length: KEY_LENGTH },
    true,
    ["encrypt", "decrypt"]
  );
}
