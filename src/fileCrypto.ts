/**
 * src/fileCrypto.ts — Frontend AES-GCM File Encryption (Phase 3)
 *
 * Provides client-side file encryption using the Web Cryptography API.
 * Implements NIST SP 800-38D GCM-AE with:
 *   - 256-bit AES key
 *   - 96-bit random IV
 *   - 128-bit authentication tag
 *   - Additional Authenticated Data (AAD)
 *
 * Output format: [IV (12 bytes)] || [Ciphertext + Tag]
 *
 * References:
 *   - NIST SP 800-38D (nistspecialpublication800-38d.pdf)
 *   - walkthrough.txt §3, Steps 3.1–3.2
 */

/**
 * Encrypt file data using AES-256-GCM via the Web Cryptography API.
 *
 * Implements NIST SP 800-38D Algorithm 4: GCM-AE_K(IV, P, A) = (C, T)
 *
 * Steps:
 *   1. Generate a random 96-bit IV using crypto.getRandomValues().
 *   2. Encrypt using SubtleCrypto with AES-GCM and 128-bit tag.
 *   3. Concatenate: [IV (12 bytes)] || [Ciphertext + Tag] into a
 *      single Uint8Array.
 *
 * NIST constraints enforced:
 *   - IV: 96 bits (§5.2.1.1 line 765: "recommended that len(IV) = 96")
 *   - Tag: 128 bits (§5.2.1.2 line 778)
 *   - Key: 256 bits (§5.1 line 701-702)
 *
 * @param fileBytes - The plaintext file data to encrypt.
 * @param masterKey - A 256-bit AES-GCM CryptoKey.
 * @param aad - Additional Authenticated Data (authenticated but not encrypted).
 * @returns The encrypted blob: [IV (12)] || [Ciphertext + Tag].
 */
export async function encryptFile(
  fileBytes: Uint8Array,
  masterKey: CryptoKey,
  aad: Uint8Array
): Promise<Uint8Array> {
  // Step 1: Generate random 96-bit IV
  // NIST §5.2.1.1: "For IVs, it is recommended that len(IV) = 96"
  const iv = crypto.getRandomValues(new Uint8Array(12));

  // Step 2: Encrypt with AES-GCM (128-bit tag)
  // SubtleCrypto internally performs:
  //   H = CIPH_K(0^128)           — hash subkey
  //   J0 = IV || 0^31 || 1       — pre-counter block (96-bit IV path)
  //   C = GCTR_K(inc32(J0), P)   — counter-mode encryption
  //   GHASH_H(...)                — Galois field authentication
  //   T = MSB_128(GCTR_K(J0, S)) — authentication tag
  const encryptedBuffer: ArrayBuffer = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: iv,
      additionalData: aad,
      tagLength: 128, // 128-bit auth tag (NIST §5.2.1.2 line 778)
    },
    masterKey,
    fileBytes
  );

  // Step 3: Concatenate [IV (12)] || [Ciphertext + Tag]
  // WebCrypto appends the tag to the ciphertext automatically
  const encryptedArray = new Uint8Array(encryptedBuffer);
  const combined = new Uint8Array(12 + encryptedArray.length);
  combined.set(iv, 0);
  combined.set(encryptedArray, 12);

  return combined;
}

/**
 * Decrypt an encrypted blob using AES-256-GCM via the Web Cryptography API.
 *
 * Implements NIST SP 800-38D Algorithm 5: GCM-AD_K(IV, C, A, T) = P or FAIL
 *
 * @param blob - The encrypted blob: [IV (12)] || [Ciphertext + Tag].
 * @param masterKey - The same 256-bit AES-GCM CryptoKey used for encryption.
 * @param aad - The same AAD used during encryption.
 * @returns The decrypted plaintext bytes.
 * @throws Error if tag verification fails (FAIL per NIST SP 800-38D §5.2.2).
 */
export async function decryptFile(
  blob: Uint8Array,
  masterKey: CryptoKey,
  aad: Uint8Array
): Promise<Uint8Array> {
  // Extract IV (first 12 bytes) and ciphertext+tag (remainder)
  const iv = blob.slice(0, 12);
  const ciphertextAndTag = blob.slice(12);

  try {
    const decryptedBuffer: ArrayBuffer = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv,
        additionalData: aad,
        tagLength: 128,
      },
      masterKey,
      ciphertextAndTag
    );

    return new Uint8Array(decryptedBuffer);
  } catch (err) {
    throw new Error(
      "FAIL: Authentication tag verification failed (NIST 800-38D §7.2). " +
        "Data may have been tampered with or the wrong key was used."
    );
  }
}

/**
 * Derive a 256-bit AES-GCM key from a master password using PBKDF2.
 *
 * In production, this would use Argon2id (Phase 1). PBKDF2 is used
 * here as a WebCrypto-compatible key derivation function.
 *
 * @param masterPassword - The user's master password.
 * @param salt - A random salt (16 bytes recommended).
 * @returns A non-extractable AES-GCM CryptoKey.
 */
export async function deriveKey(
  masterPassword: string,
  salt: Uint8Array
): Promise<CryptoKey> {
  const encoder = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(masterPassword),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt,
      iterations: 300000,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false, // Non-extractable — prevents key export via XSS (SEC-002 fix)
    ["encrypt", "decrypt"]
  );
}
