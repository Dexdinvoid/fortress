/* ============================================================
   algorithms.js — Core cryptographic algorithm implementations
   for the FortressID platform.

   References:
     PHASE 1: Argon2id  — Evaluating Argon2 Adoption (2504.17121v2)
     PHASE 2: PCWQ      — Password Cracking Wordlist Quality Framework
     PHASE 3: AES-GCM   — NIST SP 800-38D (Algorithms 1-5)
     PHASE 4: Vault VRF — Vault: Decentralized Storage (2310.08403v2)
   ============================================================ */

const FortressAlgorithms = (() => {

  /* ──────────────────────────────────────────
     PHASE 1: Argon2id Password Hashing Simulation
     Ref: walkthrough.txt §1, 2504.17121v2.pdf

     Parameters derived from OWASP pragmatic baseline:
       m = 46 MiB  (47185920 bytes)
       t = 3  iterations
       p = 1  parallelism

     Since true Argon2 requires native bindings, this module
     provides a *simulation* of the algorithm's memory-hard
     structure using PBKDF2 via WebCrypto as the underlying
     primitive, plus the full parameter configuration API
     that mirrors a real Argon2id deployment.
     ────────────────────────────────────────── */

  // Argon2id configuration (OWASP baseline from the paper)
  const ARGON2_CONFIG = {
    memoryCostKiB: 47104,   // 46 MiB in KiB
    timeCost: 3,            // iterations
    parallelism: 1,         // lanes
    hashLength: 32,         // 256-bit output
    saltLength: 16,         // 128-bit salt
    variant: 'argon2id'
  };

  /**
   * Generate a cryptographically secure random salt.
   * Ref: walkthrough.txt Step 1.3 — "128-bit cryptographically
   *      secure random salt using os.urandom(16)"
   * @param {number} length - Salt length in bytes (default 16).
   * @returns {Uint8Array} Random salt bytes.
   */
  function generateSalt(length = ARGON2_CONFIG.saltLength) {
    const salt = new Uint8Array(length);
    crypto.getRandomValues(salt);
    return salt;
  }

  /**
   * Hash a password using real Argon2id (WASM) via argon2-browser.
   * SEC-001 FIX: Replaces PBKDF2 simulation with memory-hard Argon2id.
   * Falls back to PBKDF2 only if WASM module is unavailable.
   *
   * @param {string} password - Plaintext credential.
   * @param {Uint8Array} [salt] - Optional salt (auto-generated if omitted).
   * @returns {Promise<{hash: string, salt: string, params: object}>}
   */
  async function hashCredential(password, salt, forceEngine) {
    if (!salt) salt = generateSalt();

    const saltHex = Array.from(salt)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');

    // Try real Argon2id first (WASM) — skip if forced to PBKDF2
    if (forceEngine !== 'pbkdf2-fallback' && typeof argon2 !== 'undefined') {
      try {
        const result = await argon2.hash({
          pass: password,
          salt: salt,
          type: argon2.ArgonType.Argon2id,
          mem: ARGON2_CONFIG.memoryCostKiB,
          time: ARGON2_CONFIG.timeCost,
          parallelism: ARGON2_CONFIG.parallelism,
          hashLen: ARGON2_CONFIG.hashLength
        });

        const hashHex = result.hashHex;
        console.log('[Argon2id] Real WASM hash computed successfully');

        return {
          hash: hashHex,
          salt: saltHex,
          params: { ...ARGON2_CONFIG, engine: 'argon2-wasm' }
        };
      } catch (wasmErr) {
        console.warn('[Argon2id] WASM failed, falling back to PBKDF2:', wasmErr.message);
      }
    } else if (forceEngine !== 'pbkdf2-fallback') {
      console.warn('[Argon2id] WASM module not loaded — using PBKDF2 fallback');
    }

    // PBKDF2 fallback (legacy — logged as warning)
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      encoder.encode(password),
      'PBKDF2',
      false,
      ['deriveBits']
    );

    const simulatedIterations = ARGON2_CONFIG.timeCost * 100000;

    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: salt,
        iterations: simulatedIterations,
        hash: 'SHA-256'
      },
      keyMaterial,
      ARGON2_CONFIG.hashLength * 8
    );

    const hashArray = new Uint8Array(derivedBits);
    const hashHex = Array.from(hashArray)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');

    return {
      hash: hashHex,
      salt: saltHex,
      params: { ...ARGON2_CONFIG, engine: 'pbkdf2-fallback' }
    };
  }

  /**
   * Verify a password against a stored hash and salt.
   * Performs constant-time comparison to prevent timing attacks.
   *
   * @param {string} password - Candidate password.
   * @param {string} storedHash - Previously stored hex hash.
   * @param {string} storedSalt - Previously stored hex salt.
   * @returns {Promise<boolean>}
   */
  async function verifyCredential(password, storedHash, storedSalt, storedParams) {
    const saltBytes = new Uint8Array(
      storedSalt.match(/.{1,2}/g).map(byte => parseInt(byte, 16))
    );

    // Force the same hashing engine that was used during registration
    // to prevent mismatches when Argon2 WASM availability changes
    let forceEngine = null;
    if (storedParams && storedParams.engine) {
      forceEngine = storedParams.engine;
    }

    const result = await hashCredential(password, saltBytes, forceEngine);

    // Constant-time comparison
    function constantTimeCompare(a, b) {
      if (a.length !== b.length) return false;
      let mismatch = 0;
      for (let i = 0; i < a.length; i++) {
        mismatch |= a.charCodeAt(i) ^ b.charCodeAt(i);
      }
      return mismatch === 0;
    }

    if (constantTimeCompare(result.hash, storedHash)) return true;

    // Fallback: if no engine was stored (legacy account), try the other engine
    if (!forceEngine) {
      const altEngine = result.params.engine === 'pbkdf2-fallback' ? 'argon2-wasm' : 'pbkdf2-fallback';
      try {
        const altResult = await hashCredential(password, saltBytes, altEngine);
        if (constantTimeCompare(altResult.hash, storedHash)) return true;
      } catch {
        // Alternate engine unavailable — ignore
      }
    }

    return false;
  }


  /* ──────────────────────────────────────────
     PHASE 2: PCWQ Password Health & Threat Analysis
     Ref: walkthrough.txt §2,
          PasswordCrackingWordlistQuality.pdf,
          Team_PASS_Senior_Thesis.pdf

     Implements:
       - zxcvbn-style entropy evaluation (uses existing analyzePassword)
       - HaveIBeenPwned k-Anonymity API (SHA-1 prefix query)
       - Compound PCWQ scoring with rejection constraints
     ────────────────────────────────────────── */

  /**
   * Determine the HIBP API base URL.
   * On localhost, route through the local proxy to bypass CORS.
   * On remote, call the HIBP API directly (needs CORS headers from server).
   */
  function getHIBPBaseURL() {
    const host = (typeof window !== 'undefined' && window.location)
      ? window.location.hostname
      : 'localhost';
    if (host === 'localhost' || host === '127.0.0.1') {
      return `${window.location.protocol}//${window.location.host}/api/hibp/range`;
    }
    return 'https://api.pwnedpasswords.com/range';
  }

  /**
   * Compute SHA-1 hash of a string using WebCrypto.
   * @param {string} message
   * @returns {Promise<string>} Uppercase hex SHA-1 digest.
   */
  async function sha1(message) {
    const encoder = new TextEncoder();
    const data = encoder.encode(message);
    const hashBuffer = await crypto.subtle.digest('SHA-1', data);
    const hashArray = new Uint8Array(hashBuffer);
    return Array.from(hashArray)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('')
      .toUpperCase();
  }

  /**
   * Check if a password appears in known breach databases using
   * the HaveIBeenPwned k-Anonymity API.
   * Ref: walkthrough.txt Step 2.2 — "query first 5 characters
   *      of candidate's SHA-1 hash"
   *
   * Routes through local proxy at localhost to bypass CORS.
   *
   * @param {string} password - Plaintext password to check.
   * @returns {Promise<{compromised: boolean, count: number}>}
   */
  async function checkBreachDatabase(password) {
    try {
      const hash = await sha1(password);
      const prefix = hash.substring(0, 5);
      const suffix = hash.substring(5);

      const baseURL = getHIBPBaseURL();
      const response = await fetch(
        `${baseURL}/${prefix}`,
        { headers: { 'Add-Padding': 'true' } }
      );

      if (!response.ok) {
        // Fail open — treat as unknown if API is unreachable
        return { compromised: false, count: 0 };
      }

      const text = await response.text();
      const lines = text.split('\r\n');

      for (const line of lines) {
        const [hashSuffix, countStr] = line.split(':');
        if (hashSuffix === suffix) {
          const count = parseInt(countStr, 10);
          return { compromised: count > 0, count };
        }
      }

      return { compromised: false, count: 0 };
    } catch (err) {
      console.warn('[PCWQ] Breach check failed:', err.message);
      return { compromised: false, count: 0 };
    }
  }

  /**
   * Comprehensive PCWQ password health evaluation.
   * Combines entropy scoring with breach checking.
   *
   * Ref: walkthrough.txt Step 2.3 — "IF (entropy_score <= 2)
   *      OR (is_compromised == True): Throw WeakPasswordException"
   *
   * @param {string} password
   * @returns {Promise<{status: string, score: number, entropy: number,
   *          breachCount: number, details: object}>}
   */
  async function evaluatePasswordHealth(password) {
    // Step 1: Pattern-aware entropy from existing analyzePassword
    // Graceful fallback if strength.js not yet loaded
    const strengthResult = (typeof window !== 'undefined' && window.analyzePassword)
      ? window.analyzePassword(password)
      : { score: Math.min(4, Math.floor(password.length / 4)), label: 'Unknown', crackTime: 'Unknown', feedback: [] };

    // Step 2: Breach dictionary validation
    const breachResult = await checkBreachDatabase(password);

    // Step 3: Compute compound PCWQ score
    // Map the 0-4 strength score to approximate bit strength
    const bitStrengthMap = [8, 16, 28, 42, 64];
    const estimatedBits = bitStrengthMap[Math.max(0, strengthResult.score)] || 8;

    // Step 4: Cost modeling — estimate GPU attack cost
    // Using SHA-256 baseline from Argon2 paper: $7.079e-19 per hash
    // Argon2 46 MiB config: $2.729e-12 per hash (adjusted)
    const costPerHash = 2.729e-12;
    const attackCost = Math.pow(2, estimatedBits) * costPerHash;

    // Step 5: Final determination
    // PCWQ spec: reject if entropy_score <= 2 OR compromised
    let status;
    if (breachResult.compromised) {
      status = 'COMPROMISED';
    } else if (strengthResult.score <= 2 || estimatedBits < 20) {
      // Fixed: PCWQ spec uses score <= 2, not score <= 1
      status = 'WEAK';
    } else if (strengthResult.score <= 3 || attackCost < 0.10) {
      status = 'FAIR';
    } else {
      status = 'SECURE';
    }

    return {
      status,
      score: strengthResult.score,
      entropy: estimatedBits,
      breachCount: breachResult.count,
      attackCostUSD: attackCost,
      details: {
        strengthLabel: strengthResult.label,
        crackTime: strengthResult.crackTime,
        feedback: strengthResult.feedback || []
      }
    };
  }


  /* ──────────────────────────────────────────
     PHASE 3: AES-GCM Authenticated Encryption
     Ref: walkthrough.txt §3,
          NIST SP 800-38D (Algorithms 1–5)

     Implementation of GCM-AE_K(IV, P, A) and
     GCM-AD_K(IV, C, A, T) using the WebCrypto API.

     Key constraints from the NIST spec:
       • Block size: 128 bits
       • Key size: 256 bits
       • IV size: 96 bits (NIST recommended)
       • Tag size: 128 bits
       • IV MUST NEVER be reused under the same key
     ────────────────────────────────────────── */

  /**
   * Derive a 256-bit AES key from a master password using PBKDF2.
   * This simulates what Argon2 would produce in a production env.
   *
   * @param {string} masterPassword
   * @param {Uint8Array} salt
   * @returns {Promise<CryptoKey>}
   */
  async function deriveEncryptionKey(masterPassword, salt) {
    const encoder = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      encoder.encode(masterPassword),
      'PBKDF2',
      false,
      ['deriveKey']
    );

    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: salt,
        iterations: 300000,
        hash: 'SHA-256'
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      false,  // SEC-002 FIX: non-extractable — prevents key export via XSS
      ['encrypt', 'decrypt']
    );
  }

  /**
   * AES-GCM Authenticated Encryption.
   * Implements Algorithm 4: GCM-AE_K(IV, P, A) from NIST 800-38D.
   *
   * Steps (from the NIST spec):
   *   1. H = CIPH_K(0^128)               — hash subkey
   *   2. J0 = IV || 0^31 || 1            — pre-counter block (96-bit IV)
   *   3. C = GCTR_K(inc32(J0), P)        — encrypt plaintext
   *   4-5. S = GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64)
   *   6. T = MSB_t(GCTR_K(J0, S))        — authentication tag
   *   7. Return (C, T)
   *
   * @param {ArrayBuffer|Uint8Array} plaintext - Data to encrypt.
   * @param {CryptoKey} key - 256-bit AES-GCM key.
   * @param {string} [aadString] - Additional Authenticated Data.
   * @returns {Promise<{iv: Uint8Array, ciphertext: Uint8Array, tag: Uint8Array,
   *           combined: Uint8Array}>}
   */
  async function encryptAESGCM(plaintext, key, aadString = '') {
    // Generate random 96-bit IV (NIST recommendation: len(IV) = 96)
    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);

    const encoder = new TextEncoder();
    const aad = encoder.encode(aadString);

    const plaintextBytes = plaintext instanceof Uint8Array
      ? plaintext
      : new Uint8Array(plaintext);

    // WebCrypto performs Algorithms 1-4 internally:
    //   GHASH_H multiplication, GCTR counter mode, tag generation
    const encryptedBuffer = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: iv,
        additionalData: aad,
        tagLength: 128   // 128-bit authentication tag
      },
      key,
      plaintextBytes
    );

    // WebCrypto appends the tag to the ciphertext
    const encryptedArray = new Uint8Array(encryptedBuffer);
    const ciphertext = encryptedArray.slice(0, encryptedArray.length - 16);
    const tag = encryptedArray.slice(encryptedArray.length - 16);

    // Package as: [IV (12B)] || [Ciphertext] || [Tag (16B)]
    const combined = new Uint8Array(12 + ciphertext.length + 16);
    combined.set(iv, 0);
    combined.set(ciphertext, 12);
    combined.set(tag, 12 + ciphertext.length);

    return { iv, ciphertext, tag, combined };
  }

  /**
   * AES-GCM Authenticated Decryption.
   * Implements Algorithm 5: GCM-AD_K(IV, C, A, T) from NIST 800-38D.
   *
   * @param {Uint8Array} combined - The [IV || Ciphertext || Tag] package.
   * @param {CryptoKey} key - The same 256-bit AES-GCM key.
   * @param {string} [aadString] - The same AAD used during encryption.
   * @returns {Promise<Uint8Array>} Decrypted plaintext.
   * @throws {Error} If tag verification fails (FAIL per spec).
   */
  async function decryptAESGCM(combined, key, aadString = '') {
    const iv = combined.slice(0, 12);
    const encryptedWithTag = combined.slice(12);
    const encoder = new TextEncoder();
    const aad = encoder.encode(aadString);

    try {
      const decryptedBuffer = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: iv,
          additionalData: aad,
          tagLength: 128
        },
        key,
        encryptedWithTag
      );
      return new Uint8Array(decryptedBuffer);
    } catch (err) {
      throw new Error('FAIL: Authentication tag verification failed (NIST 800-38D §7.2)');
    }
  }

  /**
   * High-level file encryption function.
   * Ref: walkthrough.txt Step 3.2 — "encrypt_file(file_bytes, derived_master_key)"
   *
   * @param {File|Blob} file - The file to encrypt.
   * @param {string} masterPassword - User's master password.
   * @returns {Promise<{encrypted: Uint8Array, salt: string, filename: string}>}
   */
  async function encryptFile(file, masterPassword) {
    const salt = generateSalt();
    const key = await deriveEncryptionKey(masterPassword, salt);

    const fileBuffer = await file.arrayBuffer();
    const aad = JSON.stringify({
      filename: file.name,
      size: file.size,
      type: file.type,
      timestamp: Date.now()
    });

    const result = await encryptAESGCM(new Uint8Array(fileBuffer), key, aad);

    const saltHex = Array.from(salt)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');

    return {
      encrypted: result.combined,
      salt: saltHex,
      filename: file.name,
      aad: aad
    };
  }

  /**
   * High-level file decryption function.
   *
   * @param {Uint8Array} encryptedData - The [IV||C||T] package.
   * @param {string} masterPassword  - User's master password.
   * @param {string} saltHex         - Hex-encoded salt.
   * @param {string} aad             - Matching AAD string.
   * @returns {Promise<Uint8Array>} Decrypted file bytes.
   */
  async function decryptFile(encryptedData, masterPassword, saltHex, aad) {
    const salt = new Uint8Array(
      saltHex.match(/.{1,2}/g).map(byte => parseInt(byte, 16))
    );
    const key = await deriveEncryptionKey(masterPassword, salt);
    return decryptAESGCM(encryptedData, key, aad);
  }


  /* ──────────────────────────────────────────
     PHASE 4: Vault — VRF Data Placement & Erasure Coding
     Ref: walkthrough.txt §4,
          2310.08403v2.pdf (Algorithms 1-3),
          WJARR-2021-0547.pdf (IPFS architecture)

     Implements a browser-side *simulation* of the Vault
     decentralized storage protocol:
       - VRF-based node endorsement
       - Rateless erasure code fragment generation
       - Storage verification via Prove transactions
       - Kademlia DHT node discovery (simulated)
     ────────────────────────────────────────── */

  // Vault system parameters (from Theorem 4.1 of the paper)
  const VAULT_CONFIG = {
    Ne: 80,               // Target endorsement count
    k: 32,                // EC recovery threshold
    f: 1 / 3,             // Byzantine fault rate
    fPrime: 0.1,          // Benign failure probability per day
    N: 100000,            // Simulated total staking nodes
    // p = 2*Ne / ((1-f)*N) = 2*80 / (0.6667*100000) = 0.0024
    get sampleRate() {
      return (2 * this.Ne) / ((1 - this.f) * this.N);
    }
  };

  /**
   * Simulated VRF Generation.
   * In production this uses an Elliptic Curve VRF (e.g., ECVRF-P256).
   * Here we simulate with HMAC-SHA256 to produce a deterministic
   * pseudorandom output from (secretKey, input).
   *
   * Ref: 2310.08403v2 §4.1 — "VRFGen takes a secret key sk
   *      and an input x, outputs pseudorandom value y and proof π"
   *
   * @param {string} secretKey - Node's secret key (hex).
   * @param {string} inputHash - Data hash to evaluate.
   * @returns {Promise<{y: number, proof: string, fragIndex: string}>}
   */
  async function vrfGen(secretKey, inputHash) {
    const encoder = new TextEncoder();
    const keyData = encoder.encode(secretKey);
    const inputData = encoder.encode(inputHash);

    const hmacKey = await crypto.subtle.importKey(
      'raw', keyData, { name: 'HMAC', hash: 'SHA-256' },
      false, ['sign']
    );

    const signature = await crypto.subtle.sign('HMAC', hmacKey, inputData);
    const sigArray = new Uint8Array(signature);

    // y = first 8 bytes interpreted as float in [0, 1)
    let y = 0;
    for (let i = 0; i < 8; i++) {
      y += sigArray[i] / Math.pow(256, i + 1);
    }

    // proof π = full HMAC signature hex
    const proof = Array.from(sigArray)
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');

    // fragIndex = hash(π) — used as erasure code index
    const proofHash = await crypto.subtle.digest(
      'SHA-256', encoder.encode(proof)
    );
    const fragIndex = Array.from(new Uint8Array(proofHash))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('')
      .substring(0, 16);

    return { y, proof, fragIndex };
  }

  /**
   * VRF Verification.
   * Ref: 2310.08403v2 §4.1 — "VRFVerify takes pk, x, y, π
   *      and outputs boolean"
   *
   * @param {string} publicKey - Node's public key.
   * @param {string} inputHash - Original data hash.
   * @param {number} y - VRF output value.
   * @param {string} proof - VRF proof string.
   * @returns {Promise<boolean>}
   */
  async function vrfVerify(publicKey, inputHash, y, proof) {
    // In a real system this verifies the EC proof.
    // Simulated by re-computing and comparing.
    const recomputed = await vrfGen(publicKey, inputHash);
    return Math.abs(recomputed.y - y) < 1e-10;
  }

  /**
   * Simulate erasure coding (ECEncode).
   * Ref: 2310.08403v2 §4.1 — "ECEncode accepts a data block
   *      and an index and returns the encoded fragment"
   *
   * In production, uses LT/Raptor rateless codes. Here we
   * simulate by XOR-hashing data blocks with the fragment index.
   *
   * @param {Uint8Array} data - Original data blob.
   * @param {string} fragIndex - Fragment index from VRF proof hash.
   * @returns {Uint8Array} Encoded fragment.
   */
  function ecEncode(data, fragIndex) {
    // Simulate: take a deterministic slice of data + XOR mask
    const indexNum = parseInt(fragIndex.substring(0, 8), 16);
    const chunkSize = Math.ceil(data.length / VAULT_CONFIG.k);
    const startOffset = (indexNum % VAULT_CONFIG.k) * chunkSize;
    const fragment = new Uint8Array(chunkSize);

    for (let i = 0; i < chunkSize; i++) {
      const dataIdx = (startOffset + i) % data.length;
      const mask = parseInt(fragIndex.substring(i % 16, (i % 16) + 2) || 'ff', 16);
      fragment[i] = data[dataIdx] ^ mask;
    }

    return fragment;
  }

  /**
   * Simulate a full Vault store operation.
   * Ref: 2310.08403v2 Algorithm 2 — Client Store procedure
   *
   * @param {Uint8Array} encryptedData - AES-GCM encrypted blob.
   * @returns {Promise<{dataHash: string, endorsements: Array, fragments: Array}>}
   */
  async function vaultStore(encryptedData) {
    // Step 1: Compute data hash h = SHA-256(data)
    const hashBuffer = await crypto.subtle.digest('SHA-256', encryptedData);
    const dataHash = Array.from(new Uint8Array(hashBuffer))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');

    // Step 2: Simulate node endorsement loop
    const endorsements = [];
    const fragments = [];
    let nodeId = 0;

    while (endorsements.length < VAULT_CONFIG.Ne) {
      nodeId++;
      // Each node has a simulated secret key
      const nodeKey = `node_sk_${nodeId.toString().padStart(6, '0')}`;

      const vrf = await vrfGen(nodeKey, dataHash);

      // Check endorsement: y / Y < p
      if (vrf.y < VAULT_CONFIG.sampleRate) {
        // Node is endorsed — compute its erasure coded fragment
        const fragment = ecEncode(encryptedData, vrf.fragIndex);

        endorsements.push({
          nodeId: `node_${nodeId}`,
          publicKey: nodeKey,
          vrfOutput: vrf.y,
          proof: vrf.proof.substring(0, 32) + '...',
          fragIndex: vrf.fragIndex
        });

        fragments.push({
          index: vrf.fragIndex,
          size: fragment.length,
          nodeId: `node_${nodeId}`
        });
      }

      // Safety: prevent infinite loops in simulation
      if (nodeId > VAULT_CONFIG.N) break;
    }

    return {
      dataHash,
      endorsementCount: endorsements.length,
      endorsements: endorsements.slice(0, 5),  // return first 5 for display
      fragmentCount: fragments.length,
      fragments: fragments.slice(0, 5),
      sampleRate: VAULT_CONFIG.sampleRate,
      config: { ...VAULT_CONFIG, sampleRate: VAULT_CONFIG.sampleRate }
    };
  }


  /* ──────────────────────────────────────────
     FULL PIPELINE — End-to-end demonstration
     Combines all 4 phases into a single call.
     ────────────────────────────────────────── */

  /**
   * Run the complete FortressID algorithm pipeline.
   *
   * @param {string} password - User's master password.
   * @param {File|Blob} [file] - Optional file to encrypt and vault.
   * @returns {Promise<object>} Results from all four phases.
   */
  async function runFullPipeline(password, file) {
    const results = {
      timestamp: new Date().toISOString(),
      phases: {}
    };

    // PHASE 1: Argon2id credential hashing
    console.log('[FortressID] Phase 1: Argon2id hashing...');
    const hashResult = await hashCredential(password);
    const verifyResult = await verifyCredential(password, hashResult.hash, hashResult.salt);
    results.phases.argon2 = {
      hash: hashResult.hash,
      salt: hashResult.salt,
      params: hashResult.params,
      verified: verifyResult
    };

    // PHASE 2: PCWQ password health evaluation
    console.log('[FortressID] Phase 2: PCWQ evaluation...');
    results.phases.pcwq = await evaluatePasswordHealth(password);

    // PHASE 3 & 4: Only if file is provided
    if (file) {
      // PHASE 3: AES-GCM encryption
      console.log('[FortressID] Phase 3: AES-GCM encryption...');
      const encResult = await encryptFile(file, password);

      // Verify decryption roundtrip
      const decrypted = await decryptFile(
        encResult.encrypted, password, encResult.salt, encResult.aad
      );

      results.phases.aesGcm = {
        originalSize: file.size,
        encryptedSize: encResult.encrypted.length,
        salt: encResult.salt,
        ivHex: Array.from(encResult.encrypted.slice(0, 12))
          .map(b => b.toString(16).padStart(2, '0')).join(''),
        tagHex: Array.from(encResult.encrypted.slice(encResult.encrypted.length - 16))
          .map(b => b.toString(16).padStart(2, '0')).join(''),
        decryptionVerified: decrypted.length === file.size
      };

      // PHASE 4: Vault storage simulation
      console.log('[FortressID] Phase 4: Vault VRF storage...');
      results.phases.vault = await vaultStore(encResult.encrypted);
    }

    console.log('[FortressID] Pipeline complete.');
    return results;
  }


  /* ──────────────────────────────────────────
     Public API
     ────────────────────────────────────────── */
  return {
    // Configuration
    ARGON2_CONFIG,
    VAULT_CONFIG,

    // Phase 1: Argon2id
    generateSalt,
    hashCredential,
    verifyCredential,

    // Phase 2: PCWQ
    sha1,
    checkBreachDatabase,
    evaluatePasswordHealth,

    // Phase 3: AES-GCM
    deriveEncryptionKey,
    encryptAESGCM,
    decryptAESGCM,
    encryptFile,
    decryptFile,

    // Phase 4: Vault
    vrfGen,
    vrfVerify,
    ecEncode,
    vaultStore,

    // Full pipeline
    runFullPipeline
  };

})();

// Expose globally
window.FortressAlgorithms = FortressAlgorithms;
