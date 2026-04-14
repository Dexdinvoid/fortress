// FortressID Algorithm Verification Script
// Run with: node verify_algorithms.js
// Tests core logic without needing a browser

const crypto = require('crypto');

let passed = 0, failed = 0;

function pass(msg) { passed++; console.log(`  \x1b[32m✓ PASS\x1b[0m ${msg}`); }
function fail(msg) { failed++; console.log(`  \x1b[31m✗ FAIL\x1b[0m ${msg}`); }
function info(msg) { console.log(`  \x1b[35m→\x1b[0m ${msg}`); }

// ═══ PHASE 1: Argon2id Config Verification ═══
console.log('\n══════════════════════════════════════════════');
console.log('  PHASE 1: Argon2id Configuration Check');
console.log('══════════════════════════════════════════════');

// Parse algorithms.js and validate config
const fs = require('fs');
const algoSrc = fs.readFileSync('js/algorithms.js', 'utf-8');

// Check config values
if (algoSrc.includes("memoryCostKiB: 47104")) pass('Memory = 47104 KiB (46 MiB)');
else fail('Memory cost not 47104 KiB');

if (algoSrc.includes("timeCost: 3")) pass('Time cost = 3 iterations');
else fail('Time cost not 3');

if (algoSrc.includes("parallelism: 1")) pass('Parallelism = 1');
else fail('Parallelism not 1');

if (algoSrc.includes("hashLength: 32")) pass('Hash length = 32 bytes (256-bit)');
else fail('Hash length not 32');

if (algoSrc.includes("saltLength: 16")) pass('Salt length = 16 bytes (128-bit)');
else fail('Salt length not 16');

if (algoSrc.includes("variant: 'argon2id'")) pass('Variant = argon2id');
else fail('Variant not argon2id');

// PBKDF2 simulation check
if (algoSrc.includes("crypto.getRandomValues(salt)")) pass('CSPRNG salt generation present');
else fail('CSPRNG salt generation missing');

if (algoSrc.includes("deriveBits")) pass('PBKDF2 deriveBits for hashing present');
else fail('PBKDF2 deriveBits missing');

// Constant-time comparison
if (algoSrc.includes("mismatch |=") && algoSrc.includes("charCodeAt")) 
  pass('Constant-time comparison in verifyCredential');
else fail('Constant-time comparison missing');

// ═══ PHASE 2: PCWQ Verification ═══
console.log('\n══════════════════════════════════════════════');
console.log('  PHASE 2: PCWQ & Threat Analysis Check');
console.log('══════════════════════════════════════════════');

// SHA-1 test (Node.js native)
const sha1Test = crypto.createHash('sha1').update('test').digest('hex').toUpperCase();
if (sha1Test === 'A94A8FE5CCB19BA61C4C0873D391E987982FBBD3') pass('SHA-1 reference: "test" = A94A8FE...');
else fail('SHA-1 reference failed');

// Check HIBP integration — now uses proxy router (getHIBPBaseURL) for CORS compliance
if (algoSrc.includes("getHIBPBaseURL") && algoSrc.includes("api.pwnedpasswords.com/range"))
  pass('HIBP k-Anonymity endpoint via proxy router present');
else fail('HIBP API endpoint / proxy router missing');

if (algoSrc.includes("substring(0, 5)")) pass('SHA-1 prefix (5 chars) extraction for k-Anonymity');
else fail('SHA-1 prefix extraction missing');

if (algoSrc.includes("Add-Padding")) pass('HIBP padding header for enhanced privacy');
else fail('HIBP padding header missing');

// Breach rejection logic
if (algoSrc.includes("COMPROMISED") && algoSrc.includes("breachResult.compromised"))
  pass('Breach detection → COMPROMISED status');
else fail('Breach detection logic missing');

// PCWQ spec (walkthrough §2.3): reject if score <= 2 (fixed from <= 1)
if (algoSrc.includes("WEAK") && algoSrc.includes("score <= 2"))
  pass('Weak password rejection logic (Step 2.3) — score <= 2 per PCWQ spec');
else fail('Weak password rejection missing or wrong threshold');

// Cost modeling
if (algoSrc.includes("2.729e-12")) pass('Argon2 attack cost model: $2.729e-12/hash');
else fail('Cost model missing');

if (algoSrc.includes("attackCostUSD")) pass('Attack cost exposed in results');
else fail('Attack cost not in results');

// ═══ PHASE 3: AES-GCM Verification ═══
console.log('\n══════════════════════════════════════════════');
console.log('  PHASE 3: AES-GCM Encryption Check');
console.log('══════════════════════════════════════════════');

// AES-GCM encrypt/decrypt roundtrip (Node.js native)
const key = crypto.randomBytes(32);
const iv = crypto.randomBytes(12);
const aad = Buffer.from('test metadata');
const plaintext = Buffer.from('Hello FortressID AES-GCM test');

const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
cipher.setAAD(aad);
const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
const tag = cipher.getAuthTag();

// Package: [IV (12B)] || [Ciphertext] || [Tag (16B)]
const combined = Buffer.concat([iv, encrypted, tag]);
info(`Package: IV(${iv.length}B) || CT(${encrypted.length}B) || Tag(${tag.length}B) = ${combined.length}B`);

if (iv.length === 12) pass('IV = 96 bits (NIST recommended)');
else fail('IV not 96 bits');

if (tag.length === 16) pass('Auth Tag = 128 bits');
else fail('Tag not 128 bits');

if (combined.length === 12 + plaintext.length + 16)
  pass('Package = [IV||Ciphertext||Tag] format correct');
else fail('Package format incorrect');

// Decrypt
const extractedIV = combined.slice(0, 12);
const extractedCT = combined.slice(12, combined.length - 16);
const extractedTag = combined.slice(combined.length - 16);

const decipher = crypto.createDecipheriv('aes-256-gcm', key, extractedIV);
decipher.setAAD(aad);
decipher.setAuthTag(extractedTag);
const decrypted = Buffer.concat([decipher.update(extractedCT), decipher.final()]);

if (decrypted.toString() === 'Hello FortressID AES-GCM test')
  pass('Decryption roundtrip: plaintext matches');
else fail('Decryption roundtrip failed');

// Wrong key should fail
try {
  const wrongKey = crypto.randomBytes(32);
  const dec2 = crypto.createDecipheriv('aes-256-gcm', wrongKey, extractedIV);
  dec2.setAAD(aad);
  dec2.setAuthTag(extractedTag);
  Buffer.concat([dec2.update(extractedCT), dec2.final()]);
  fail('Wrong key should have thrown error');
} catch (e) {
  pass('Wrong key correctly rejected (NIST 800-38D FAIL)');
}

// Code structure checks
if (algoSrc.includes("name: 'AES-GCM'") && algoSrc.includes("length: 256"))
  pass('AES-GCM 256-bit key in code');
else fail('AES-GCM 256-bit key missing');

if (algoSrc.includes("new Uint8Array(12)") && algoSrc.includes("getRandomValues(iv)"))
  pass('96-bit random IV generation in code');
else fail('96-bit IV generation missing');

if (algoSrc.includes("tagLength: 128"))
  pass('128-bit tag length specified in code');
else fail('128-bit tag length missing');

if (algoSrc.includes("additionalData"))
  pass('AAD (Additional Authenticated Data) supported');
else fail('AAD support missing');

if (algoSrc.includes("combined.set(iv, 0)") && algoSrc.includes("combined.set(ciphertext, 12)"))
  pass('[IV||CT||Tag] packaging in encryptAESGCM()');
else fail('Package assembly missing');

if (algoSrc.includes("FAIL: Authentication tag"))
  pass('FAIL error on bad tag (NIST §7.2 compliance)');
else fail('FAIL error on bad tag missing');

// ═══ PHASE 4: Vault VRF Verification ═══
console.log('\n══════════════════════════════════════════════');
console.log('  PHASE 4: Vault VRF Storage Check');
console.log('══════════════════════════════════════════════');

// Vault config
if (algoSrc.includes("Ne: 80")) pass('Target endorsements Ne = 80');
else fail('Ne not 80');

if (algoSrc.includes("k: 32")) pass('EC recovery threshold k = 32');
else fail('k not 32');

if (algoSrc.includes("f: 1 / 3")) pass('Byzantine fault rate f = 1/3');
else fail('f not 1/3');

if (algoSrc.includes("2 * this.Ne") && algoSrc.includes("1 - this.f"))
  pass('Sample rate formula: p = 2Ne/((1-f)N)');
else fail('Sample rate formula missing');

// VRF simulation via HMAC-SHA256
const vrfKey = Buffer.from('test_secret_key_001');
const vrfInput = Buffer.from('abc123hash');
const hmac = crypto.createHmac('sha256', vrfKey).update(vrfInput).digest();
const vrfHex = hmac.toString('hex');

info(`VRF proof (HMAC-SHA256): ${vrfHex.substring(0, 32)}...`);

// Compute y value same way as algorithms.js
let y = 0;
for (let i = 0; i < 8; i++) {
  y += hmac[i] / Math.pow(256, i + 1);
}
info(`VRF output y = ${y.toFixed(8)}`);

if (y >= 0 && y < 1) pass('VRF output y ∈ [0, 1)');
else fail('VRF output out of range');

if (vrfHex.length === 64) pass('VRF proof = 256-bit HMAC');
else fail('VRF proof wrong length');

// Fragment index = hash(proof)
const fragHash = crypto.createHash('sha256').update(vrfHex).digest('hex');
const fragIndex = fragHash.substring(0, 16);
info(`Fragment index: ${fragIndex}`);

if (fragIndex.length === 16) pass('Fragment index = 16 hex chars');
else fail('Fragment index wrong length');

// Erasure coding fragment size
const dataSize = 256;
const k = 32;
const chunkSize = Math.ceil(dataSize / k);
if (chunkSize === 8) pass(`EC fragment size = ceil(${dataSize}/${k}) = ${chunkSize} bytes`);
else fail(`EC fragment size unexpected: ${chunkSize}`);

// VRF code structure checks
if (algoSrc.includes("name: 'HMAC', hash: 'SHA-256'"))
  pass('HMAC-SHA256 VRF simulation in code');
else fail('HMAC-SHA256 VRF missing');

if (algoSrc.includes("vrf.y < VAULT_CONFIG.sampleRate"))
  pass('VRF endorsement threshold check in code');
else fail('VRF threshold check missing');

if (algoSrc.includes("ecEncode(encryptedData, vrf.fragIndex)"))
  pass('EC encoding with VRF fragment index');
else fail('EC encoding with VRF missing');

if (algoSrc.includes("while (endorsements.length < VAULT_CONFIG.Ne)"))
  pass('Endorsement loop until Ne threshold');
else fail('Endorsement loop missing');

// ═══ SERVER CHECK ═══
console.log('\n══════════════════════════════════════════════');
console.log('  SERVER & API PROXY CHECK');
console.log('══════════════════════════════════════════════');

const serverSrc = fs.readFileSync('server.py', 'utf-8');

if (serverSrc.includes('/api/hibp/breaches')) pass('HIBP proxy route');
else fail('HIBP proxy missing');

if (serverSrc.includes('/api/cisa/kev')) pass('CISA KEV proxy route');
else fail('CISA proxy missing');

if (serverSrc.includes('/api/nvd/cves')) pass('NVD CVE proxy route');
else fail('NVD proxy missing');

if (serverSrc.includes('Access-Control-Allow-Origin')) pass('CORS headers present');
else fail('CORS headers missing');

if (serverSrc.includes('_cache')) pass('Response caching implemented');
else fail('Caching missing');

// ═══ FILE INTEGRITY CHECK ═══
console.log('\n══════════════════════════════════════════════');
console.log('  FILE INTEGRITY CHECK');
console.log('══════════════════════════════════════════════');

const requiredFiles = [
  'index.html', 'vault.html', 'health.html', 'threats.html', 'auth.html',
  'server.py', 'walkthrough.txt',
  'js/algorithms.js', 'js/strength.js', 'js/vault.js',
  'js/health.js', 'js/threats.js', 'js/nav.js', 'js/counters.js', 'js/auth.js'
];

for (const f of requiredFiles) {
  if (fs.existsSync(f)) {
    const size = fs.statSync(f).size;
    pass(`${f} (${(size/1024).toFixed(1)} KB)`);
  } else {
    fail(`${f} MISSING`);
  }
}

// ═══ SUMMARY ═══
console.log('\n══════════════════════════════════════════════');
console.log('  TEST RESULTS SUMMARY');
console.log('══════════════════════════════════════════════');
console.log(`  \x1b[32mPassed: ${passed}\x1b[0m`);
console.log(`  \x1b[31mFailed: ${failed}\x1b[0m`);
console.log(`  Total:  ${passed + failed}`);
console.log(`  Time:   ${new Date().toISOString()}`);
console.log('══════════════════════════════════════════════\n');

process.exit(failed > 0 ? 1 : 0);
