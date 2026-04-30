/**
 * src/main.ts — Frontend Demo Logic
 *
 * Wires together the entropy scoring (Phase 2) and file encryption
 * (Phase 3) modules into the index_demo.html UI. Provides:
 *   - Live password strength meter with color-coded zxcvbn scoring
 *   - File picker with client-side AES-GCM encryption
 *   - Display of entropy score, breach check result, encryption status
 */

import { getEntropyScore, scoreToBits, EntropyResult } from "./entropy";
import { encryptFile, deriveKey } from "./fileCrypto";

// ──────────────────────────────────────────────────────
// DOM Element References
// ──────────────────────────────────────────────────────

const passwordInput = document.getElementById("password-input") as HTMLInputElement;
const strengthMeter = document.getElementById("strength-meter") as HTMLDivElement;
const strengthLabel = document.getElementById("strength-label") as HTMLSpanElement;
const strengthScore = document.getElementById("strength-score") as HTMLSpanElement;
const entropyBits = document.getElementById("entropy-bits") as HTMLSpanElement;
const crackTime = document.getElementById("crack-time") as HTMLSpanElement;
const feedbackList = document.getElementById("feedback-list") as HTMLUListElement;
const breachStatus = document.getElementById("breach-status") as HTMLSpanElement;
const breachBtn = document.getElementById("breach-check-btn") as HTMLButtonElement;

const fileInput = document.getElementById("file-input") as HTMLInputElement;
const encryptBtn = document.getElementById("encrypt-btn") as HTMLButtonElement;
const encryptionStatus = document.getElementById("encryption-status") as HTMLDivElement;

// ──────────────────────────────────────────────────────
// Strength Meter Colors
// ──────────────────────────────────────────────────────

const SCORE_COLORS: Record<number, string> = {
  0: "#ff4444", // Red — trivial
  1: "#ff8800", // Orange — very weak
  2: "#ffcc00", // Yellow — weak
  3: "#44bb44", // Green — fair
  4: "#00cc88", // Teal — strong
};

const SCORE_LABELS: Record<number, string> = {
  0: "Trivial",
  1: "Very Weak",
  2: "Weak",
  3: "Fair",
  4: "Strong",
};

// ──────────────────────────────────────────────────────
// Password Strength Evaluation
// ──────────────────────────────────────────────────────

function updateStrengthMeter(): void {
  const password = passwordInput.value;

  if (!password) {
    strengthMeter.style.width = "0%";
    strengthLabel.textContent = "—";
    strengthScore.textContent = "—";
    entropyBits.textContent = "—";
    crackTime.textContent = "—";
    feedbackList.innerHTML = "";
    return;
  }

  const result: EntropyResult = getEntropyScore(password);

  // Update meter bar
  const widthPercent = ((result.score + 1) / 5) * 100;
  strengthMeter.style.width = `${widthPercent}%`;
  strengthMeter.style.backgroundColor = SCORE_COLORS[result.score] ?? "#666";

  // Update labels
  strengthLabel.textContent = SCORE_LABELS[result.score] ?? "Unknown";
  strengthScore.textContent = `${result.score}/4`;
  entropyBits.textContent = `~${scoreToBits(result.score)} bits`;
  crackTime.textContent = result.crack_time_display;

  // Update feedback
  feedbackList.innerHTML = "";
  if (result.feedback.warning) {
    const li = document.createElement("li");
    li.textContent = `⚠️ ${result.feedback.warning}`;
    li.style.color = "#ff8800";
    feedbackList.appendChild(li);
  }
  for (const suggestion of result.feedback.suggestions) {
    const li = document.createElement("li");
    li.textContent = `💡 ${suggestion}`;
    feedbackList.appendChild(li);
  }
}

// ──────────────────────────────────────────────────────
// Breach Check (calls backend /api/breach-check)
// ──────────────────────────────────────────────────────

async function checkBreach(): Promise<void> {
  const password = passwordInput.value;
  if (!password) {
    breachStatus.textContent = "Enter a password first";
    return;
  }

  breachBtn.disabled = true;
  breachStatus.textContent = "Checking...";
  breachStatus.style.color = "#aaa";

  try {
    // SHA-1 hash the password client-side (k-Anonymity: full hash never sent)
    const encoder = new TextEncoder();
    const hashBuffer = await crypto.subtle.digest("SHA-1", encoder.encode(password));
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    const hashHex = hashArray.map((b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();

    const prefix = hashHex.substring(0, 5);
    const suffix = hashHex.substring(5);

    // Query HIBP via local proxy (or direct)
    const response = await fetch(`/api/hibp/range/${prefix}`, {
      headers: { "Add-Padding": "true" },
    });

    if (!response.ok) {
      breachStatus.textContent = "API unavailable";
      breachStatus.style.color = "#888";
      return;
    }

    const text = await response.text();
    let found = false;
    let count = 0;

    for (const line of text.split("\r\n")) {
      const [hashSuffix, countStr] = line.split(":");
      if (hashSuffix === suffix) {
        count = parseInt(countStr, 10);
        found = count > 0;
        break;
      }
    }

    if (found) {
      breachStatus.textContent = `⛔ COMPROMISED — found ${count.toLocaleString()} times`;
      breachStatus.style.color = "#ff4444";
    } else {
      breachStatus.textContent = "✅ Not found in breach databases";
      breachStatus.style.color = "#00cc88";
    }
  } catch (err) {
    breachStatus.textContent = "Check failed — API unreachable";
    breachStatus.style.color = "#888";
  } finally {
    breachBtn.disabled = false;
  }
}

// ──────────────────────────────────────────────────────
// File Encryption
// ──────────────────────────────────────────────────────

async function handleEncrypt(): Promise<void> {
  const password = passwordInput.value;
  const file = fileInput.files?.[0];

  if (!password) {
    encryptionStatus.textContent = "⚠️ Enter a master password first.";
    encryptionStatus.style.color = "#ff8800";
    return;
  }

  if (!file) {
    encryptionStatus.textContent = "⚠️ Select a file to encrypt.";
    encryptionStatus.style.color = "#ff8800";
    return;
  }

  encryptBtn.disabled = true;
  encryptionStatus.textContent = "🔐 Encrypting...";
  encryptionStatus.style.color = "#aaa";

  try {
    // Read file
    const fileBuffer = await file.arrayBuffer();
    const fileBytes = new Uint8Array(fileBuffer);

    // Derive key from password
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveKey(password, salt);

    // Create AAD with file metadata
    const encoder = new TextEncoder();
    const aad = encoder.encode(
      JSON.stringify({
        filename: file.name,
        size: file.size,
        type: file.type,
        timestamp: Date.now(),
      })
    );

    // Encrypt
    const encrypted = await encryptFile(fileBytes, key, aad);

    // Display result
    const ivHex = Array.from(encrypted.slice(0, 12))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");

    encryptionStatus.innerHTML = `
      <div style="color: #00cc88;">✅ Encrypted successfully!</div>
      <div style="margin-top: 8px; font-size: 0.85em; color: #aaa;">
        <div>📄 File: ${file.name} (${file.size.toLocaleString()} bytes)</div>
        <div>🔒 Encrypted size: ${encrypted.length.toLocaleString()} bytes</div>
        <div>🔑 IV: <code>${ivHex}</code></div>
        <div>🧂 Salt: <code>${Array.from(salt).map((b) => b.toString(16).padStart(2, "0")).join("")}</code></div>
      </div>
    `;
  } catch (err: any) {
    encryptionStatus.textContent = `❌ Encryption failed: ${err.message}`;
    encryptionStatus.style.color = "#ff4444";
  } finally {
    encryptBtn.disabled = false;
  }
}

// ──────────────────────────────────────────────────────
// Event Listeners
// ──────────────────────────────────────────────────────

passwordInput.addEventListener("input", updateStrengthMeter);
breachBtn.addEventListener("click", checkBreach);
encryptBtn.addEventListener("click", handleEncrypt);
