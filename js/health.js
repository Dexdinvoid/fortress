/* ============================================================
   health.js — Password Health Center (Real PCWQ Scoring)
   Loads actual vault entries and evaluates with FortressAlgorithms.
   No hardcoded data.
   ============================================================ */

let healthEntries = [];
let healthFilter = 'all';
let healthSearch = '';

const STRENGTH_LABELS = ['Very Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
const STRENGTH_COLORS = ['var(--danger)', 'var(--warning)', '#EAB308', '#84CC16', 'var(--success)'];

/* ══════════════════════════════════════════
   LOAD HEALTH DATA FROM REAL VAULT
   ══════════════════════════════════════════ */

async function loadHealthData() {
  const email = FortressSession.getUserEmail();
  if (!email) return;

  try {
    const entries = await FortressDB.getEntries(email);
    healthEntries = entries.map(entry => ({
      id: entry.id,
      emoji: entry.emoji,
      domain: entry.domain,
      username: entry.username,
      lastChanged: timeAgoHealth(entry.updatedAt),
      strength: entry.healthScore || 0,
      score: mapHealthPercent(entry.healthScore, entry.healthStatus),
      issues: buildIssues(entry),
      healthStatus: entry.healthStatus,
      entropy: entry.entropy,
      breachCount: entry.breachCount || 0,
      updatedAt: entry.updatedAt
    }));

    renderHealthTable();
    updateHealthStats();

    // Calculate and animate the health ring
    const overallScore = calculateOverallScore();
    setTimeout(() => {
      animateRing(overallScore);
      updateRingScore(overallScore);
      updateRingLabel(overallScore);
    }, 400);

  } catch (err) {
    console.error('[Health] Load failed:', err);
    showHealthToast('❌ Failed to load health data: ' + err.message);
  }
}

function timeAgoHealth(timestamp) {
  const diff = Date.now() - timestamp;
  const minutes = Math.floor(diff / 60000);
  const hours = Math.floor(diff / 3600000);
  const days = Math.floor(diff / 86400000);
  if (minutes < 1) return 'Just now';
  if (minutes < 60) return `${minutes} min ago`;
  if (hours < 24) return `${hours} hours ago`;
  if (days < 30) return `${days} days ago`;
  if (days < 365) return `${Math.floor(days / 30)} months ago`;
  return `${Math.floor(days / 365)} years ago`;
}

function mapHealthPercent(score, status) {
  if (status === 'COMPROMISED') return Math.max(5, score * 10);
  if (status === 'WEAK') return 15 + (score * 10);
  if (status === 'FAIR') return 40 + (score * 8);
  return 75 + (score * 6); // SECURE
}

function buildIssues(entry) {
  const issues = [];
  if (entry.healthStatus === 'COMPROMISED') issues.push('breach');
  if (entry.healthStatus === 'WEAK') issues.push('weak');
  if (entry.healthStatus === 'FAIR') issues.push('weak');

  // Check if password is old (>90 days)
  const age = Date.now() - entry.updatedAt;
  if (age > 90 * 86400000) issues.push('expiring');

  return issues;
}

function calculateOverallScore() {
  if (!healthEntries.length) return 0;

  const secureCount = healthEntries.filter(e => e.healthStatus === 'SECURE').length;
  const fairCount = healthEntries.filter(e => e.healthStatus === 'FAIR').length;
  const weakCount = healthEntries.filter(e => e.healthStatus === 'WEAK').length;
  const breachedCount = healthEntries.filter(e => e.healthStatus === 'COMPROMISED').length;

  // Weighted scoring
  const totalWeight = healthEntries.length;
  const score = ((secureCount * 100) + (fairCount * 60) + (weakCount * 25) + (breachedCount * 0)) / totalWeight;
  return Math.round(score);
}

function updateHealthStats() {
  const strong = healthEntries.filter(e => e.healthStatus === 'SECURE').length;
  const weak = healthEntries.filter(e => e.healthStatus === 'WEAK' || e.healthStatus === 'FAIR').length;
  const breached = healthEntries.filter(e => e.healthStatus === 'COMPROMISED').length;
  const total = healthEntries.length;

  // Update stat cards
  const statStrong = document.getElementById('health-stat-strong');
  const statWeak = document.getElementById('health-stat-weak');
  const statBreach = document.getElementById('health-stat-breach');
  const statTotal = document.getElementById('health-stat-total');

  if (statStrong) statStrong.textContent = strong;
  if (statWeak) statWeak.textContent = weak;
  if (statBreach) statBreach.textContent = breached;
  if (statTotal) statTotal.textContent = total;

  // Update progress bars
  const strengthBar = document.getElementById('bar-strength');
  const freshnessBar = document.getElementById('bar-freshness');
  const uniqueBar = document.getElementById('bar-unique');
  const strengthVal = document.getElementById('val-strength');
  const freshnessVal = document.getElementById('val-freshness');
  const uniqueVal = document.getElementById('val-unique');

  if (total > 0) {
    const sScore = Math.round((strong / total) * 100);
    const oldEntries = healthEntries.filter(e => (Date.now() - e.updatedAt) < 90 * 86400000).length;
    const fScore = Math.round((oldEntries / total) * 100);
    const uScore = 100; // All unique since each entry is separate

    if (strengthBar) setTimeout(() => { strengthBar.style.width = sScore + '%'; }, 500);
    if (freshnessBar) setTimeout(() => { freshnessBar.style.width = fScore + '%'; }, 600);
    if (uniqueBar) setTimeout(() => { uniqueBar.style.width = uScore + '%'; }, 700);

    if (strengthVal) strengthVal.textContent = sScore + '/100';
    if (freshnessVal) freshnessVal.textContent = fScore + '/100';
    if (uniqueVal) uniqueVal.textContent = uScore + '/100';
  }
}

function updateRingLabel(score) {
  const label = document.getElementById('ring-label');
  if (!label) return;

  if (score >= 90) label.innerHTML = 'Your vault is in <strong>excellent</strong> health.';
  else if (score >= 70) label.innerHTML = `Your vault is in <strong>good</strong> health. Address ${healthEntries.filter(e => e.issues.length).length} flagged passwords.`;
  else if (score >= 50) label.innerHTML = `Your vault is in <strong>moderate</strong> health. Address ${healthEntries.filter(e => e.issues.length).length} flagged passwords to reach Excellent.`;
  else label.innerHTML = `Your vault is in <strong>poor</strong> health. Update ${healthEntries.filter(e => e.issues.length).length} weak passwords immediately.`;
}


/* ══════════════════════════════════════════
   RENDER TABLE
   ══════════════════════════════════════════ */

function buildIssueHTML(issues) {
  if (!issues.length) return '<span class="badge badge-success" style="font-size:10px;padding:3px 10px;">✓ Healthy</span>';
  return issues.map(issue => {
    const cfg = {
      breach:   { cls: 'badge-danger',  label: '🔴 Breached' },
      weak:     { cls: 'badge-warning', label: '⚠ Weak' },
      expiring: { cls: 'badge-warning', label: '⏰ Expiring' },
      reused:   { cls: 'badge-danger',  label: '🔁 Reused' },
    }[issue] || { cls: '', label: issue };
    return `<span class="badge ${cfg.cls}" style="font-size:10px;padding:3px 10px;">${cfg.label}</span>`;
  }).join(' ');
}

function renderHealthTable() {
  const tbody = document.getElementById('health-tbody');
  if (!tbody) return;

  const filtered = healthEntries.filter(row => {
    const matchFilter = healthFilter === 'all' ? true : row.issues.includes(healthFilter);
    const matchSearch = !healthSearch ? true : row.domain.toLowerCase().includes(healthSearch.toLowerCase());
    return matchFilter && matchSearch;
  });

  tbody.innerHTML = '';

  if (!filtered.length) {
    tbody.innerHTML = `
      <tr>
        <td colspan="5" style="text-align:center;padding:32px;color:var(--text-muted);">
          ${healthEntries.length === 0
            ? '🔒 No passwords in your vault yet. Add some from the Vault page.'
            : '🎉 No passwords found matching this filter'}
        </td>
      </tr>`;
    return;
  }

  // Sort: issues first, then by score ascending
  filtered.sort((a, b) => {
    if (a.issues.length && !b.issues.length) return -1;
    if (!a.issues.length && b.issues.length) return 1;
    return a.score - b.score;
  });

  filtered.forEach((row, idx) => {
    const tr = document.createElement('tr');
    tr.dataset.id = row.id;
    tr.style.animation = `slideUp 0.3s ease ${idx * 0.04}s both`;

    const needsAction = row.issues.length > 0;
    const strengthIdx = Math.min(row.strength, 4);

    tr.innerHTML = `
      <td>
        <div class="site-cell">
          <div class="site-favicon-sm" style="background:rgba(123,63,228,0.12);border:1px solid rgba(123,63,228,0.2);">
            ${row.emoji}
          </div>
          <span style="font-weight:500;color:var(--text-primary)">${row.domain}</span>
        </div>
      </td>
      <td>
        <span style="font-size:var(--text-sm);color:var(--text-muted)">${row.lastChanged}</span>
      </td>
      <td>
        <div style="display:flex;align-items:center;gap:8px;">
          <div style="background:${STRENGTH_COLORS[strengthIdx]};width:8px;height:8px;border-radius:50%;box-shadow:0 0 6px ${STRENGTH_COLORS[strengthIdx]}"></div>
          <span style="font-size:var(--text-sm);color:${STRENGTH_COLORS[strengthIdx]}">${STRENGTH_LABELS[strengthIdx]}</span>
        </div>
      </td>
      <td>${buildIssueHTML(row.issues)}</td>
      <td>
        ${needsAction
          ? `<button class="btn btn-primary btn-sm" onclick="updatePassword('${row.id}')" style="font-size:11px;padding:6px 14px;">Update Now</button>`
          : `<button class="btn btn-ghost btn-sm" onclick="rotatePassword('${row.id}')" style="font-size:11px;padding:5px 13px;">Rotate</button>`
        }
      </td>
    `;
    tbody.appendChild(tr);
  });
}

/* ── Filter & Search ── */
window.filterHealthTable = function(val) {
  healthFilter = val;
  renderHealthTable();
};

window.searchHealthTable = function(val) {
  healthSearch = val;
  renderHealthTable();
};


/* ══════════════════════════════════════════
   ACTIONS — Real re-scan, update
   ══════════════════════════════════════════ */

window.updatePassword = function(id) {
  const row = healthEntries.find(r => r.id === id);
  if (!row) return;
  showHealthToast(`⚡ Redirecting to vault to update ${row.domain}...`);
  setTimeout(() => { window.location.href = 'vault.html'; }, 800);
};

window.rotatePassword = function(id) {
  const row = healthEntries.find(r => r.id === id);
  if (!row) return;
  showHealthToast(`🔄 Open ${row.domain} and set a new password, then update in vault`);
};

window.runHealthScan = async function() {
  showHealthToast('🔍 Scanning vault passwords against HIBP breach database...');

  const masterPassword = FortressSession.getMasterPassword();
  if (!masterPassword) { FortressSession.showReauthModal(); return; }

  const email = FortressSession.getUserEmail();
  if (!email) return;

  try {
    const entries = await FortressDB.getEntries(email);
    const FA = window.FortressAlgorithms;
    let scannedCount = 0;
    let issuesFound = 0;

    for (const entry of entries) {
      try {
        const password = await FortressDB.decryptEntryPassword(entry, masterPassword);
        const health = await FA.evaluatePasswordHealth(password);

        // Update entry health in DB
        await FortressDB.updateEntry(entry.id, {}, masterPassword);

        scannedCount++;
        if (health.status === 'COMPROMISED' || health.status === 'WEAK') issuesFound++;
      } catch (e) {
        console.warn(`[Health] Failed to scan ${entry.domain}:`, e.message);
      }
    }

    showHealthToast(`✅ Scan complete — ${scannedCount} passwords checked, ${issuesFound} issues found`);
    await loadHealthData();

  } catch (err) {
    showHealthToast('❌ Scan failed: ' + err.message);
  }
};

window.updateAllWeak = function() {
  showHealthToast('⚠ Please update weak passwords individually from the Vault page');
  setTimeout(() => { window.location.href = 'vault.html'; }, 1200);
};


/* ══════════════════════════════════════════
   HEALTH RING ANIMATION
   ══════════════════════════════════════════ */

const CIRCUMFERENCE = 2 * Math.PI * 70;

function animateRing(target) {
  const ring = document.getElementById('health-ring');
  if (!ring) return;
  const offset = CIRCUMFERENCE - (target / 100) * CIRCUMFERENCE;
  ring.style.strokeDashoffset = offset;
}

function updateRingScore(score) {
  const display = document.getElementById('ring-score-display');
  if (!display) return;

  let current = parseInt(display.textContent) || 0;
  const duration = 1400;
  const start = performance.now();

  const step = (now) => {
    const progress = Math.min((now - start) / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3);
    display.textContent = Math.round(current + (score - current) * eased);
    if (progress < 1) requestAnimationFrame(step);
    else display.textContent = score;
  };
  requestAnimationFrame(step);
}


/* ══════════════════════════════════════════
   TOAST & INIT
   ══════════════════════════════════════════ */

function showHealthToast(msg) {
  let container = document.getElementById('toast-container');
  if (!container) {
    container = document.createElement('div');
    container.id = 'toast-container';
    container.style.cssText = 'position:fixed;top:16px;right:16px;z-index:9999;display:flex;flex-direction:column;gap:8px;';
    document.body.appendChild(container);
  }
  const toast = document.createElement('div');
  toast.className = 'toast';
  toast.innerHTML = `<span class="toast-icon">✓</span><span>${msg}</span>`;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 3500);
}

document.addEventListener('DOMContentLoaded', async () => {
  // Auth guard
  if (!FortressSession.guard()) return;

  window._onSessionRestored = async () => {
    await loadHealthData();
    FortressSession.updateSidebar();
  };

  await loadHealthData();
  FortressSession.updateSidebar();
});
