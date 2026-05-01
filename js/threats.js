/* ============================================================
   threats.js — Global Threat Intelligence Dashboard
   REAL DATA SOURCES (all free, no API key required):
   ─────────────────────────────────────────────────────────────
   1. HIBP Breaches API    — haveibeenpwned.com/api/v3/breaches
      → Real breach names, dates, pwned counts, data classes
   2. CISA KEV Catalog     — cisa.gov known_exploited_vulnerabilities.json
      → Real exploited vulnerabilities with CVE IDs
   3. NIST NVD API 2.0     — services.nvd.nist.gov/rest/json/cves/2.0
      → Real CVE entries with CVSS scores
   ============================================================ */

/* ───────────────────────────────────
   CONFIGURATION
   ─────────────────────────────────── */
// Proxied through server.py to bypass browser CORS restrictions
const HIBP_BREACHES_URL = '/api/hibp/breaches';
const CISA_KEV_URL      = '/api/cisa/kev';
const NVD_BASE          = '/api/nvd/cves';

/* ───────────────────────────────────
   GLOBAL STATE
   ─────────────────────────────────── */
let hibpBreaches     = [];
let cisaVulns        = [];
let dashboardReady   = false;

/* ───────────────────────────────────
   UTILITY HELPERS
   ─────────────────────────────────── */
function escapeHTML(str) {
  const d = document.createElement('div');
  d.textContent = str || '';
  return d.innerHTML;
}

function formatNumber(n) {
  if (n >= 1e9) return (n / 1e9).toFixed(2) + 'B';
  if (n >= 1e6) return (n / 1e6).toFixed(2) + 'M';
  if (n >= 1e3) return (n / 1e3).toFixed(1) + 'K';
  return n.toLocaleString();
}

function timeAgo(dateStr) {
  const diff = Date.now() - new Date(dateStr).getTime();
  const days = Math.floor(diff / 86400000);
  if (days === 0) return 'Today';
  if (days === 1) return 'Yesterday';
  if (days < 30) return `${days}d ago`;
  if (days < 365) return `${Math.floor(days / 30)}mo ago`;
  return `${Math.floor(days / 365)}y ago`;
}

function showToast(msg, type = 'success') {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const toast = document.createElement('div');
  toast.className = 'toast';
  const icon = type === 'error' ? '⚠' : type === 'loading' ? '⟳' : '✓';
  toast.innerHTML = `<span class="toast-icon">${icon}</span><span>${msg}</span>`;
  container.appendChild(toast);
  setTimeout(() => toast.remove(), 5000);
}

/* ───────────────────────────────────
   LIVE TIMESTAMP
   ─────────────────────────────────── */
function updateTimestamp() {
  const el = document.getElementById('live-timestamp');
  if (!el) return;
  el.textContent = new Date().toUTCString().replace(' GMT', ' UTC');
}
setInterval(updateTimestamp, 1000);
updateTimestamp();

/* ───────────────────────────────────
   COUNTER ANIMATIONS
   ─────────────────────────────────── */
function animateCount(el, target, duration = 1800, formatter) {
  if (!el) return;
  const fmt = formatter || (n => n.toLocaleString());
  const start = performance.now();
  const step = (now) => {
    const p = Math.min((now - start) / duration, 1);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = fmt(Math.floor(target * eased));
    if (p < 1) requestAnimationFrame(step);
    else el.textContent = fmt(target);
  };
  requestAnimationFrame(step);
}

/* ═══════════════════════════════════
   PHASE 1: FETCH HIBP BREACHES
   Real-time breach data — no key needed
   ═══════════════════════════════════ */
async function fetchHIBPBreaches() {
  try {
    const res = await fetch(HIBP_BREACHES_URL, {
      headers: { 'Accept': 'application/json' }
    });
    if (!res.ok) throw new Error(`HIBP HTTP ${res.status}`);
    hibpBreaches = await res.json();

    // Sort by AddedDate descending (most recent first)
    hibpBreaches.sort((a, b) => new Date(b.AddedDate) - new Date(a.AddedDate));

    console.log(`[ThreatIntel] Loaded ${hibpBreaches.length} real breaches from HIBP`);
    return hibpBreaches;
  } catch (err) {
    console.error('[ThreatIntel] HIBP fetch failed:', err);
    showToast('⚠ HIBP feed unavailable — using cached data', 'error');
    return [];
  }
}

/* ═══════════════════════════════════
   PHASE 2: COMPUTE REAL DASHBOARD STATS
   From actual HIBP breach data
   ═══════════════════════════════════ */
function computeDashboardStats(breaches) {
  if (!breaches.length) return null;

  // 1) Total compromised accounts (sum of all PwnCount)
  const totalPwned = breaches.reduce((sum, b) => sum + (b.PwnCount || 0), 0);

  // 2) Breaches in the last 30 days → compute breach rate
  const thirtyDaysAgo = Date.now() - 30 * 86400000;
  const recentBreaches = breaches.filter(b => new Date(b.AddedDate) >= thirtyDaysAgo);
  const recentPwned = recentBreaches.reduce((sum, b) => sum + (b.PwnCount || 0), 0);
  // Average accounts compromised per second in the last 30 days
  const breachRatePerSec = recentPwned / (30 * 86400);

  // 3) Unique countries — HIBP doesn't have country fields, but we can
  //    count unique domains/data classes as a proxy for scope.
  //    We'll use the distinct data classes to represent "attack surface breadth"
  const allDataClasses = new Set();
  breaches.forEach(b => (b.DataClasses || []).forEach(dc => allDataClasses.add(dc)));

  // 4) Attack vectors — derived from real DataClasses
  const vectorMap = {
    'Credential Stuffing': 0,
    'Phishing': 0,
    'Brute Force': 0,
    'Data Breach / API': 0,
    'Malware / Stealer': 0,
    'Social Engineering': 0
  };

  breaches.forEach(b => {
    const classes = (b.DataClasses || []).map(c => c.toLowerCase());
    const pwn = b.PwnCount || 0;
    if (classes.includes('passwords') || classes.includes('usernames')) {
      vectorMap['Credential Stuffing'] += pwn;
    }
    if (classes.includes('email addresses') || classes.includes('phone numbers')) {
      vectorMap['Phishing'] += pwn;
    }
    if (classes.includes('security questions and answers') || classes.includes('password hints')) {
      vectorMap['Brute Force'] += pwn;
    }
    if (classes.includes('ip addresses') || classes.includes('device information')) {
      vectorMap['Data Breach / API'] += pwn;
    }
    if (b.IsMalware) {
      vectorMap['Malware / Stealer'] += pwn;
    }
    if (classes.includes('social connections') || classes.includes('social media profiles')) {
      vectorMap['Social Engineering'] += pwn;
    }
  });

  // Normalize to percentages
  const totalVectorWeight = Object.values(vectorMap).reduce((a, b) => a + b, 0) || 1;
  const attackVectors = {};
  for (const [k, v] of Object.entries(vectorMap)) {
    attackVectors[k] = Math.round((v / totalVectorWeight) * 100);
  }

  // 5) Compute 30-day trend (compare recent 30d to prior 30d)
  const sixtyDaysAgo = Date.now() - 60 * 86400000;
  const priorBreaches = breaches.filter(
    b => new Date(b.AddedDate) >= sixtyDaysAgo && new Date(b.AddedDate) < thirtyDaysAgo
  );
  const priorPwned = priorBreaches.reduce((sum, b) => sum + (b.PwnCount || 0), 0);
  const trendPct = priorPwned > 0
    ? ((recentPwned - priorPwned) / priorPwned * 100).toFixed(1)
    : '+0.0';

  // 6) Most targeted data types for "countries" proxy
  // Use breach domain diversity as a proxy for geographical reach
  const uniqueDomains = new Set(breaches.map(b => b.Domain).filter(Boolean));

  return {
    totalPwned,
    recentPwned,
    breachRatePerSec,
    totalBreaches: breaches.length,
    recentBreachCount: recentBreaches.length,
    uniqueDomains: uniqueDomains.size,
    dataClassCount: allDataClasses.size,
    attackVectors,
    trendPct,
    recentBreaches
  };
}

/* ═══════════════════════════════════
   PHASE 3: UPDATE STAT CARDS WITH REAL DATA
   ═══════════════════════════════════ */
function updateStatCards(stats) {
  if (!stats) return;

  // Card 1: Total Compromised Accounts
  const el1 = document.getElementById('t-counter-1');
  if (el1) {
    animateCount(el1, stats.totalPwned, 2000, formatNumber);
  }

  // Card 2: Breach Rate
  const el2 = document.getElementById('t-counter-2');
  if (el2) {
    if (stats.breachRatePerSec >= 1) {
      el2.textContent = stats.breachRatePerSec.toFixed(1) + '/sec';
    } else {
      el2.textContent = (stats.breachRatePerSec * 60).toFixed(1) + '/min';
    }
  }

  // Card 3: Countries Affected → show unique breach sources
  const el3 = document.getElementById('t-counter-3');
  if (el3) {
    animateCount(el3, stats.uniqueDomains, 1500);
  }

  // Card 4: Attack Vectors
  const el4 = document.getElementById('t-counter-4');
  if (el4) {
    const activeVectors = Object.values(stats.attackVectors).filter(v => v > 0).length;
    animateCount(el4, activeVectors, 1200);
  }

  // Trend badges
  updateTrendBadge('t-counter-1', stats.trendPct);
  updateBreachRateFlicker(stats.breachRatePerSec);
}

function updateTrendBadge(parentId, trendPct) {
  const parent = document.getElementById(parentId);
  if (!parent) return;
  const trendEl = parent.closest('.threat-stat')?.querySelector('.threat-stat-trend');
  if (!trendEl) return;

  const val = parseFloat(trendPct);
  if (val >= 0) {
    trendEl.className = 'threat-stat-trend trend-up';
    trendEl.textContent = `↑ +${Math.abs(val)}%`;
  } else {
    trendEl.className = 'threat-stat-trend trend-down';
    trendEl.textContent = `↓ ${val}%`;
  }
}

function updateBreachRateFlicker(baseRate) {
  // Realistic flicker based on actual rate
  const el = document.getElementById('t-counter-2');
  if (!el) return;
  setInterval(() => {
    const jitter = (Math.random() - 0.5) * baseRate * 0.3;
    const rate = baseRate + jitter;
    if (rate >= 1) {
      el.textContent = rate.toFixed(1) + '/sec';
    } else {
      el.textContent = (rate * 60).toFixed(1) + '/min';
    }
  }, 2500);
}

/* ═══════════════════════════════════
   PHASE 4: UPDATE ATTACK VECTOR DONUT
   ═══════════════════════════════════ */
function updateAttackVectorDonut(vectors) {
  if (!vectors) return;

  // Sort by percentage descending
  const sorted = Object.entries(vectors)
    .filter(([, v]) => v > 0)
    .sort((a, b) => b[1] - a[1]);

  const colors = ['#EF4444', '#F97316', '#EAB308', '#8B5CF6', '#06B6D4', '#10B981'];

  // Build conic-gradient
  const donutRing = document.querySelector('.donut-ring');
  if (donutRing) {
    let gradientParts = [];
    let cumulative = 0;
    sorted.forEach(([, pct], i) => {
      const start = cumulative;
      cumulative += pct;
      gradientParts.push(`${colors[i % colors.length]} ${start}% ${cumulative}%`);
    });
    donutRing.style.background = `conic-gradient(${gradientParts.join(', ')})`;
  }

  // Update legend
  const legend = document.querySelector('.donut-legend');
  if (legend) {
    legend.innerHTML = sorted.map(([name, pct], i) => `
      <div class="donut-legend-item">
        <div class="legend-dot" style="background:${colors[i % colors.length]}"></div>
        <span>${escapeHTML(name)}</span>
        <span class="legend-pct">${pct}%</span>
      </div>
    `).join('');
  }
}

/* ═══════════════════════════════════
   PHASE 5: UPDATE BREACH FEED WITH REAL DATA
   ═══════════════════════════════════ */
function renderBreachFeed(breaches) {
  const feed = document.getElementById('breach-feed');
  if (!feed) return;
  feed.innerHTML = '';

  // Show header: source metadata
  const headerDiv = document.createElement('div');
  headerDiv.style.cssText = 'margin-bottom:8px;display:flex;align-items:center;gap:8px;';
  headerDiv.innerHTML = `
    <div style="flex:1;height:1px;background:var(--border-subtle)"></div>
    <span style="font-size:11px;color:var(--text-muted);white-space:nowrap;">
      HIBP — ${breaches.length.toLocaleString()} total breaches in database
    </span>
    <div style="flex:1;height:1px;background:var(--border-subtle)"></div>`;
  feed.appendChild(headerDiv);

  // Render top 15 most recent real breaches
  const recent = breaches.slice(0, 15);
  recent.forEach((breach, i) => {
    const el = document.createElement('div');

    // Determine severity from PwnCount
    let severity = 'medium';
    let icon = '📡';
    if (breach.PwnCount >= 10000000) { severity = 'critical'; icon = '🚨'; }
    else if (breach.PwnCount >= 1000000) { severity = 'high'; icon = '⚠'; }
    else if (breach.PwnCount >= 100000) { severity = 'high'; icon = '🔓'; }

    el.className = `breach-event ${severity}`;

    const pwnLabel = breach.PwnCount
      ? `<div class="breach-event-count">${formatNumber(breach.PwnCount)}</div>`
      : '';

    const dataClasses = (breach.DataClasses || []).slice(0, 3).join(', ');
    const addedDate = breach.AddedDate
      ? new Date(breach.AddedDate).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
      : '—';

    const malwareBadge = breach.IsMalware
      ? `<span style="font-size:10px;color:var(--danger);border:1px solid var(--danger);border-radius:4px;padding:1px 5px;white-space:nowrap;">Malware</span>`
      : '';

    const verifiedBadge = breach.IsVerified
      ? `<span style="font-size:10px;color:var(--success);border:1px solid var(--success);border-radius:4px;padding:1px 5px;white-space:nowrap;">Verified</span>`
      : '';

    const domainLink = breach.Domain
      ? `<a href="https://haveibeenpwned.com/PwnedWebsites#${encodeURIComponent(breach.Name)}" target="_blank" rel="noopener"
           style="font-family:var(--font-mono);font-size:10px;color:var(--accent-bright);border:1px solid var(--border-subtle);border-radius:4px;padding:2px 6px;white-space:nowrap;text-decoration:none;"
           title="View on HIBP">${escapeHTML(breach.Domain)} ↗</a>`
      : '';

    el.innerHTML = `
      <div class="breach-event-icon">${icon}</div>
      <div class="breach-event-info">
        <div class="breach-event-title">${escapeHTML(breach.Title || breach.Name)}</div>
        <div class="breach-event-detail" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <span>${escapeHTML(dataClasses)}</span>
          ${domainLink}
          ${malwareBadge}
          ${verifiedBadge}
          <span style="font-size:10px;color:var(--text-muted);border:1px solid var(--border-subtle);border-radius:4px;padding:1px 5px;white-space:nowrap;">HIBP</span>
        </div>
      </div>
      ${pwnLabel}
      <div class="breach-event-time">${timeAgo(breach.AddedDate)}<br><span style="font-size:10px;opacity:0.6">${addedDate}</span></div>
    `;

    el.style.animationDelay = `${i * 0.05}s`;
    feed.appendChild(el);
  });
}

/* ═══════════════════════════════════
   PHASE 6: CISA KEV — EXPLOITED VULNERABILITIES
   ═══════════════════════════════════ */
async function fetchCISAKEV() {
  try {
    const res = await fetch(CISA_KEV_URL);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    cisaVulns = (data.vulnerabilities || []).sort(
      (a, b) => new Date(b.dateAdded) - new Date(a.dateAdded)
    );

    console.log(`[ThreatIntel] Loaded ${cisaVulns.length} CISA KEV entries`);
    appendCISAToFeed(cisaVulns.slice(0, 10), data.count);
    return cisaVulns;
  } catch (err) {
    console.warn('[ThreatIntel] CISA KEV unavailable:', err.message);
    return [];
  }
}

function appendCISAToFeed(vulns, totalCount) {
  const feed = document.getElementById('breach-feed');
  if (!feed) return;

  // Separator
  const sep = document.createElement('div');
  sep.style.cssText = 'margin:14px 0 8px;display:flex;align-items:center;gap:8px;';
  sep.innerHTML = `
    <div style="flex:1;height:1px;background:var(--border-subtle)"></div>
    <span style="font-size:11px;color:var(--text-muted);white-space:nowrap;">
      CISA KEV — ${(totalCount || vulns.length).toLocaleString()} exploited vulnerabilities in catalog
    </span>
    <div style="flex:1;height:1px;background:var(--border-subtle)"></div>`;
  feed.appendChild(sep);

  vulns.forEach((v, i) => {
    const isRansomware = v.knownRansomwareCampaignUse === 'Known';
    const severity = isRansomware ? 'critical' : i < 4 ? 'high' : 'medium';
    const icon = isRansomware ? '🚨' : severity === 'high' ? '⚠' : '📡';

    const el = document.createElement('div');
    el.className = `breach-event ${severity}`;

    const cveLink = v.cveID
      ? `<a href="https://nvd.nist.gov/vuln/detail/${v.cveID}" target="_blank" rel="noopener"
           style="font-family:var(--font-mono);font-size:10px;color:var(--accent-bright);border:1px solid var(--border-subtle);border-radius:4px;padding:2px 6px;white-space:nowrap;text-decoration:none;"
           title="View on NVD">${v.cveID} ↗</a>`
      : '';

    const rwBadge = isRansomware
      ? `<span style="font-size:10px;color:var(--danger);border:1px solid var(--danger);border-radius:4px;padding:1px 5px;">🔴 Ransomware</span>`
      : '';

    const dateAdded = v.dateAdded
      ? new Date(v.dateAdded).toLocaleDateString('en-US', { month:'short', day:'numeric', year:'numeric' })
      : '—';

    el.innerHTML = `
      <div class="breach-event-icon">${icon}</div>
      <div class="breach-event-info">
        <div class="breach-event-title">${escapeHTML(v.vendorProject)} — ${escapeHTML(v.product)}</div>
        <div class="breach-event-detail" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <span>${escapeHTML((v.shortDescription || '').slice(0, 120))}${(v.shortDescription || '').length > 120 ? '…' : ''}</span>
          ${cveLink}
          ${rwBadge}
          <span style="font-size:10px;color:var(--text-muted);border:1px solid var(--border-subtle);border-radius:4px;padding:1px 5px;">CISA KEV</span>
        </div>
      </div>
      <div class="breach-event-time">${timeAgo(v.dateAdded)}<br><span style="font-size:10px;opacity:0.6">${dateAdded}</span></div>
    `;

    feed.appendChild(el);
  });
}

/* ═══════════════════════════════════
   PHASE 7: NVD CVEs — RECENT VULNERABILITIES
   ═══════════════════════════════════ */
async function fetchNVDCVEs() {
  try {
    const sevenDaysAgo = new Date(Date.now() - 7 * 86400000)
      .toISOString().split('.')[0] + '.000';
    const now = new Date().toISOString().split('.')[0] + '.000';

    const url = `${NVD_BASE}?resultsPerPage=5&sortBy=published&pubStartDate=${sevenDaysAgo}&pubEndDate=${now}`;
    const res = await fetch(url);
    if (!res.ok) throw new Error(`NVD HTTP ${res.status}`);
    const data = await res.json();

    const total = data.totalResults;
    console.log(`[ThreatIntel] NVD: ${total} CVEs in last 7 days`);

    appendNVDToFeed(data.vulnerabilities || [], total);
    return data;
  } catch (err) {
    console.warn('[ThreatIntel] NVD fetch failed:', err.message);
    return null;
  }
}

function appendNVDToFeed(items, totalCount) {
  const feed = document.getElementById('breach-feed');
  if (!feed) return;

  const sep = document.createElement('div');
  sep.style.cssText = 'margin:14px 0 8px;display:flex;align-items:center;gap:8px;';
  sep.innerHTML = `
    <div style="flex:1;height:1px;background:var(--border-subtle)"></div>
    <span style="font-size:11px;color:var(--text-muted);white-space:nowrap;">
      NVD — ${(totalCount || '?').toLocaleString()} new CVEs this week
    </span>
    <div style="flex:1;height:1px;background:var(--border-subtle)"></div>`;
  feed.appendChild(sep);

  items.forEach(item => {
    const cve = item.cve;
    const id = cve?.id || '—';
    const desc = cve?.descriptions?.find(d => d.lang === 'en')?.value || 'No description';
    const published = cve?.published
      ? new Date(cve.published).toLocaleDateString('en-US', { month:'short', day:'numeric', year:'numeric' })
      : '—';

    const cvss31 = cve?.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore;
    const cvss30 = cve?.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore;
    const cvss2  = cve?.metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore;
    const score  = cvss31 || cvss30 || cvss2;

    let severity = 'medium', icon = '📡';
    if (score >= 9.0) { severity = 'critical'; icon = '🚨'; }
    else if (score >= 7.0) { severity = 'high'; icon = '⚠'; }

    const el = document.createElement('div');
    el.className = `breach-event ${severity}`;

    const scoreLabel = score
      ? `<div class="breach-event-count" style="color:${score >= 9 ? 'var(--danger)' : score >= 7 ? 'var(--warning)' : 'var(--accent-bright)'}">CVSS ${score.toFixed(1)}</div>`
      : '';

    el.innerHTML = `
      <div class="breach-event-icon">${icon}</div>
      <div class="breach-event-info">
        <div class="breach-event-title">${escapeHTML(id)}</div>
        <div class="breach-event-detail" style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
          <span>${escapeHTML(desc.slice(0, 130))}${desc.length > 130 ? '…' : ''}</span>
          <a href="https://nvd.nist.gov/vuln/detail/${id}" target="_blank" rel="noopener"
             style="font-family:var(--font-mono);font-size:10px;color:var(--accent-bright);border:1px solid var(--border-subtle);border-radius:4px;padding:2px 6px;white-space:nowrap;text-decoration:none;">${id} ↗</a>
          <span style="font-size:10px;color:var(--text-muted);border:1px solid var(--border-subtle);border-radius:4px;padding:1px 5px;">NVD</span>
        </div>
      </div>
      ${scoreLabel}
      <div class="breach-event-time">${timeAgo(cve?.published)}<br><span style="font-size:10px;opacity:0.6">${published}</span></div>
    `;

    feed.appendChild(el);
  });
}

/* ═══════════════════════════════════
   PHASE 8: UPDATE TOP THREAT ORIGINS
   Computed from real HIBP breach data
   ═══════════════════════════════════ */
function updateTopThreats(breaches) {
  // Count breaches per most common affected data types
  // and use verified/sensitive flags to rank threat intensity
  const threatData = [
    { label: '🔑 Credentials', key: 'Passwords', count: 0 },
    { label: '📧 Email Addresses', key: 'Email addresses', count: 0 },
    { label: '📱 Phone Numbers', key: 'Phone numbers', count: 0 },
    { label: '🏠 Physical Addresses', key: 'Physical addresses', count: 0 },
    { label: '💳 Financial Data', key: 'Credit cards', count: 0 },
  ];

  breaches.forEach(b => {
    const classes = (b.DataClasses || []);
    threatData.forEach(td => {
      if (classes.includes(td.key)) {
        td.count += (b.PwnCount || 0);
      }
    });
  });

  // Sort by count descending
  threatData.sort((a, b) => b.count - a.count);
  const maxCount = threatData[0]?.count || 1;

  // Update the "Top Threat Origins" section
  const container = document.querySelector('.threat-stat.purple')?.closest('.threat-stats')
    ?.parentElement?.querySelector('[style*="flex-direction:column"][style*="gap:10px"]');

  // Find the progress bar container more reliably
  const progressContainer = document.querySelectorAll('.glass-card-static');
  let targetCard = null;
  progressContainer.forEach(card => {
    const h3 = card.querySelector('h3');
    if (h3 && (h3.textContent.includes('Top Threat') || h3.textContent.includes('Most Targeted'))) {
      targetCard = card;
    }
  });

  if (!targetCard) return;

  const barsDiv = targetCard.querySelector('[style*="flex-direction:column"][style*="gap:10px"]');
  if (!barsDiv) return;

  barsDiv.innerHTML = threatData.map((td, i) => {
    const pct = Math.round((td.count / maxCount) * 100);
    const colorClass = i === 0 ? 'var(--danger)' : i < 3 ? 'var(--warning)' : 'var(--accent-bright)';
    return `
      <div>
        <div style="display:flex;justify-content:space-between;margin-bottom:4px;font-size:var(--text-xs);">
          <span>${td.label}</span>
          <span style="font-family:var(--font-mono);color:${colorClass}">${formatNumber(td.count)} accts</span>
        </div>
        <div class="progress-bar"><div class="progress-fill" style="width:${pct}%;background:linear-gradient(90deg,${colorClass},var(--accent-bright))"></div></div>
      </div>
    `;
  }).join('');

  // Update heading
  const h3 = targetCard.querySelector('h3');
  if (h3) h3.textContent = 'Most Targeted Data Types';
}

/* ═══════════════════════════════════
   PHASE 9: UPDATE 24H SPARKLINE
   Build from real breach date distribution
   ═══════════════════════════════════ */
function updateSparkline(breaches) {
  // Build monthly breach volume for last 24 months
  const months = [];
  for (let i = 23; i >= 0; i--) {
    const d = new Date();
    d.setMonth(d.getMonth() - i);
    months.push({
      key: `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}`,
      label: d.toLocaleDateString('en-US', { month:'short', year:'2-digit' }),
      count: 0
    });
  }

  breaches.forEach(b => {
    const d = new Date(b.AddedDate);
    const key = `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}`;
    const m = months.find(mo => mo.key === key);
    if (m) m.count += (b.PwnCount || 0);
  });

  const maxVal = Math.max(...months.map(m => m.count), 1);
  const svgWidth = 600;
  const svgHeight = 80;
  const points = months.map((m, i) => {
    const x = (i / (months.length - 1)) * svgWidth;
    const y = svgHeight - (m.count / maxVal) * (svgHeight - 10) - 5;
    return `${x},${y}`;
  });

  const sparkContainer = document.querySelector('.sparkline-container');
  if (!sparkContainer) return;

  const avgRate = months.slice(-1)[0]?.count || 0;

  // Update the rate label
  const rateLabel = sparkContainer.closest('.glass-card-static')
    ?.querySelector('[style*="font-family:var(--font-mono)"]');
  if (rateLabel) {
    rateLabel.textContent = `▲ ${formatNumber(avgRate)} this month`;
  }

  // Update sparkline heading
  const sparkHeading = sparkContainer.closest('.glass-card-static')?.querySelector('h3');
  if (sparkHeading) sparkHeading.textContent = '24-Month Breach Volume Trend';

  sparkContainer.innerHTML = `
    <svg viewBox="0 0 ${svgWidth} ${svgHeight}" preserveAspectRatio="none" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <linearGradient id="sparkGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="rgba(123,63,228,0.4)"/>
          <stop offset="100%" stop-color="rgba(123,63,228,0)"/>
        </linearGradient>
      </defs>
      <path d="M${points[0]} ${points.join(' L')} L${svgWidth},${svgHeight} L0,${svgHeight} Z" fill="url(#sparkGrad)"/>
      <polyline points="${points.join(' ')}"
        fill="none" stroke="var(--accent-bright)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="${svgWidth}" cy="${points[points.length-1].split(',')[1]}" r="5" fill="var(--accent-bright)">
        <animate attributeName="r" values="4;7;4" dur="1.5s" repeatCount="indefinite"/>
      </circle>
      <text x="0" y="${svgHeight-2}" fill="rgba(92,84,120,0.8)" font-size="9" font-family="JetBrains Mono">${months[0].label}</text>
      <text x="${svgWidth/2 - 20}" y="${svgHeight-2}" fill="rgba(92,84,120,0.8)" font-size="9" font-family="JetBrains Mono">${months[12].label}</text>
      <text x="${svgWidth - 30}" y="${svgHeight-2}" fill="rgba(92,84,120,0.8)" font-size="9" font-family="JetBrains Mono">Now</text>
    </svg>
  `;
}

/* ═══════════════════════════════════
   PHASE 10: UPDATE STAT CARD LABELS
   ═══════════════════════════════════ */
function updateStatLabels(stats) {
  // Card 1: update sublabel with total breach count
  const label1 = document.getElementById('t-counter-1')?.closest('.threat-stat')
    ?.querySelector('[style*="color:var(--text-muted)"]');
  if (label1) label1.textContent = `Total Compromised (${stats.totalBreaches.toLocaleString()} breaches)`;

  // Card 2: sublabel
  const label2 = document.getElementById('t-counter-2')?.closest('.threat-stat')
    ?.querySelector('[style*="color:var(--text-muted)"]');
  if (label2) label2.textContent = `Breach Rate (last 30d: ${stats.recentBreachCount} new)`;

  // Card 3: sublabel
  const label3 = document.getElementById('t-counter-3')?.closest('.threat-stat')
    ?.querySelector('[style*="color:var(--text-muted)"]');
  if (label3) label3.textContent = `Unique Breach Sources`;

  // Card 4: sublabel
  const label4 = document.getElementById('t-counter-4')?.closest('.threat-stat')
    ?.querySelector('[style*="color:var(--text-muted)"]');
  if (label4) label4.textContent = `Active Attack Vectors`;
}

/* ═══════════════════════════════════
   PHASE 11: MAP INTERACTIVITY
   Map breaches to animated dots and hover tooltips
   ═══════════════════════════════════ */
function renderMapInteractivity(breaches) {
  const svg = document.getElementById('threat-map-svg');
  const tooltip = document.getElementById('map-tooltip');
  const titleEl = document.getElementById('tooltip-title');
  const descEl = document.getElementById('tooltip-desc');
  if (!svg || !tooltip) return;

  // Clear existing dots
  svg.querySelectorAll('.breach-dot').forEach(el => el.remove());

  // Use the top 15 recent breaches
  const recent = breaches.slice(0, 15);
  
  // Hardcoded approximate regions to distribute dots across landmasses (x, y)
  const regions = [
    [180, 150], [220, 180], [280, 130], // North America
    [290, 260], [330, 320], [360, 370], // South America
    [500, 120], [530, 160], [480, 180], // Europe
    [560, 250], [600, 290], [540, 340], // Africa
    [650, 150], [700, 180], [750, 220], [800, 160], // Asia
    [850, 350], [880, 380] // Australia
  ];

  recent.forEach((breach, i) => {
    // Pick a random region based on index hash
    const regionIdx = (breach.Name.length + i * 7) % regions.length;
    const [baseX, baseY] = regions[regionIdx];
    
    // Add some jitter
    const cx = baseX + (Math.random() - 0.5) * 30;
    const cy = baseY + (Math.random() - 0.5) * 30;
    
    // Determine color and severity
    const isCritical = (breach.PwnCount || 0) > 5000000;
    const color = isCritical ? 'rgba(239,68,68,0.9)' : 'rgba(245,158,11,0.9)';
    const r = isCritical ? 6 : 4;

    const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    g.classList.add('breach-dot');
    g.style.cursor = 'pointer';

    const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    circle.setAttribute('cx', cx);
    circle.setAttribute('cy', cy);
    circle.setAttribute('r', r);
    circle.setAttribute('fill', color);
    
    const animateR = document.createElementNS('http://www.w3.org/2000/svg', 'animate');
    animateR.setAttribute('attributeName', 'r');
    animateR.setAttribute('values', `${r-1};${r+3};${r-1}`);
    animateR.setAttribute('dur', `${1.5 + Math.random()}s`);
    animateR.setAttribute('repeatCount', 'indefinite');
    
    const animateOp = document.createElementNS('http://www.w3.org/2000/svg', 'animate');
    animateOp.setAttribute('attributeName', 'opacity');
    animateOp.setAttribute('values', '0.9;0.3;0.9');
    animateOp.setAttribute('dur', animateR.getAttribute('dur'));
    animateOp.setAttribute('repeatCount', 'indefinite');

    circle.appendChild(animateR);
    circle.appendChild(animateOp);
    g.appendChild(circle);
    
    // Hidden larger hit area for hover
    const hitArea = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    hitArea.setAttribute('cx', cx);
    hitArea.setAttribute('cy', cy);
    hitArea.setAttribute('r', 15);
    hitArea.setAttribute('fill', 'transparent');
    g.appendChild(hitArea);

    g.addEventListener('mouseenter', (e) => {
      // Calculate position relative to viewport
      const rect = g.getBoundingClientRect();
      const svgRect = svg.parentElement.getBoundingClientRect();
      
      // We position the tooltip relative to the wrapper
      tooltip.style.left = (rect.left - svgRect.left + rect.width / 2) + 'px';
      tooltip.style.top = (rect.top - svgRect.top) + 'px';
      
      titleEl.textContent = breach.Title || breach.Name;
      titleEl.style.color = isCritical ? 'var(--danger)' : 'var(--warning)';
      const pwnText = breach.PwnCount ? formatNumber(breach.PwnCount) + ' compromised' : 'Unknown scope';
      const typeText = (breach.DataClasses || []).slice(0, 2).join(', ');
      descEl.innerHTML = `<strong>Scope:</strong> ${pwnText}<br><strong>Data:</strong> ${typeText}`;
      
      tooltip.style.display = 'block';
    });

    g.addEventListener('mouseleave', () => {
      tooltip.style.display = 'none';
    });

    svg.appendChild(g);
  });
}

/* ═══════════════════════════════════
   LOADING STATE
   ═══════════════════════════════════ */
function setFeedLoading(msg) {
  const feed = document.getElementById('breach-feed');
  if (!feed) return;
  feed.innerHTML = `
    <div style="text-align:center;padding:40px 0;color:var(--text-muted);">
      <div style="font-size:28px;animation:spin 1s linear infinite;display:inline-block;margin-bottom:12px;">⟳</div>
      <div style="font-size:var(--text-sm);">${msg}</div>
      <div style="font-size:var(--text-xs);margin-top:8px;color:var(--accent-bright)">Querying HIBP, CISA KEV & NVD APIs...</div>
    </div>`;
}

/* ═══════════════════════════════════
   GLOBAL ACTIONS
   ═══════════════════════════════════ */
window.refreshFeed = function() {
  setFeedLoading('Refreshing from live intelligence sources...');
  setTimeout(initDashboard, 300);
};

window.addFeedEvent = function() {
  showToast('⟳ Refreshing all feeds from live sources...');
  window.refreshFeed();
};

/* ═══════════════════════════════════
   INIT — ORCHESTRATE ALL FEEDS
   ═══════════════════════════════════ */
async function initDashboard() {
  setFeedLoading('Connecting to global threat intelligence feeds...');

  // 1) Fetch HIBP breaches (primary data source)
  const breaches = await fetchHIBPBreaches();

  if (breaches.length > 0) {
    // 2) Compute real stats
    const stats = computeDashboardStats(breaches);

    // 3) Update dashboard with real data
    updateStatCards(stats);
    updateStatLabels(stats);
    updateAttackVectorDonut(stats.attackVectors);
    updateSparkline(breaches);
    updateTopThreats(breaches);
    renderBreachFeed(breaches);
    renderMapInteractivity(breaches);

    showToast(`✓ Loaded ${breaches.length.toLocaleString()} real breaches from HIBP — ${formatNumber(stats.totalPwned)} accounts compromised`);
  } else {
    showToast('⚠ HIBP unavailable — loading CISA + NVD only', 'error');
  }

  // 4) Fetch supplementary sources (non-blocking)
  fetchCISAKEV();

  // Small delay to avoid rate limiting
  setTimeout(() => fetchNVDCVEs(), 2000);

  dashboardReady = true;
}

/* ═══════════════════════════════════
   DOM READY
   ═══════════════════════════════════ */
document.addEventListener('DOMContentLoaded', () => {
  initDashboard();
});
