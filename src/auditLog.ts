/**
 * src/auditLog.ts — 2FA Audit Log Frontend (Module 4)
 *
 * Renders a paginated security audit table with color-coded rows,
 * relative timestamps, and suspicious activity warnings.
 */

/** Audit log entry */
interface AuditEntry {
  id: string;
  event_type: string;
  ip_address: string;
  user_agent: string;
  timestamp: string;
  success: boolean;
  metadata: Record<string, unknown>;
}

/** Human-readable event labels */
const EVENT_LABELS: Record<string, string> = {
  TOTP_SETUP: '🔐 TOTP Setup',
  TOTP_VERIFY_SUCCESS: '✓ TOTP Verified',
  TOTP_VERIFY_FAIL: '✕ TOTP Failed',
  TOTP_DISABLED: '🔓 TOTP Disabled',
  BACKUP_CODE_USED: '🔑 Backup Code Used',
  BACKUP_CODE_GENERATED: '🔄 Backup Codes Generated',
  RECOVERY_INITIATED: '📧 Recovery Initiated',
  RECOVERY_COMPLETED: '♻ Recovery Completed',
  RECOVERY_KEY_GENERATED: '🗝 Recovery Key Generated',
};

/** Current pagination state */
let _auditPage = 0;
const AUDIT_PAGE_SIZE = 20;

/**
 * Load and render the audit log table.
 *
 * GET /api/2fa/audit?limit=20&offset=page*20
 * Renders a table with color-coded rows (green=success, red=failure).
 * Adds pagination controls and suspicious activity warnings.
 *
 * @param page - Zero-indexed page number.
 * @returns Resolves when the table is rendered.
 */
async function loadAuditLog(page: number = 0): Promise<void> {
  _auditPage = page;
  const tableBody = document.getElementById('audit-table-body');
  const paginationEl = document.getElementById('audit-pagination');
  const warningEl = document.getElementById('audit-suspicious-warning');

  if (!tableBody) return;

  tableBody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--text-muted);">Loading audit log...</td></tr>';

  try {
    // Fetch audit log and suspicious events in parallel
    const [logRes, suspiciousRes] = await Promise.all([
      fetch(`/api/2fa/audit?limit=${AUDIT_PAGE_SIZE}&offset=${page * AUDIT_PAGE_SIZE}`),
      fetch('/api/2fa/audit/suspicious'),
    ]);

    const logJson = await logRes.json();
    const suspiciousJson = await suspiciousRes.json();

    const entries: AuditEntry[] = logJson.data?.entries || [];
    const totalCount: number = logJson.data?.total || 0;
    const suspicious: AuditEntry[] = suspiciousJson.data || [];

    // Show suspicious warning
    if (warningEl) {
      if (suspicious.length > 0) {
        warningEl.style.display = 'flex';
        warningEl.innerHTML = `
          <span style="font-size:18px;">⚠</span>
          <div>
            <strong>Suspicious Login Attempts Detected</strong>
            <div style="font-size:var(--text-xs);color:var(--text-muted);margin-top:2px;">
              ${suspicious.length} failed attempts in the last 10 minutes from
              ${[...new Set(suspicious.map(s => s.ip_address))].join(', ')}
            </div>
          </div>`;
      } else {
        warningEl.style.display = 'none';
      }
    }

    // Render table rows
    if (entries.length === 0) {
      tableBody.innerHTML = '<tr><td colspan="5" style="text-align:center;padding:24px;color:var(--text-muted);">No audit events recorded</td></tr>';
    } else {
      tableBody.innerHTML = entries.map((entry: AuditEntry) => {
        const label = EVENT_LABELS[entry.event_type] || entry.event_type;
        const statusClass = entry.success ? 'audit-success' : 'audit-failure';
        const statusIcon = entry.success ? '✓' : '✕';
        const timeAgo = formatTimeAgo(entry.timestamp);
        const device = parseUserAgent(entry.user_agent);

        return `
          <tr class="${statusClass}">
            <td class="audit-event">${label}</td>
            <td class="audit-status">${statusIcon}</td>
            <td class="audit-ip">${entry.ip_address || '—'}</td>
            <td class="audit-device">${device}</td>
            <td class="audit-time" title="${new Date(entry.timestamp).toLocaleString()}">${timeAgo}</td>
          </tr>`;
      }).join('');
    }

    // Render pagination
    if (paginationEl) {
      const totalPages = Math.ceil(totalCount / AUDIT_PAGE_SIZE);
      paginationEl.innerHTML = `
        <button class="btn btn-ghost btn-sm" ${page <= 0 ? 'disabled' : ''} onclick="loadAuditLog(${page - 1})">← Previous</button>
        <span style="font-size:var(--text-xs);color:var(--text-muted);">Page ${page + 1} of ${Math.max(1, totalPages)}</span>
        <button class="btn btn-ghost btn-sm" ${page >= totalPages - 1 ? 'disabled' : ''} onclick="loadAuditLog(${page + 1})">Next →</button>`;
    }
  } catch {
    tableBody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--danger);">Failed to load audit log</td></tr>';
  }
}

/**
 * Format a timestamp as a relative time string.
 *
 * @param isoString - ISO 8601 timestamp.
 * @returns Human-readable relative time (e.g. "2 hours ago").
 */
function formatTimeAgo(isoString: string): string {
  const diff = Date.now() - new Date(isoString).getTime();
  const seconds = Math.floor(diff / 1000);
  const minutes = Math.floor(seconds / 60);
  const hours = Math.floor(minutes / 60);
  const days = Math.floor(hours / 24);

  if (seconds < 60) return 'Just now';
  if (minutes < 60) return `${minutes}m ago`;
  if (hours < 24) return `${hours}h ago`;
  if (days < 30) return `${days}d ago`;
  return new Date(isoString).toLocaleDateString();
}

/**
 * Extract a short device name from a User-Agent string.
 *
 * @param ua - Raw User-Agent header value.
 * @returns Short device descriptor.
 */
function parseUserAgent(ua: string): string {
  if (!ua) return '—';
  if (ua.includes('Chrome')) return 'Chrome';
  if (ua.includes('Firefox')) return 'Firefox';
  if (ua.includes('Safari')) return 'Safari';
  if (ua.includes('Edge')) return 'Edge';
  if (ua.includes('server')) return 'Server';
  return ua.substring(0, 20) + '...';
}
