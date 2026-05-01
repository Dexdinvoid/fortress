"""
auth/audit_log.py — 2FA Audit Log System (Module 4)

Records every 2FA action with full security context for forensic review.
Uses SQLite as the backing store with atomic transactions. Every event
captures user_id, event_type, IP address, user agent, success status,
and optional JSON metadata.

Event Types:
    TOTP_SETUP, TOTP_VERIFY_SUCCESS, TOTP_VERIFY_FAIL, TOTP_DISABLED,
    BACKUP_CODE_USED, BACKUP_CODE_GENERATED, RECOVERY_INITIATED,
    RECOVERY_COMPLETED, RECOVERY_KEY_GENERATED

Security invariant: OTP codes, secrets, and recovery keys are NEVER
stored in the metadata field. Only non-sensitive identifiers (e.g.
backup code index) are permitted.

References:
    - NIST SP 800-63B §5.2.8 (Authentication event logging)
    - OWASP Logging Cheat Sheet
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional


# ── Constants ──────────────────────────────────────────────────
DB_PATH = os.environ.get("FORTRESS_AUDIT_DB", os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "data", "audit.db"
))

VALID_EVENT_TYPES = frozenset({
    "TOTP_SETUP",
    "TOTP_VERIFY_SUCCESS",
    "TOTP_VERIFY_FAIL",
    "TOTP_DISABLED",
    "BACKUP_CODE_USED",
    "BACKUP_CODE_GENERATED",
    "RECOVERY_INITIATED",
    "RECOVERY_COMPLETED",
    "RECOVERY_KEY_GENERATED",
})

# Thread-local DB connections for thread safety
_local = threading.local()


def _get_conn() -> sqlite3.Connection:
    """
    Get or create a thread-local SQLite connection.

    Returns:
        sqlite3.Connection bound to the current thread.
    """
    if not hasattr(_local, "conn") or _local.conn is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        _local.conn = sqlite3.connect(DB_PATH)
        _local.conn.execute("PRAGMA journal_mode=WAL")
        _local.conn.execute("PRAGMA foreign_keys=ON")
        _init_schema(_local.conn)
    return _local.conn


def _init_schema(conn: sqlite3.Connection) -> None:
    """
    Create the audit log table if it doesn't exist.

    Args:
        conn: Active SQLite connection.
    """
    conn.execute("""
        CREATE TABLE IF NOT EXISTS two_fa_audit_log (
            id          TEXT PRIMARY KEY,
            user_id     TEXT NOT NULL,
            event_type  TEXT NOT NULL,
            ip_address  TEXT NOT NULL DEFAULT '',
            user_agent  TEXT NOT NULL DEFAULT '',
            timestamp   TEXT NOT NULL,
            metadata    TEXT NOT NULL DEFAULT '{}',
            success     INTEGER NOT NULL DEFAULT 1
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_audit_user_ts
        ON two_fa_audit_log (user_id, timestamp DESC)
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_audit_event_type
        ON two_fa_audit_log (event_type, timestamp DESC)
    """)
    conn.commit()


def log_2fa_event(
    user_id: str,
    event_type: str,
    request_context: Dict[str, str],
    success: bool,
    metadata: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Insert a new audit log entry for a 2FA event.

    All 2FA actions MUST call this function — no exceptions.
    The function validates event_type against the allowed set and
    strips any keys named 'secret', 'otp', 'code', or 'key' from
    metadata to prevent accidental credential leakage.

    Args:
        user_id:         The user's unique identifier.
        event_type:      One of the VALID_EVENT_TYPES constants.
        request_context: Must include 'ip_address' and 'user_agent'.
        success:         Whether the 2FA action succeeded.
        metadata:        Optional extra context (e.g. backup code index).
                         NEVER include secrets, OTP codes, or keys.

    Returns:
        The UUID of the created audit log entry.

    Raises:
        ValueError: If event_type is not in the valid set.
    """
    if event_type not in VALID_EVENT_TYPES:
        raise ValueError(
            f"Invalid event_type '{event_type}'. "
            f"Must be one of: {', '.join(sorted(VALID_EVENT_TYPES))}"
        )

    # Sanitize metadata — strip any accidentally included secrets
    safe_metadata = {}
    if metadata:
        forbidden_keys = {"secret", "otp", "code", "key", "password", "token"}
        for k, v in metadata.items():
            if k.lower() not in forbidden_keys:
                safe_metadata[k] = v

    entry_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()

    conn = _get_conn()
    conn.execute(
        """
        INSERT INTO two_fa_audit_log
            (id, user_id, event_type, ip_address, user_agent, timestamp, metadata, success)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            entry_id,
            user_id,
            event_type,
            request_context.get("ip_address", ""),
            request_context.get("user_agent", ""),
            now,
            json.dumps(safe_metadata),
            1 if success else 0,
        ),
    )
    conn.commit()
    return entry_id


def get_audit_log(
    user_id: str,
    limit: int = 50,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    """
    Retrieve paginated audit log entries for a user.

    Results are ordered by timestamp descending (most recent first).

    Args:
        user_id: The user's unique identifier.
        limit:   Maximum entries to return (default 50, max 100).
        offset:  Number of entries to skip for pagination.

    Returns:
        List of audit log entry dicts with keys:
        event_type, ip_address, user_agent, timestamp, success, metadata.
    """
    limit = min(max(1, limit), 100)
    offset = max(0, offset)

    conn = _get_conn()
    cursor = conn.execute(
        """
        SELECT id, event_type, ip_address, user_agent, timestamp, metadata, success
        FROM two_fa_audit_log
        WHERE user_id = ?
        ORDER BY timestamp DESC
        LIMIT ? OFFSET ?
        """,
        (user_id, limit, offset),
    )

    results: List[Dict[str, Any]] = []
    for row in cursor.fetchall():
        results.append({
            "id": row[0],
            "event_type": row[1],
            "ip_address": row[2],
            "user_agent": row[3],
            "timestamp": row[4],
            "metadata": json.loads(row[5]) if row[5] else {},
            "success": bool(row[6]),
        })
    return results


def get_suspicious_events(user_id: str) -> List[Dict[str, Any]]:
    """
    Detect suspicious 2FA activity for a user.

    Returns TOTP_VERIFY_FAIL events if there are >= 3 failures
    within the last 10 minutes. These should trigger a UI warning.

    Args:
        user_id: The user's unique identifier.

    Returns:
        List of suspicious event dicts, empty if none detected.
    """
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()

    conn = _get_conn()
    cursor = conn.execute(
        """
        SELECT id, event_type, ip_address, user_agent, timestamp, metadata, success
        FROM two_fa_audit_log
        WHERE user_id = ?
          AND event_type = 'TOTP_VERIFY_FAIL'
          AND timestamp >= ?
        ORDER BY timestamp DESC
        """,
        (user_id, cutoff),
    )

    rows = cursor.fetchall()
    if len(rows) < 3:
        return []

    return [
        {
            "id": row[0],
            "event_type": row[1],
            "ip_address": row[2],
            "user_agent": row[3],
            "timestamp": row[4],
            "metadata": json.loads(row[5]) if row[5] else {},
            "success": bool(row[6]),
        }
        for row in rows
    ]


def get_audit_count(user_id: str) -> int:
    """
    Get the total number of audit log entries for a user.

    Args:
        user_id: The user's unique identifier.

    Returns:
        Total count of audit entries.
    """
    conn = _get_conn()
    cursor = conn.execute(
        "SELECT COUNT(*) FROM two_fa_audit_log WHERE user_id = ?",
        (user_id,),
    )
    return cursor.fetchone()[0]
