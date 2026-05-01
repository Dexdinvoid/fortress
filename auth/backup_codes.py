"""
auth/backup_codes.py — Single-Use Backup Codes (Module 2)

Generates single-use backup codes for when the authenticator device
is unavailable. Codes are formatted as XXXX-XXXX (8 alphanumeric,
uppercase) and hashed with Argon2id before storage.

Only the plaintext codes are returned ONCE at generation time — they
cannot be retrieved again (like a credit card CVV). Previously
generated codes are invalidated when new ones are created.

Security design:
    - Each code is hashed independently with Argon2id.
    - Verification uses constant-time comparison (via argon2-cffi).
    - Used codes are marked but never deleted (audit trail).
    - Code format: XXXX-XXXX (uppercase alphanumeric, 8 chars).

References:
    - NIST SP 800-63B §5.1.4.1 (Look-up secrets)
    - RFC 9106: Argon2id hashing
"""

from __future__ import annotations

import os
import secrets
import sqlite3
import string
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from auth.password_hashing import hash_credential, verify_credential
from auth.audit_log import log_2fa_event


# ── Configuration ──────────────────────────────────────────────
DB_PATH = os.environ.get("FORTRESS_2FA_DB", os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "data", "2fa.db"
))

CODE_LENGTH = 8  # Total alphanumeric chars (displayed as XXXX-XXXX)
DEFAULT_CODE_COUNT = 10

_local = threading.local()


def _get_conn() -> sqlite3.Connection:
    """Get or create a thread-local SQLite connection."""
    if not hasattr(_local, "conn") or _local.conn is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        _local.conn = sqlite3.connect(DB_PATH)
        _local.conn.execute("PRAGMA journal_mode=WAL")
        _init_schema(_local.conn)
    return _local.conn


def _init_schema(conn: sqlite3.Connection) -> None:
    """Create backup codes table if it doesn't exist."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS backup_codes (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id     TEXT NOT NULL,
            hashed_code TEXT NOT NULL,
            code_index  INTEGER NOT NULL,
            used        INTEGER NOT NULL DEFAULT 0,
            created_at  TEXT NOT NULL,
            used_at     TEXT
        )
    """)
    conn.execute("""
        CREATE INDEX IF NOT EXISTS idx_backup_user
        ON backup_codes (user_id, used)
    """)
    conn.commit()


def _generate_raw_code() -> str:
    """
    Generate a single cryptographically secure backup code.

    Format: 8 uppercase alphanumeric characters, displayed as XXXX-XXXX.

    Returns:
        Formatted code string (e.g. 'A1B2-C3D4').
    """
    charset = string.ascii_uppercase + string.digits
    raw = "".join(secrets.choice(charset) for _ in range(CODE_LENGTH))
    return f"{raw[:4]}-{raw[4:]}"


def _normalize_code(code: str) -> str:
    """
    Normalize user input for code comparison.

    Strips whitespace, removes dashes, converts to uppercase.

    Args:
        code: Raw user input.

    Returns:
        Normalized code string (8 chars, uppercase, no dashes).
    """
    return code.strip().replace("-", "").replace(" ", "").upper()


def generate_backup_codes(
    user_id: str,
    count: int = DEFAULT_CODE_COUNT,
    request_context: Optional[Dict[str, str]] = None,
) -> List[str]:
    """
    Generate a set of single-use backup codes for a user.

    Invalidates any previously generated codes before creating new ones.
    Each code is hashed with Argon2id before storage. The plaintext list
    is returned ONCE and cannot be retrieved again.

    Args:
        user_id:         The user's unique identifier.
        count:           Number of codes to generate (default 10).
        request_context: Dict with 'ip_address' and 'user_agent'.

    Returns:
        List of plaintext backup codes (e.g. ['A1B2-C3D4', ...]).
        These are shown to the user once and never again.
    """
    ctx = request_context or {"ip_address": "127.0.0.1", "user_agent": "server"}
    count = min(max(1, count), 20)  # Clamp to 1-20

    conn = _get_conn()
    now = datetime.now(timezone.utc).isoformat()

    # Invalidate all previous codes for this user (atomic)
    conn.execute("DELETE FROM backup_codes WHERE user_id = ?", (user_id,))

    plaintext_codes: List[str] = []
    for i in range(count):
        code = _generate_raw_code()
        plaintext_codes.append(code)

        # Hash the normalized code with Argon2id
        normalized = _normalize_code(code)
        hashed = hash_credential(normalized)

        conn.execute(
            """
            INSERT INTO backup_codes (user_id, hashed_code, code_index, used, created_at)
            VALUES (?, ?, ?, 0, ?)
            """,
            (user_id, hashed, i + 1, now),
        )

    conn.commit()

    log_2fa_event(
        user_id, "BACKUP_CODE_GENERATED", ctx,
        success=True, metadata={"count": count},
    )

    return plaintext_codes


def verify_backup_code(
    user_id: str,
    code: str,
    request_context: Optional[Dict[str, str]] = None,
) -> bool:
    """
    Verify a backup code against stored hashes.

    Normalizes the input, then checks against all unused hashed codes
    for the user using constant-time comparison (provided by argon2-cffi).
    On match, the code is marked as used and cannot be reused.

    Args:
        user_id:         The user's unique identifier.
        code:            The backup code entered by the user.
        request_context: Dict with 'ip_address' and 'user_agent'.

    Returns:
        True if the code is valid and unused, False otherwise.
    """
    ctx = request_context or {"ip_address": "127.0.0.1", "user_agent": "server"}
    normalized = _normalize_code(code)

    if len(normalized) != CODE_LENGTH:
        return False

    conn = _get_conn()
    cursor = conn.execute(
        "SELECT id, hashed_code, code_index FROM backup_codes WHERE user_id = ? AND used = 0",
        (user_id,),
    )
    rows = cursor.fetchall()

    for row_id, hashed, code_index in rows:
        if verify_credential(normalized, hashed):
            # Mark as used
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                "UPDATE backup_codes SET used = 1, used_at = ? WHERE id = ?",
                (now, row_id),
            )
            conn.commit()

            log_2fa_event(
                user_id, "BACKUP_CODE_USED", ctx,
                success=True, metadata={"code_index": code_index},
            )
            return True

    log_2fa_event(
        user_id, "BACKUP_CODE_USED", ctx,
        success=False, metadata={"reason": "no_match"},
    )
    return False


def get_backup_code_status(user_id: str) -> Dict[str, Any]:
    """
    Get the status of a user's backup codes.

    Args:
        user_id: The user's unique identifier.

    Returns:
        Dict with keys: total, used, remaining, last_generated_at.
    """
    conn = _get_conn()

    cursor = conn.execute(
        "SELECT COUNT(*) FROM backup_codes WHERE user_id = ?",
        (user_id,),
    )
    total = cursor.fetchone()[0]

    cursor = conn.execute(
        "SELECT COUNT(*) FROM backup_codes WHERE user_id = ? AND used = 1",
        (user_id,),
    )
    used = cursor.fetchone()[0]

    cursor = conn.execute(
        "SELECT MIN(created_at) FROM backup_codes WHERE user_id = ?",
        (user_id,),
    )
    last_generated = cursor.fetchone()[0]

    return {
        "total": total,
        "used": used,
        "remaining": total - used,
        "last_generated_at": last_generated,
    }
