"""
auth/recovery.py — Account Recovery System (Module 3)

Provides account recovery for users who lose both their authenticator
device and backup codes. Implements a two-factor recovery flow:
    1. Recovery Key: A 256-bit key shown once at setup, hashed with
       Argon2id, used to prove identity during recovery.
    2. Email Token: A time-limited (15-min) signed token sent via email
       using itsdangerous.TimestampSigner.

On successful recovery:
    - TOTP is disabled and must be re-enrolled.
    - All backup codes are invalidated.
    - Password is reset to the user's new password.
    - Full recovery event is logged to the audit trail.

Key format: 8 groups of 4 hex characters (e.g. A1B2-C3D4-E5F6-...).

References:
    - NIST SP 800-63B §6.1.2.3 (Account recovery)
    - itsdangerous: Signed token generation
"""

from __future__ import annotations

import os
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from itsdangerous import TimestampSigner, BadSignature, SignatureExpired

from auth.password_hashing import hash_credential, verify_credential
from auth.audit_log import log_2fa_event


# ── Configuration ──────────────────────────────────────────────
DB_PATH = os.environ.get("FORTRESS_2FA_DB", os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "data", "2fa.db"
))

RECOVERY_TOKEN_MAX_AGE = 15 * 60  # 15 minutes in seconds
SIGNER_SECRET = os.environ.get(
    "FORTRESS_SIGNER_SECRET",
    "fortress-dev-signer-key-change-in-production"
)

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
    """Create recovery tables if they don't exist."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS recovery_keys (
            user_id     TEXT PRIMARY KEY,
            hashed_key  TEXT NOT NULL,
            created_at  TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS user_credentials (
            user_id     TEXT PRIMARY KEY,
            email       TEXT NOT NULL UNIQUE,
            hashed_pw   TEXT NOT NULL,
            updated_at  TEXT NOT NULL
        )
    """)
    conn.commit()


def _normalize_recovery_key(key: str) -> str:
    """
    Normalize user input for recovery key comparison.

    Strips dashes, whitespace, and converts to uppercase.

    Args:
        key: Raw user input.

    Returns:
        Normalized hex string (64 chars).
    """
    return key.strip().replace("-", "").replace(" ", "").upper()


def _format_recovery_key(hex_str: str) -> str:
    """
    Format a hex string into 8 groups of 4 characters.

    Args:
        hex_str: 64-character hex string.

    Returns:
        Formatted string (e.g. 'A1B2-C3D4-E5F6-...')
    """
    groups = [hex_str[i:i + 4] for i in range(0, len(hex_str), 4)]
    return "-".join(groups[:8])


def generate_recovery_key(
    user_id: str,
    request_context: Optional[Dict[str, str]] = None,
) -> str:
    """
    Generate a 256-bit recovery key for a user.

    The key is 32 random bytes encoded as 8 groups of 4 hex chars.
    It is hashed with Argon2id before storage. The plaintext is
    returned ONCE and cannot be retrieved again.

    Args:
        user_id:         The user's unique identifier.
        request_context: Dict with 'ip_address' and 'user_agent'.

    Returns:
        Formatted recovery key (e.g. 'A1B2-C3D4-E5F6-G7H8-...').
    """
    ctx = request_context or {"ip_address": "127.0.0.1", "user_agent": "server"}

    # Generate 32 random bytes → 64 hex chars
    raw_bytes = secrets.token_bytes(32)
    hex_key = raw_bytes.hex().upper()
    formatted = _format_recovery_key(hex_key)

    # Hash with Argon2id
    hashed = hash_credential(hex_key)

    now = datetime.now(timezone.utc).isoformat()

    conn = _get_conn()
    conn.execute(
        """
        INSERT INTO recovery_keys (user_id, hashed_key, created_at)
        VALUES (?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            hashed_key = excluded.hashed_key,
            created_at = excluded.created_at
        """,
        (user_id, hashed, now),
    )
    conn.commit()

    log_2fa_event(
        user_id, "RECOVERY_KEY_GENERATED", ctx,
        success=True,
    )

    return formatted


def verify_recovery_key(
    user_id: str,
    recovery_key: str,
    request_context: Optional[Dict[str, str]] = None,
) -> bool:
    """
    Verify a recovery key and reset 2FA on success.

    On successful verification:
        - TOTP is disabled (totp_enabled = False).
        - All backup codes are invalidated.
        - Recovery event is logged.
        - User must re-enroll 2FA.

    Args:
        user_id:         The user's unique identifier.
        recovery_key:    The plaintext recovery key.
        request_context: Dict with 'ip_address' and 'user_agent'.

    Returns:
        True if recovery key is valid, False otherwise.
    """
    ctx = request_context or {"ip_address": "127.0.0.1", "user_agent": "server"}

    normalized = _normalize_recovery_key(recovery_key)

    conn = _get_conn()
    cursor = conn.execute(
        "SELECT hashed_key FROM recovery_keys WHERE user_id = ?",
        (user_id,),
    )
    row = cursor.fetchone()
    if not row:
        return False

    if not verify_credential(normalized, row[0]):
        return False

    # Recovery successful — disable TOTP and invalidate backup codes
    conn.execute(
        "UPDATE totp_secrets SET totp_enabled = 0 WHERE user_id = ?",
        (user_id,),
    )
    conn.execute(
        "DELETE FROM totp_secrets WHERE user_id = ?",
        (user_id,),
    )
    conn.execute(
        "DELETE FROM backup_codes WHERE user_id = ?",
        (user_id,),
    )
    conn.execute(
        "DELETE FROM recovery_keys WHERE user_id = ?",
        (user_id,),
    )
    conn.commit()

    log_2fa_event(
        user_id, "RECOVERY_COMPLETED", ctx,
        success=True, metadata={"action": "2fa_reset"},
    )

    return True


def initiate_recovery(
    user_email: str,
    request_context: Optional[Dict[str, str]] = None,
) -> Optional[str]:
    """
    Initiate account recovery by generating a time-limited token.

    Validates the email exists, generates a signed token with a
    15-minute expiry using itsdangerous.TimestampSigner.

    In production, the token should be sent via email only.
    For local dev/testing, the token is returned directly.

    Args:
        user_email:      The user's email address.
        request_context: Dict with 'ip_address' and 'user_agent'.

    Returns:
        The signed recovery token string, or None if email not found.
    """
    ctx = request_context or {"ip_address": "127.0.0.1", "user_agent": "server"}

    conn = _get_conn()
    cursor = conn.execute(
        "SELECT user_id FROM user_credentials WHERE email = ?",
        (user_email.lower().strip(),),
    )
    row = cursor.fetchone()
    if not row:
        return None

    user_id = row[0]

    signer = TimestampSigner(SIGNER_SECRET)
    token: str = signer.sign(user_id).decode("utf-8")

    log_2fa_event(
        user_id, "RECOVERY_INITIATED", ctx,
        success=True, metadata={"email": user_email},
    )

    # In production: send token via email (smtplib)
    # For dev: return directly
    return token


def complete_recovery(
    token: str,
    recovery_key: str,
    new_password: str,
    request_context: Optional[Dict[str, str]] = None,
) -> bool:
    """
    Complete account recovery: validate token, verify key, reset password.

    Steps:
        1. Validate the token signature and 15-minute expiry.
        2. Extract user_id from the token.
        3. Call verify_recovery_key() to validate and reset 2FA.
        4. Hash the new password with Argon2id and update the DB.

    Args:
        token:           The signed recovery token from initiate_recovery().
        recovery_key:    The user's plaintext recovery key.
        new_password:    The new password to set.
        request_context: Dict with 'ip_address' and 'user_agent'.

    Returns:
        True if recovery completed successfully, False otherwise.
    """
    ctx = request_context or {"ip_address": "127.0.0.1", "user_agent": "server"}

    # Validate token
    signer = TimestampSigner(SIGNER_SECRET)
    try:
        user_id = signer.unsign(token, max_age=RECOVERY_TOKEN_MAX_AGE).decode("utf-8")
    except (BadSignature, SignatureExpired):
        return False

    # Verify recovery key (also resets 2FA)
    if not verify_recovery_key(user_id, recovery_key, ctx):
        return False

    # Hash and update password
    hashed_pw = hash_credential(new_password)
    now = datetime.now(timezone.utc).isoformat()

    conn = _get_conn()
    conn.execute(
        "UPDATE user_credentials SET hashed_pw = ?, updated_at = ? WHERE user_id = ?",
        (hashed_pw, now, user_id),
    )
    conn.commit()

    return True


def get_recovery_status(user_id: str) -> Dict[str, Any]:
    """
    Get recovery key status for a user.

    Args:
        user_id: The user's unique identifier.

    Returns:
        Dict with keys: has_key (bool), created_at (str|None).
    """
    conn = _get_conn()
    cursor = conn.execute(
        "SELECT created_at FROM recovery_keys WHERE user_id = ?",
        (user_id,),
    )
    row = cursor.fetchone()
    if not row:
        return {"has_key": False, "created_at": None}
    return {"has_key": True, "created_at": row[0]}
