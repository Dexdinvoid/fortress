"""
auth/totp_manager.py — TOTP (Google Authenticator) Management (Module 1)

Generates, stores, and verifies TOTP secrets compatible with Google
Authenticator and any RFC 6238 compliant authenticator app.

Secrets are encrypted at rest using AES-256-GCM (via crypto/file_crypto.py)
before being persisted to SQLite. The TOTP implementation uses pyotp with
a valid_window of 1 (allows 30-second clock drift tolerance).

QR codes are generated using the qrcode library and returned as base64-
encoded PNGs for direct <img> embedding in the frontend.

Rate limiting: max 5 OTP attempts per minute per user, enforced via an
in-memory sliding window counter with automatic TTL expiry.

References:
    - RFC 6238: TOTP (Time-Based One-Time Password)
    - RFC 4226: HOTP (HMAC-Based One-Time Password)
    - Google Authenticator Key URI Format
"""

from __future__ import annotations

import base64
import io
import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, Optional, Tuple

import pyotp
import qrcode  # type: ignore[import-untyped]

from crypto.file_crypto import encrypt_file, decrypt_file
from auth.audit_log import log_2fa_event


# ── Configuration ──────────────────────────────────────────────
APP_NAME = os.environ.get("FORTRESS_APP_NAME", "FortressID")
ISSUER = os.environ.get("FORTRESS_ISSUER", "FortressID")
MASTER_KEY_HEX = os.environ.get("FORTRESS_MASTER_KEY", "")

DB_PATH = os.environ.get("FORTRESS_2FA_DB", os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "data", "2fa.db"
))

# Rate limiting: max 5 attempts per 60 seconds per user
RATE_LIMIT_MAX = 5
RATE_LIMIT_WINDOW = 60  # seconds

# ── Thread-local DB + rate limiter ─────────────────────────────
_local = threading.local()
_rate_lock = threading.Lock()
_rate_attempts: Dict[str, list[float]] = {}


def _get_master_key() -> bytes:
    """
    Derive the 256-bit AES master key for encrypting TOTP secrets.

    Reads from FORTRESS_MASTER_KEY env var (hex-encoded) or generates
    a deterministic dev key from the app name for local development.

    Returns:
        32-byte AES-256 key.
    """
    if MASTER_KEY_HEX:
        return bytes.fromhex(MASTER_KEY_HEX)
    # Dev fallback — deterministic key from app name
    import hashlib
    return hashlib.sha256(f"{APP_NAME}_dev_key_2026".encode()).digest()


def _get_conn() -> sqlite3.Connection:
    """Get or create a thread-local SQLite connection."""
    if not hasattr(_local, "conn") or _local.conn is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        _local.conn = sqlite3.connect(DB_PATH)
        _local.conn.execute("PRAGMA journal_mode=WAL")
        _init_schema(_local.conn)
    return _local.conn


def _init_schema(conn: sqlite3.Connection) -> None:
    """Create TOTP tables if they don't exist."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS totp_secrets (
            user_id         TEXT PRIMARY KEY,
            encrypted_secret BLOB NOT NULL,
            totp_enabled    INTEGER NOT NULL DEFAULT 0,
            enrolled_at     TEXT,
            created_at      TEXT NOT NULL
        )
    """)
    conn.commit()


def _check_rate_limit(user_id: str) -> bool:
    """
    Check if user has exceeded OTP attempt rate limit.

    Args:
        user_id: The user's identifier.

    Returns:
        True if within limit, False if rate-limited.
    """
    now = time.time()
    with _rate_lock:
        if user_id not in _rate_attempts:
            _rate_attempts[user_id] = []
        # Prune expired entries
        _rate_attempts[user_id] = [
            t for t in _rate_attempts[user_id]
            if now - t < RATE_LIMIT_WINDOW
        ]
        if len(_rate_attempts[user_id]) >= RATE_LIMIT_MAX:
            return False
        _rate_attempts[user_id].append(now)
        return True


def generate_totp_secret(
    user_id: str,
    user_email: str = "",
    request_context: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """
    Generate a new TOTP secret and QR code for a user.

    Creates a Base32 TOTP secret using pyotp.random_base32(), encrypts
    it at rest with AES-256-GCM, and stores it in the database with
    totp_enabled=False (pending verification).

    Args:
        user_id:         Unique user identifier.
        user_email:      User's email for the otpauth URI label.
        request_context: Dict with 'ip_address' and 'user_agent'.

    Returns:
        Dict with keys:
            - secret: Base32-encoded TOTP secret (for manual entry).
            - otpauth_uri: Full otpauth:// URI for authenticator apps.
            - qr_code_base64: PNG QR code as base64 string.
    """
    ctx = request_context or {"ip_address": "127.0.0.1", "user_agent": "server"}

    # Generate secret
    secret: str = pyotp.random_base32(length=32)
    email_label = user_email or f"user_{user_id}"

    # Build otpauth URI
    totp = pyotp.TOTP(secret)
    otpauth_uri: str = totp.provisioning_uri(
        name=email_label,
        issuer_name=ISSUER,
    )

    # Generate QR code as base64 PNG
    qr = qrcode.QRCode(version=1, box_size=6, border=2)
    qr.add_data(otpauth_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="white", back_color="#0E0E1C")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    qr_base64: str = base64.b64encode(buffer.getvalue()).decode("ascii")

    # Encrypt secret at rest
    master_key = _get_master_key()
    encrypted = encrypt_file(
        secret.encode("utf-8"),
        master_key,
        aad=f"totp:{user_id}".encode("utf-8"),
    )

    # Store in DB (upsert)
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).isoformat()

    conn = _get_conn()
    conn.execute(
        """
        INSERT INTO totp_secrets (user_id, encrypted_secret, totp_enabled, created_at)
        VALUES (?, ?, 0, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            encrypted_secret = excluded.encrypted_secret,
            totp_enabled = 0,
            created_at = excluded.created_at
        """,
        (user_id, encrypted, now),
    )
    conn.commit()

    # Audit log
    log_2fa_event(user_id, "TOTP_SETUP", ctx, success=True)

    return {
        "secret": secret,
        "otpauth_uri": otpauth_uri,
        "qr_code_base64": qr_base64,
    }


def _get_decrypted_secret(user_id: str) -> Optional[str]:
    """
    Retrieve and decrypt the TOTP secret for a user.

    Args:
        user_id: The user's identifier.

    Returns:
        The Base32 TOTP secret string, or None if not found.
    """
    conn = _get_conn()
    cursor = conn.execute(
        "SELECT encrypted_secret FROM totp_secrets WHERE user_id = ?",
        (user_id,),
    )
    row = cursor.fetchone()
    if not row:
        return None

    master_key = _get_master_key()
    try:
        decrypted = decrypt_file(
            row[0],
            master_key,
            aad=f"totp:{user_id}".encode("utf-8"),
        )
        return decrypted.decode("utf-8")
    except Exception:
        return None


def verify_totp(
    user_id: str,
    otp_code: str,
    request_context: Optional[Dict[str, str]] = None,
) -> bool:
    """
    Verify a TOTP code against the user's stored secret.

    Uses a valid_window of 1 (allows +/- 30s clock drift).
    Enforces rate limiting: max 5 attempts per minute.

    Args:
        user_id:         The user's identifier.
        otp_code:        The 6-digit OTP code to verify.
        request_context: Dict with 'ip_address' and 'user_agent'.

    Returns:
        True if the OTP is valid, False otherwise.
    """
    ctx = request_context or {"ip_address": "127.0.0.1", "user_agent": "server"}

    # Rate limit check
    if not _check_rate_limit(user_id):
        log_2fa_event(
            user_id, "TOTP_VERIFY_FAIL", ctx,
            success=False, metadata={"reason": "rate_limited"},
        )
        return False

    secret = _get_decrypted_secret(user_id)
    if not secret:
        log_2fa_event(
            user_id, "TOTP_VERIFY_FAIL", ctx,
            success=False, metadata={"reason": "no_secret"},
        )
        return False

    totp = pyotp.TOTP(secret)
    # valid_window=1 allows the previous and next 30s window
    is_valid: bool = totp.verify(otp_code.strip(), valid_window=1)

    if is_valid:
        log_2fa_event(user_id, "TOTP_VERIFY_SUCCESS", ctx, success=True)
    else:
        log_2fa_event(user_id, "TOTP_VERIFY_FAIL", ctx, success=False)

    return is_valid


def enable_totp(
    user_id: str,
    otp_code: str,
    request_context: Optional[Dict[str, str]] = None,
) -> bool:
    """
    Enable TOTP for a user after verifying they have set up their app.

    Calls verify_totp() to confirm the authenticator is configured.
    On success, marks totp_enabled=True and records the enrollment date.
    On failure, deletes the pending secret.

    Args:
        user_id:         The user's identifier.
        otp_code:        The 6-digit OTP from the authenticator app.
        request_context: Dict with 'ip_address' and 'user_agent'.

    Returns:
        True if TOTP was enabled, False if verification failed.
    """
    ctx = request_context or {"ip_address": "127.0.0.1", "user_agent": "server"}

    if not verify_totp(user_id, otp_code, ctx):
        # Delete the pending secret on failure
        conn = _get_conn()
        conn.execute(
            "DELETE FROM totp_secrets WHERE user_id = ? AND totp_enabled = 0",
            (user_id,),
        )
        conn.commit()
        return False

    # Mark as enabled
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).isoformat()

    conn = _get_conn()
    conn.execute(
        "UPDATE totp_secrets SET totp_enabled = 1, enrolled_at = ? WHERE user_id = ?",
        (now, user_id),
    )
    conn.commit()
    return True


def disable_totp(
    user_id: str,
    otp_code: str,
    request_context: Optional[Dict[str, str]] = None,
) -> bool:
    """
    Disable TOTP for a user after OTP verification.

    Requires a valid OTP before disabling. On success, deletes the
    stored TOTP secret and logs the event.

    Args:
        user_id:         The user's identifier.
        otp_code:        The 6-digit OTP to verify before disabling.
        request_context: Dict with 'ip_address' and 'user_agent'.

    Returns:
        True if TOTP was disabled, False if verification failed.
    """
    ctx = request_context or {"ip_address": "127.0.0.1", "user_agent": "server"}

    if not verify_totp(user_id, otp_code, ctx):
        return False

    conn = _get_conn()
    conn.execute("DELETE FROM totp_secrets WHERE user_id = ?", (user_id,))
    conn.commit()

    log_2fa_event(user_id, "TOTP_DISABLED", ctx, success=True)
    return True


def get_totp_status(user_id: str) -> Dict[str, Any]:
    """
    Get the TOTP enrollment status for a user.

    Args:
        user_id: The user's identifier.

    Returns:
        Dict with keys: enabled (bool), enrolled_at (str|None).
    """
    conn = _get_conn()
    cursor = conn.execute(
        "SELECT totp_enabled, enrolled_at FROM totp_secrets WHERE user_id = ?",
        (user_id,),
    )
    row = cursor.fetchone()
    if not row:
        return {"enabled": False, "enrolled_at": None}
    return {
        "enabled": bool(row[0]),
        "enrolled_at": row[1],
    }
