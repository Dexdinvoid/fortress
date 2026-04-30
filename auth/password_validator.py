"""
auth/password_validator.py — PCWQ Password Validation (Phase 2)

Implements the compound password quality evaluation pipeline:
  1. Entropy scoring (accepts frontend zxcvbn score 0–4)
  2. Breach dictionary validation via HaveIBeenPwned k-Anonymity API
  3. Rejection logic combining both signals

The k-Anonymity protocol ensures the full password hash NEVER leaves
the client/server. Only the first 5 hex characters of the SHA-1 hash
are sent to the HIBP API, preserving user privacy.

References:
    - PasswordCrackingWordlistQuality.pdf (PCWQ Framework)
    - HaveIBeenPwned API v3: https://haveibeenpwned.com/API/v3
    - walkthrough.txt §2, Steps 2.1–2.3
"""

from __future__ import annotations

import hashlib
from typing import Optional

import httpx


class WeakPasswordException(Exception):
    """
    Raised when a password fails the PCWQ validation pipeline.

    This exception carries a human-readable message describing WHY
    the password was rejected, suitable for displaying to end users.

    Rejection criteria (from walkthrough.txt Step 2.3):
        - Entropy score <= 2 (out of 0–4 zxcvbn scale)
        - Password found in known breach databases (HIBP)
    """

    def __init__(self, message: str, *, reason: str = "unknown") -> None:
        self.reason = reason
        super().__init__(message)


# HIBP API configuration
_HIBP_API_BASE = "https://api.pwnedpasswords.com/range"
_HIBP_TIMEOUT = 10.0  # seconds


async def is_compromised(
    password: str,
    *,
    timeout: float = _HIBP_TIMEOUT,
    client: Optional[httpx.AsyncClient] = None,
) -> bool:
    """
    Check if a password appears in known breach databases using
    the HaveIBeenPwned k-Anonymity API.

    Protocol (walkthrough.txt Step 2.2):
        1. Compute SHA-1 hash of the password.
        2. Send the first 5 hex characters (prefix) to the HIBP API.
        3. Parse the response and check if the remaining suffix
           appears with a count > 0.

    The full SHA-1 hash NEVER leaves this function — only the 5-char
    prefix is transmitted, making it impossible for the HIBP service
    to determine which password is being checked.

    Args:
        password: The plaintext password to check.
        timeout: HTTP request timeout in seconds.
        client: Optional pre-configured httpx.AsyncClient for testing.

    Returns:
        True if the password is found in breach databases (compromised).
        False if not found or if the API is unreachable (fail-open).
    """
    # Step 1: SHA-1 hash the password
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()

    # Step 2: Split into prefix (5 chars) and suffix
    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]

    # Step 3: Query the HIBP k-Anonymity API
    url = f"{_HIBP_API_BASE}/{prefix}"
    headers = {
        "Add-Padding": "true",  # Enhanced privacy — adds dummy entries
        "User-Agent": "FortressID-PasswordValidator/1.0",
    }

    try:
        if client is not None:
            response = await client.get(url, headers=headers, timeout=timeout)
        else:
            async with httpx.AsyncClient() as auto_client:
                response = await auto_client.get(url, headers=headers, timeout=timeout)

        if response.status_code != 200:
            # Fail open — treat as not compromised if API returns error
            return False

        # Step 4: Parse response lines and match suffix
        for line in response.text.splitlines():
            parts = line.strip().split(":")
            if len(parts) == 2:
                hash_suffix, count_str = parts
                if hash_suffix.upper() == suffix:
                    count = int(count_str)
                    return count > 0

        return False

    except (httpx.HTTPError, httpx.TimeoutException, Exception):
        # Fail open — if the API is unreachable, don't block the user
        return False


async def validate_password(password: str, entropy_score: int) -> None:
    """
    Validate a password against PCWQ rejection criteria.

    Rejection logic (walkthrough.txt Step 2.3):
        IF (entropy_score <= 2) OR (is_compromised == True):
            Throw WeakPasswordException

    This function is async because it calls the HIBP API for breach
    checking. Call this BEFORE hashing the password with Argon2id.

    Args:
        password: The plaintext password to validate.
        entropy_score: The zxcvbn score (0–4) from the frontend
                       entropy evaluation module.

    Raises:
        WeakPasswordException: If the password fails validation.
            - reason="low_entropy" if entropy_score <= 2
            - reason="compromised" if found in breach databases
    """
    # Check 1: Entropy threshold
    if entropy_score <= 2:
        raise WeakPasswordException(
            f"Password is too weak (entropy score: {entropy_score}/4). "
            f"A minimum score of 3 is required. Use a longer password with "
            f"mixed character types and avoid common patterns.",
            reason="low_entropy",
        )

    # Check 2: Breach database validation
    compromised = await is_compromised(password)
    if compromised:
        raise WeakPasswordException(
            "This password has been found in known data breaches. "
            "Choose a different password that has not been previously exposed.",
            reason="compromised",
        )
