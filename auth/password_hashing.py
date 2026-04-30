"""
auth/password_hashing.py — Argon2id Credential Hashing (Phase 1)

Production-grade memory-hard password hashing using argon2-cffi.
Implements the OWASP pragmatic baseline parameters derived from
RFC 9106 and the "Evaluating Argon2 Adoption" paper (2504.17121v2).

All functions use the Argon2id variant exclusively, which guards
against both timing side-channel attacks (Argon2i) and memory
trade-off attacks (Argon2d).

References:
    - RFC 9106: Argon2 Memory-Hard Function
    - OWASP Password Storage Cheat Sheet
    - 2504.17121v2.pdf §2, Table 4
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError


@dataclass(frozen=True)
class Argon2Config:
    """
    Argon2id parameter configuration following the OWASP pragmatic baseline.

    Parameters are tuned for a single-threaded authentication server.
    The memory_cost is set to 46 MiB (47,104 KiB), which is the OWASP
    recommendation from the Argon2 adoption study (paper Table 4):

        "OWASP recommends 46 MiB of memory" — 2504.17121v2, line 132-133

    Scaling Note:
        If deploying on dedicated high-RAM authentication nodes,
        upgrade memory_cost to 2,097,152 KiB (2 GiB) per hash thread,
        which is the RFC 9106 maximum baseline recommendation.
    """

    memory_cost: int = 47_104       # 46 MiB in KiB (argon2-cffi uses KiB)
    time_cost: int = 3              # Number of iterations
    parallelism: int = 1            # Single lane / thread
    hash_len: int = 32              # 256-bit output hash
    salt_len: int = 16              # 128-bit salt
    type: Type = field(default=Type.ID)  # Argon2id variant (RFC 9106 default)

    def to_hasher(self) -> PasswordHasher:
        """Create an argon2-cffi PasswordHasher from this config."""
        return PasswordHasher(
            memory_cost=self.memory_cost,
            time_cost=self.time_cost,
            parallelism=self.parallelism,
            hash_len=self.hash_len,
            salt_len=self.salt_len,
            type=self.type,
        )


# Module-level default config — importable by other modules
DEFAULT_CONFIG = Argon2Config()

# Module-level hasher instance (thread-safe, stateless)
_hasher: Optional[PasswordHasher] = None


def _get_hasher() -> PasswordHasher:
    """Lazy-init the default hasher."""
    global _hasher
    if _hasher is None:
        _hasher = DEFAULT_CONFIG.to_hasher()
    return _hasher


def hash_credential(plaintext: str, config: Optional[Argon2Config] = None) -> str:
    """
    Hash a plaintext password using Argon2id.

    Generates a 128-bit (16-byte) cryptographically secure random salt
    via os.urandom(), then passes the plaintext + salt + parameters
    into the Argon2id engine.

    Returns the serialized PHC string, which bundles the algorithm
    identifier, version, parameters, salt, and hash into a single
    portable string suitable for database storage.

    Example PHC output:
        $argon2id$v=19$m=47104,t=3,p=1$<salt>$<hash>

    Args:
        plaintext: The raw password string to hash.
        config: Optional custom Argon2Config. Uses OWASP defaults if None.

    Returns:
        PHC-formatted hash string containing all parameters + salt + hash.

    Raises:
        argon2.exceptions.HashingError: If the Argon2 engine fails.
    """
    if config is not None:
        hasher = config.to_hasher()
    else:
        hasher = _get_hasher()

    # argon2-cffi internally generates a random salt of salt_len bytes
    # using os.urandom() — we don't need to manage salt manually.
    # The salt is embedded in the returned PHC string.
    phc_hash: str = hasher.hash(plaintext)

    return phc_hash


def verify_credential(plaintext: str, phc_hash: str) -> bool:
    """
    Verify a plaintext password against a stored PHC hash string.

    Uses constant-time comparison internally (provided by argon2-cffi).
    Gracefully handles mismatches by returning False rather than raising.

    Args:
        plaintext: The candidate password to verify.
        phc_hash: The stored PHC-formatted hash string
                  (e.g., "$argon2id$v=19$m=47104,t=3,p=1$...").

    Returns:
        True if the password matches the hash, False otherwise.
    """
    hasher = _get_hasher()

    try:
        return hasher.verify(phc_hash, plaintext)
    except VerifyMismatchError:
        # Password does not match — expected path for wrong passwords
        return False
    except (VerificationError, InvalidHashError):
        # Corrupted or unrecognized hash format
        return False


def needs_rehash(phc_hash: str, config: Optional[Argon2Config] = None) -> bool:
    """
    Check if a stored hash needs rehashing due to parameter changes.

    Call this after successful verification to detect accounts that
    were hashed with older/weaker parameters and need migration.

    Args:
        phc_hash: The stored PHC-formatted hash string.
        config: Optional custom Argon2Config. Uses defaults if None.

    Returns:
        True if the hash should be regenerated with current parameters.
    """
    if config is not None:
        hasher = config.to_hasher()
    else:
        hasher = _get_hasher()

    return hasher.check_needs_rehash(phc_hash)
