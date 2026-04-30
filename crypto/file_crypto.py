"""
crypto/file_crypto.py — AES-256-GCM Authenticated File Encryption (Phase 3)

Production-grade file encryption using the cryptography library's
AESGCM primitive, implementing NIST SP 800-38D Algorithms 4 & 5.

Key design decisions from the NIST spec:
    • Block size:  128 bits (AES block, §5.1 line 701)
    • Key size:    256 bits (≥128 bits required, §5.1 line 701-702)
    • IV size:     96 bits  (recommended, §5.2.1.1 line 765)
    • Tag size:    128 bits (§5.2.1.2 line 778)
    • IV reuse:    STRICTLY PROHIBITED (§8 — catastrophic auth failure)

Output format:
    [IV (12 bytes)] || [Ciphertext (variable)] || [Auth Tag (16 bytes)]

    Note: cryptography.AESGCM.encrypt() returns ciphertext||tag as a
    single blob. We prepend the IV to create the final package.

References:
    - NIST SP 800-38D: Recommendation for GCM Mode
    - nistspecialpublication800-38d.pdf (Algorithms 1-5)
    - walkthrough.txt §3, Steps 3.1–3.2
"""

from __future__ import annotations

import os
import threading
from typing import Set, Dict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class IVReuseError(Exception):
    """
    Raised when an IV has already been used with the same key.

    IV reuse under GCM is catastrophic — it allows an attacker to
    recover the authentication key H and forge arbitrary ciphertexts.
    See NIST SP 800-38D §8.

    This guard maintains an in-memory set of used IVs per key.
    In production, use a Redis set or persistent store for durability
    across process restarts.
    """
    pass


# Thread-safe IV tracking: maps key_fingerprint -> set of used IVs
_used_ivs_lock = threading.Lock()
_used_ivs: Dict[bytes, Set[bytes]] = {}

# Constants
IV_SIZE = 12        # 96 bits — NIST recommended
TAG_SIZE = 16       # 128 bits — full GCM tag
KEY_SIZE = 32       # 256 bits — AES-256


def _get_key_fingerprint(key: bytes) -> bytes:
    """
    Generate a fingerprint for tracking IVs per key.
    Uses the first 8 bytes of the key as a lightweight identifier.
    """
    return key[:8]


def _check_and_record_iv(key: bytes, iv: bytes) -> None:
    """
    Check if an IV has been used with this key and record it.

    Args:
        key: The AES-256 key (32 bytes).
        iv: The initialization vector (12 bytes).

    Raises:
        IVReuseError: If this IV has already been used with this key.
    """
    fingerprint = _get_key_fingerprint(key)

    with _used_ivs_lock:
        if fingerprint not in _used_ivs:
            _used_ivs[fingerprint] = set()

        if iv in _used_ivs[fingerprint]:
            raise IVReuseError(
                f"CRITICAL: IV {iv.hex()} has already been used with this key. "
                f"IV reuse under GCM destroys authentication guarantees "
                f"(NIST SP 800-38D §8). Generate a new IV for each encryption."
            )

        _used_ivs[fingerprint].add(iv)


def encrypt_file(
    file_bytes: bytes,
    master_key: bytes,
    aad: bytes = b"",
) -> bytes:
    """
    Encrypt file data using AES-256-GCM with authenticated encryption.

    Implements NIST SP 800-38D Algorithm 4: GCM-AE_K(IV, P, A) = (C, T)

    Steps:
        1. Validate key size (must be 256 bits / 32 bytes).
        2. Generate a random 96-bit IV using os.urandom(12).
        3. Check IV uniqueness per key (raises IVReuseError if reused).
        4. Encrypt using AESGCM with the IV and AAD.
        5. Package output as: IV (12B) || Ciphertext || Tag (16B).

    Args:
        file_bytes: The plaintext file data to encrypt.
        master_key: A 256-bit (32-byte) AES key.
        aad: Additional Authenticated Data — authenticated but NOT
             encrypted. Use for metadata (filename, size, etc.).
             Per NIST §5.2.1.1: "AAD is not required to be secret."

    Returns:
        Binary blob: [IV (12 bytes)] || [Ciphertext] || [Auth Tag (16 bytes)]

    Raises:
        ValueError: If master_key is not 32 bytes.
        IVReuseError: If the generated IV has been used before with this key.
    """
    if len(master_key) != KEY_SIZE:
        raise ValueError(
            f"Master key must be exactly {KEY_SIZE} bytes (256 bits), "
            f"got {len(master_key)} bytes."
        )

    # Step 1: Generate random 96-bit IV
    # NIST §5.2.1.1 line 765: "For IVs, it is recommended that len(IV) = 96"
    iv = os.urandom(IV_SIZE)

    # Step 2: IV reuse guard — catastrophic if violated (§8)
    _check_and_record_iv(master_key, iv)

    # Step 3: Encrypt with AES-256-GCM
    # AESGCM.encrypt() returns ciphertext || tag (tag is 16 bytes)
    aesgcm = AESGCM(master_key)
    ciphertext_and_tag: bytes = aesgcm.encrypt(iv, file_bytes, aad)

    # Step 4: Package as [IV] || [Ciphertext || Tag]
    # Matches walkthrough Step 3.2:
    #   "Package final file binary chunk identically as:
    #    [IV] || [Ciphertext] || [Auth Tag]"
    return iv + ciphertext_and_tag


def decrypt_file(
    blob: bytes,
    master_key: bytes,
    aad: bytes = b"",
) -> bytes:
    """
    Decrypt file data using AES-256-GCM with tag verification.

    Implements NIST SP 800-38D Algorithm 5: GCM-AD_K(IV, C, A, T) = P or FAIL

    Steps:
        1. Split blob: first 12 bytes = IV, remainder = ciphertext||tag.
        2. Decrypt and verify the authentication tag.
        3. If tag fails → raise InvalidTag (FAIL per NIST spec §5.2.2).

    Args:
        blob: The encrypted blob: [IV (12B)] || [Ciphertext] || [Tag (16B)].
        master_key: The same 256-bit key used for encryption.
        aad: The same AAD used during encryption (must match exactly).

    Returns:
        The decrypted plaintext bytes.

    Raises:
        ValueError: If master_key is not 32 bytes or blob is too short.
        cryptography.exceptions.InvalidTag: If the authentication tag
            does not verify — indicates tampering or wrong key.
            Maps to FAIL in NIST SP 800-38D §5.2.2 (line 795-796).
    """
    if len(master_key) != KEY_SIZE:
        raise ValueError(
            f"Master key must be exactly {KEY_SIZE} bytes (256 bits), "
            f"got {len(master_key)} bytes."
        )

    min_blob_size = IV_SIZE + TAG_SIZE  # 12 + 16 = 28 bytes minimum
    if len(blob) < min_blob_size:
        raise ValueError(
            f"Encrypted blob is too short ({len(blob)} bytes). "
            f"Minimum size is {min_blob_size} bytes (IV + Tag)."
        )

    # Step 1: Extract IV and ciphertext+tag
    iv = blob[:IV_SIZE]
    ciphertext_and_tag = blob[IV_SIZE:]

    # Step 2: Decrypt and verify tag
    # AESGCM.decrypt() verifies the tag internally.
    # If verification fails, it raises InvalidTag.
    aesgcm = AESGCM(master_key)
    plaintext: bytes = aesgcm.decrypt(iv, ciphertext_and_tag, aad)

    return plaintext


def clear_iv_cache() -> None:
    """
    Clear the in-memory IV tracking cache.

    Call this only during testing or when rotating keys.
    In production, IVs should be tracked persistently.
    """
    with _used_ivs_lock:
        _used_ivs.clear()
