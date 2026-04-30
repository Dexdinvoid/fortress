"""
auth — FortressID Authentication Module

Provides production-grade password hashing (Argon2id) and
password validation (PCWQ entropy + HIBP breach checking).
"""

from .password_hashing import hash_credential, verify_credential, Argon2Config
from .password_validator import validate_password, is_compromised, WeakPasswordException

__all__ = [
    "hash_credential",
    "verify_credential",
    "Argon2Config",
    "validate_password",
    "is_compromised",
    "WeakPasswordException",
]
