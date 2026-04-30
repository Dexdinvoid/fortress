"""
crypto — FortressID Encryption Module

Provides AES-256-GCM authenticated file encryption with
IV reuse protection per NIST SP 800-38D.
"""

from .file_crypto import encrypt_file, decrypt_file, IVReuseError

__all__ = ["encrypt_file", "decrypt_file", "IVReuseError"]
