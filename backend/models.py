"""
models.py — SQLAlchemy ORM models for the vault backend.

User: stores email, unique salt, hashed password (Argon2id).
VaultEntry: stores domain, IPFS CID, username hint — never raw credentials.
"""

import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, String, DateTime, ForeignKey, Text
from sqlalchemy.orm import relationship
from database import Base


def _uuid() -> str:
    """Generate a UUID4 string for primary keys."""
    return str(uuid.uuid4())


class User(Base):
    """
    Registered user. Salt is generated server-side and sent to the
    extension for client-side key derivation. Password is hashed
    with Argon2id — the raw master password never touches the server.
    """
    __tablename__ = "users"

    id: str = Column(String(36), primary_key=True, default=_uuid)
    email: str = Column(String(255), unique=True, nullable=False, index=True)
    salt: str = Column(String(32), nullable=False)          # 16-byte hex
    hashed_password: str = Column(Text, nullable=False)     # Argon2id hash
    created_at: datetime = Column(
        DateTime, default=lambda: datetime.now(timezone.utc)
    )

    vault_entries = relationship("VaultEntry", back_populates="user", cascade="all, delete-orphan")


class VaultEntry(Base):
    """
    Single vault credential. The encrypted blob lives on IPFS (Pinata);
    we only store the CID pointer and a display-safe username hint
    (first 2 characters + '***') for the dashboard UI.
    """
    __tablename__ = "vault_entries"

    id: str = Column(String(36), primary_key=True, default=_uuid)
    user_id: str = Column(String(36), ForeignKey("users.id"), nullable=False, index=True)
    domain: str = Column(String(255), nullable=False, index=True)
    cid: str = Column(String(128), nullable=False)          # IPFS content hash
    username_hint: str = Column(String(10), default="")     # e.g. "al***"
    created_at: datetime = Column(
        DateTime, default=lambda: datetime.now(timezone.utc)
    )
    updated_at: datetime = Column(
        DateTime, default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc)
    )

    user = relationship("User", back_populates="vault_entries")
