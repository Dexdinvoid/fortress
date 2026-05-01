"""
routes/auth.py — Authentication endpoints for the vault backend.

POST /api/auth/register — create user with unique salt, return JWT
POST /api/auth/login    — verify credentials, return JWT + salt
"""

import os
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session
from jose import jwt, JWTError
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from database import get_db
from models import User

router = APIRouter(prefix="/api/auth", tags=["auth"])

ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

JWT_SECRET: str = os.getenv("JWT_SECRET", "fortress-vault-ext-dev-secret-2026")
JWT_ALGORITHM: str = "HS256"
JWT_EXPIRE_HOURS: int = 24


# ── Request / Response schemas ───────────────────────────────

class RegisterRequest(BaseModel):
    """Registration payload."""
    email: str
    password: str  # master password — hashed immediately, never stored raw


class LoginRequest(BaseModel):
    """Login payload."""
    email: str
    password: str


class AuthResponse(BaseModel):
    """Successful auth response."""
    token: str
    user_id: str
    email: str
    salt: str


# ── JWT helpers ──────────────────────────────────────────────

def create_jwt(user_id: str, email: str) -> str:
    """Create a signed JWT with 24h expiry."""
    payload = {
        "sub": user_id,
        "email": email,
        "exp": datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRE_HOURS),
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def verify_jwt(token: str) -> dict:
    """Verify and decode a JWT. Raises HTTPException on failure."""
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )


def get_current_user_id(authorization: str = "") -> str:
    """Extract user_id from Authorization header."""
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing auth token")
    token = authorization[7:]
    payload = verify_jwt(token)
    user_id: str = payload.get("sub", "")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload")
    return user_id


# ── Endpoints ────────────────────────────────────────────────

@router.post("/register", response_model=AuthResponse)
def register(req: RegisterRequest, db: Session = Depends(get_db)) -> AuthResponse:
    """
    Register a new user.

    Generates a unique 16-byte hex salt for client-side key derivation.
    Hashes the master password with Argon2id — the raw password is
    never stored or logged.
    """
    # Check for existing user
    existing = db.query(User).filter(User.email == req.email).first()
    if existing:
        raise HTTPException(status_code=409, detail="Email already registered")

    # Generate unique salt (16 bytes = 32 hex chars)
    salt: str = secrets.token_hex(16)

    # Hash password with Argon2id
    hashed: str = ph.hash(req.password)

    user = User(
        email=req.email,
        salt=salt,
        hashed_password=hashed,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_jwt(user.id, user.email)

    return AuthResponse(
        token=token,
        user_id=user.id,
        email=user.email,
        salt=salt,
    )


@router.post("/login", response_model=AuthResponse)
def login(req: LoginRequest, db: Session = Depends(get_db)) -> AuthResponse:
    """
    Authenticate user and return JWT + salt.

    The salt is needed by the extension to derive the AES key
    client-side from the master password.
    """
    user = db.query(User).filter(User.email == req.email).first()
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    try:
        ph.verify(user.hashed_password, req.password)
    except VerifyMismatchError:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    # Rehash if Argon2 params have changed
    if ph.check_needs_rehash(user.hashed_password):
        user.hashed_password = ph.hash(req.password)
        db.commit()

    token = create_jwt(user.id, user.email)

    return AuthResponse(
        token=token,
        user_id=user.id,
        email=user.email,
        salt=user.salt,
    )
