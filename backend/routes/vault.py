"""
routes/vault.py — Vault CRUD endpoints.

POST   /api/vault/upload      — upload encrypted blob to Pinata, store CID
GET    /api/vault/lookup       — check if credentials exist for a domain
GET    /api/vault/all          — list all vault entries for dashboard
DELETE /api/vault/{entry_id}   — unpin from Pinata + delete from DB
GET    /api/vault/storage      — pin count for storage usage widget
GET    /api/vault/blob/{cid}   — fetch encrypted blob from IPFS
"""

from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database import get_db
from models import VaultEntry, User
from routes.auth import get_current_user_id
from pinata_client import upload_to_pinata, unpin_from_pinata, get_pin_count, fetch_from_pinata

router = APIRouter(prefix="/api/vault", tags=["vault"])


# ── Request / Response schemas ───────────────────────────────

class UploadRequest(BaseModel):
    """Encrypted vault upload payload."""
    encrypted_blob: str       # base64(IV + AES-256-CBC ciphertext)
    domain: str               # e.g. "github.com"
    username_hint: str = ""   # e.g. "al***" — first 2 chars only


class UploadResponse(BaseModel):
    """Upload result."""
    cid: str
    domain: str


class LookupResponse(BaseModel):
    """Domain lookup result for autofill."""
    exists: bool
    cid: Optional[str] = None
    salt: Optional[str] = None
    entry_id: Optional[str] = None


class VaultEntryResponse(BaseModel):
    """Single vault entry for dashboard list."""
    id: str
    domain: str
    cid: str
    username_hint: str
    created_at: str
    updated_at: str


class StorageResponse(BaseModel):
    """Pinata storage usage."""
    used: int
    limit: int


# ── Endpoints ────────────────────────────────────────────────

@router.post("/upload", response_model=UploadResponse)
def upload_vault_entry(
    req: UploadRequest,
    authorization: str = Header(""),
    db: Session = Depends(get_db),
) -> UploadResponse:
    """
    Upload an encrypted credential blob to Pinata/IPFS.

    If an entry already exists for this domain, the old CID is
    unpinned first (to stay within the 100-file free tier limit),
    then the new blob is uploaded and the DB record is updated.

    The encrypted_blob is NEVER decrypted server-side — the server
    is a blind relay between the extension and Pinata.
    """
    user_id = get_current_user_id(authorization)

    # Check for existing entry on this domain
    existing = (
        db.query(VaultEntry)
        .filter(VaultEntry.user_id == user_id, VaultEntry.domain == req.domain)
        .first()
    )

    if existing:
        # Unpin old CID to free Pinata slot
        try:
            unpin_from_pinata(existing.cid)
        except Exception as e:
            print(f"  [Vault] Unpin warning: {e}")

    # Upload new blob to Pinata
    cid = upload_to_pinata(req.encrypted_blob, req.domain)

    if existing:
        # Update existing record
        existing.cid = cid
        existing.username_hint = req.username_hint or existing.username_hint
        db.commit()
    else:
        # Create new record
        entry = VaultEntry(
            user_id=user_id,
            domain=req.domain,
            cid=cid,
            username_hint=req.username_hint,
        )
        db.add(entry)
        db.commit()

    return UploadResponse(cid=cid, domain=req.domain)


@router.get("/lookup", response_model=LookupResponse)
def lookup_vault_entry(
    domain: str = Query(..., description="Website domain to check"),
    authorization: str = Header(""),
    db: Session = Depends(get_db),
) -> LookupResponse:
    """
    Check if saved credentials exist for a domain.

    Called by the extension on every page load for autofill hint.
    Returns the CID and user salt if found.
    """
    user_id = get_current_user_id(authorization)

    entry = (
        db.query(VaultEntry)
        .filter(VaultEntry.user_id == user_id, VaultEntry.domain == domain)
        .first()
    )

    if not entry:
        return LookupResponse(exists=False)

    # Get user salt for client-side decryption
    user = db.query(User).filter(User.id == user_id).first()
    salt = user.salt if user else ""

    return LookupResponse(
        exists=True,
        cid=entry.cid,
        salt=salt,
        entry_id=entry.id,
    )


@router.get("/all", response_model=list[VaultEntryResponse])
def list_all_entries(
    authorization: str = Header(""),
    db: Session = Depends(get_db),
) -> list[VaultEntryResponse]:
    """
    List all vault entries for the authenticated user.

    Used by the web dashboard to display saved credentials.
    Returns metadata only — encrypted blobs stay on IPFS.
    """
    user_id = get_current_user_id(authorization)

    entries = (
        db.query(VaultEntry)
        .filter(VaultEntry.user_id == user_id)
        .order_by(VaultEntry.updated_at.desc())
        .all()
    )

    return [
        VaultEntryResponse(
            id=e.id,
            domain=e.domain,
            cid=e.cid,
            username_hint=e.username_hint,
            created_at=e.created_at.isoformat() if e.created_at else "",
            updated_at=e.updated_at.isoformat() if e.updated_at else "",
        )
        for e in entries
    ]


@router.get("/blob/{cid}")
def fetch_vault_blob(
    cid: str,
    authorization: str = Header(""),
) -> str:
    """
    Fetch an encrypted blob from IPFS by CID via the backend.
    This acts as a CORS proxy for the web app, since browser fetches
    to Pinata directly are blocked by CORS.
    """
    # Simply verify auth token is valid (don't strictly need user_id)
    get_current_user_id(authorization)

    try:
        blob = fetch_from_pinata(cid)
        return blob
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Failed to fetch from IPFS: {e}")


@router.delete("/{entry_id}")
def delete_vault_entry(
    entry_id: str,
    authorization: str = Header(""),
    db: Session = Depends(get_db),
) -> dict:
    """
    Delete a vault entry: unpin from Pinata + remove from DB.

    Unpinning frees a file slot in the 100-file free tier limit.
    """
    user_id = get_current_user_id(authorization)

    entry = (
        db.query(VaultEntry)
        .filter(VaultEntry.id == entry_id, VaultEntry.user_id == user_id)
        .first()
    )

    if not entry:
        raise HTTPException(status_code=404, detail="Entry not found")

    # Unpin from Pinata
    try:
        unpin_from_pinata(entry.cid)
    except Exception as e:
        print(f"  [Vault] Unpin warning on delete: {e}")

    db.delete(entry)
    db.commit()

    return {"deleted": True, "domain": entry.domain}


@router.get("/storage", response_model=StorageResponse)
def get_storage_usage(
    authorization: str = Header(""),
) -> StorageResponse:
    """
    Get Pinata storage usage for the storage widget.

    Returns the number of pinned files out of the 100-file free limit.
    """
    _ = get_current_user_id(authorization)  # auth check only
    used = get_pin_count()
    return StorageResponse(used=used, limit=100)
