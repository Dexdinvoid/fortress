"""
pinata_client.py — Pinata IPFS upload / unpin / fetch utility.

Supports two auth modes:
  1. JWT (preferred):   Authorization: Bearer <JWT>
  2. API Key + Secret:  pinata_api_key + pinata_secret_api_key headers

If neither is configured, falls back to local file storage in ./local_ipfs/
for dev testing without a Pinata account.

Free tier limits: 1 GB storage, 100 pinned files.
Each encrypted vault entry is ~300-500 bytes, so 100 entries per user.
"""

import os
import json
import time
import hashlib
import pathlib
from typing import Optional, List, Dict, Any

import requests
from dotenv import load_dotenv

load_dotenv()

PINATA_JWT: str = os.getenv("PINATA_JWT", "")
PINATA_API_KEY: str = os.getenv("PINATA_API_KEY", "")
PINATA_API_SECRET: str = os.getenv("PINATA_API_SECRET", "")
PINATA_GATEWAY: str = "https://gateway.pinata.cloud/ipfs"
PINATA_API_BASE: str = "https://api.pinata.cloud"

# Fallback local storage for dev without Pinata
LOCAL_IPFS_DIR: pathlib.Path = pathlib.Path(__file__).parent / "local_ipfs"


def _get_headers() -> Dict[str, str]:
    """Build auth headers for Pinata API calls."""
    if PINATA_JWT:
        return {"Authorization": f"Bearer {PINATA_JWT}"}
    elif PINATA_API_KEY and PINATA_API_SECRET:
        return {
            "pinata_api_key": PINATA_API_KEY,
            "pinata_secret_api_key": PINATA_API_SECRET,
        }
    return {}


def _is_pinata_configured() -> bool:
    """Check if Pinata credentials are available."""
    return bool(PINATA_JWT) or bool(PINATA_API_KEY and PINATA_API_SECRET)


def upload_to_pinata(encrypted_data: str, domain: str) -> str:
    """
    Upload an encrypted blob to Pinata/IPFS.

    Args:
        encrypted_data: Base64-encoded encrypted credential blob.
        domain: The website domain (used as metadata label).

    Returns:
        CID (IPFS content hash) string.

    Falls back to local file storage if Pinata is not configured.
    """
    if not _is_pinata_configured():
        return _local_upload(encrypted_data, domain)

    files = {
        "file": (
            f"vault-{int(time.time())}.enc",
            encrypted_data.encode("utf-8"),
            "text/plain",
        )
    }

    metadata = {
        "name": f"vault-{domain}-{int(time.time())}",
        "keyvalues": {"domain": domain},
    }
    data = {"pinataMetadata": json.dumps(metadata)}

    res = requests.post(
        f"{PINATA_API_BASE}/pinning/pinFileToIPFS",
        headers=_get_headers(),
        files=files,
        data=data,
        timeout=30,
    )
    res.raise_for_status()
    cid: str = res.json()["IpfsHash"]
    print(f"  [Pinata] Uploaded -> CID: {cid} (domain: {domain})")
    return cid


def fetch_from_pinata(cid: str) -> str:
    """
    Fetch an encrypted blob from IPFS by CID.

    Tries Pinata gateway first, then public fallbacks.
    Falls back to local storage if Pinata is not configured.

    Args:
        cid: IPFS content hash.

    Returns:
        The encrypted blob as a string.
    """
    if not _is_pinata_configured():
        return _local_fetch(cid)

    gateways = [
        f"{PINATA_GATEWAY}/{cid}",
        f"https://dweb.link/ipfs/{cid}",
        f"https://ipfs.io/ipfs/{cid}",
    ]

    for url in gateways:
        try:
            res = requests.get(url, timeout=15)
            if res.ok:
                return res.text
        except requests.RequestException:
            continue

    raise RuntimeError(f"Failed to fetch CID {cid} from all gateways")


def unpin_from_pinata(cid: str) -> None:
    """
    Unpin a file from Pinata to free up a slot in the 100-file limit.

    Called when a user updates or deletes a vault entry.

    Args:
        cid: IPFS content hash to unpin.
    """
    if not _is_pinata_configured():
        _local_delete(cid)
        return

    try:
        res = requests.delete(
            f"{PINATA_API_BASE}/pinning/unpin/{cid}",
            headers=_get_headers(),
            timeout=15,
        )
        res.raise_for_status()
        print(f"  [Pinata] Unpinned CID: {cid}")
    except requests.RequestException as e:
        print(f"  [Pinata] Unpin failed for {cid}: {e}")


def list_pins(domain: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    List all pinned files, optionally filtered by domain.

    Args:
        domain: Optional domain filter.

    Returns:
        List of pin records from Pinata.
    """
    if not _is_pinata_configured():
        return _local_list()

    params: Dict[str, str] = {}
    if domain:
        params["metadata[keyvalues][domain]"] = json.dumps(
            {"value": domain, "op": "eq"}
        )

    try:
        res = requests.get(
            f"{PINATA_API_BASE}/data/pinList",
            headers=_get_headers(),
            params=params,
            timeout=15,
        )
        res.raise_for_status()
        return res.json().get("rows", [])
    except requests.RequestException:
        return []


def get_pin_count() -> int:
    """Get total number of pinned files (for storage usage widget)."""
    pins = list_pins()
    return len(pins)


# ── Local fallback storage (no Pinata needed for dev) ──────────

def _local_upload(data: str, domain: str) -> str:
    """Store encrypted blob locally, return a fake CID (SHA-256 hash)."""
    LOCAL_IPFS_DIR.mkdir(exist_ok=True)
    cid = hashlib.sha256(data.encode()).hexdigest()[:46]
    filepath = LOCAL_IPFS_DIR / f"{cid}.enc"
    filepath.write_text(data, encoding="utf-8")
    print(f"  [Local IPFS] Stored -> {cid} (domain: {domain})")
    return cid


def _local_fetch(cid: str) -> str:
    """Fetch from local storage."""
    filepath = LOCAL_IPFS_DIR / f"{cid}.enc"
    if not filepath.exists():
        raise FileNotFoundError(f"Local CID not found: {cid}")
    return filepath.read_text(encoding="utf-8")


def _local_delete(cid: str) -> None:
    """Delete from local storage."""
    filepath = LOCAL_IPFS_DIR / f"{cid}.enc"
    if filepath.exists():
        filepath.unlink()
        print(f"  [Local IPFS] Deleted: {cid}")


def _local_list() -> List[Dict[str, Any]]:
    """List all local files."""
    LOCAL_IPFS_DIR.mkdir(exist_ok=True)
    return [
        {"ipfs_pin_hash": f.stem, "date_pinned": "local"}
        for f in LOCAL_IPFS_DIR.glob("*.enc")
    ]
