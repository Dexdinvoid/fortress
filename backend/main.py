"""
main.py — FastAPI application for the FortressID Vault Extension backend.

Runs on port 8001 alongside the existing static server on port 8000.
Handles: user auth, vault CRUD, Pinata IPFS uploads.

Usage:
    cd backend
    uvicorn main:app --reload --port 8001
"""

import os
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv

load_dotenv()

from database import init_db
from routes.auth import router as auth_router
from routes.vault import router as vault_router


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator:
    """Initialize database tables on startup."""
    init_db()
    print("  [DB] Tables initialized")
    yield


app = FastAPI(
    title="FortressID Vault API",
    description="Backend API for the FortressID browser extension. "
                "Handles auth, encrypted vault storage on IPFS via Pinata.",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS — allow extension and localhost origins
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8000",        # FortressID web app
        "http://localhost:8001",        # This backend (swagger UI)
        "http://127.0.0.1:8000",
        "http://127.0.0.1:8001",
        "chrome-extension://*",         # Chrome extension
        "moz-extension://*",            # Firefox extension
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register route modules
app.include_router(auth_router)
app.include_router(vault_router)


@app.get("/")
def root() -> dict:
    """Health check endpoint."""
    pinata_configured = bool(os.getenv("PINATA_JWT") or
                             (os.getenv("PINATA_API_KEY") and os.getenv("PINATA_API_SECRET")))
    return {
        "service": "FortressID Vault API",
        "version": "1.0.0",
        "status": "running",
        "pinata": "configured" if pinata_configured else "local fallback",
        "docs": "/docs",
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8001, reload=True)
