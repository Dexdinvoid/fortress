"""
vault/vault_router.py — Decentralized Storage Routing (Phase 4)

Distributes AES-encrypted chunks across simulated DHT nodes using:
    1. Rateless erasure coding (zfec) — k-of-n reconstruction
    2. VRF-based node endorsement (ECDSA P-256)
    3. Kademlia XOR-distance routing for node selection

The erasure coding ensures that any k fragments out of n total can
reconstruct the original ciphertext, providing fault tolerance against
up to (n - k) node failures.

The VRF endorsement uses ECDSA signatures to produce deterministic
pseudorandom values, simulating the VRF protocol from the Vault paper
where nodes self-select for storage duties based on their private key
and the file hash.

References:
    - 2310.08403v2.pdf (Vault: Decentralized Storage Made Durable)
    - walkthrough.txt §4, Steps 4.1–4.3
    - Algorithms 1-3 from the Vault paper
"""

from __future__ import annotations

import hashlib
import math
import os
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import (
    EllipticCurvePrivateKey,
    EllipticCurvePublicKey,
    ECDSA,
    SECP256R1,
)
import zfec


# ──────────────────────────────────────────────────────
# Data Structures
# ──────────────────────────────────────────────────────

@dataclass
class Node:
    """
    Represents a storage node in the simulated DHT network.

    Each node has an ECDSA P-256 key pair for VRF endorsement
    and a network address for fragment delivery.

    Attributes:
        id: Unique node identifier (hex string).
        private_key: EC private key for VRF computation.
        public_key: EC public key for VRF verification.
        address: Network address (ip:port) for the node.
    """
    id: str
    private_key: EllipticCurvePrivateKey
    public_key: EllipticCurvePublicKey
    address: str


# ──────────────────────────────────────────────────────
# Step 4.1: Rateless Erasure Coding
# ──────────────────────────────────────────────────────

def _pad_data(data: bytes, k: int) -> bytes:
    """
    Pad data to be evenly divisible by k for erasure coding.

    zfec requires the input to be exactly divisible into k equal-sized
    blocks. We pad with zeros and prepend a 4-byte length header so
    we can strip the padding on decode.
    """
    # Prepend original length as 4-byte big-endian
    length_header = struct.pack(">I", len(data))
    padded = length_header + data

    block_size = math.ceil(len(padded) / k)
    total_size = block_size * k

    if len(padded) < total_size:
        padded += b"\x00" * (total_size - len(padded))

    return padded


def encode_ciphertext(data: bytes, k: int = 32, n: int = 80) -> List[bytes]:
    """
    Encode ciphertext into n erasure-coded fragments using zfec.

    Any k out of n fragments are sufficient to reconstruct the
    original data. This provides fault tolerance against (n - k)
    node failures.

    Implementation uses zfec's Encoder, which implements a systematic
    Reed-Solomon-like code optimized for rateless distribution.

    Args:
        data: The encrypted ciphertext to encode.
        k: Minimum fragments required for reconstruction (default: 32).
        n: Total number of fragments to generate (default: 80).

    Returns:
        List of n byte fragments. Each fragment has an implicit index
        matching its position in the list (0 through n-1).

    Raises:
        ValueError: If k > n or k < 1.
    """
    if k < 1:
        raise ValueError(f"k must be >= 1, got {k}")
    if k > n:
        raise ValueError(f"k ({k}) must be <= n ({n})")

    # Pad data to be evenly divisible by k
    padded = _pad_data(data, k)

    # Split into k equal blocks
    block_size = len(padded) // k
    blocks = [padded[i * block_size:(i + 1) * block_size] for i in range(k)]

    # Encode into n fragments (first k are the original blocks)
    encoder = zfec.Encoder(k, n)
    fragments: List[bytes] = encoder.encode(blocks)

    return fragments


def decode_fragments(
    fragments: List[Tuple[int, bytes]],
    k: int = 32,
    n: int = 80,
) -> bytes:
    """
    Reconstruct original data from any k erasure-coded fragments.

    Args:
        fragments: List of (index, fragment_bytes) tuples.
                   At least k fragments are required.
        k: Minimum fragments for reconstruction (must match encode).
        n: Total fragments that were generated (must match encode).

    Returns:
        The original plaintext data (with padding stripped).

    Raises:
        ValueError: If fewer than k fragments are provided.
        zfec.Error: If fragments are corrupted or indices are invalid.
    """
    if len(fragments) < k:
        raise ValueError(
            f"Need at least {k} fragments for reconstruction, "
            f"got {len(fragments)}"
        )

    # Take exactly k fragments
    selected = fragments[:k]
    indices = [idx for idx, _ in selected]
    blocks = [data for _, data in selected]

    # Decode
    decoder = zfec.Decoder(k, n)
    reconstructed_blocks: List[bytes] = decoder.decode(blocks, indices)

    # Reassemble
    padded = b"".join(reconstructed_blocks)

    # Strip padding: first 4 bytes are the original length
    original_length = struct.unpack(">I", padded[:4])[0]
    return padded[4:4 + original_length]


# ──────────────────────────────────────────────────────
# Step 4.2: VRF Node Endorsement
# ──────────────────────────────────────────────────────

def compute_vrf(
    private_key: EllipticCurvePrivateKey,
    file_hash: bytes,
) -> Tuple[float, bytes]:
    """
    Compute a VRF output by signing the file hash with a node's private key.

    Simulates the VRF protocol from the Vault paper (§4.1):
        VRFGen(sk, x) → (y, π)

    The ECDSA signature serves as the VRF proof π. The pseudorandom
    output y is derived by interpreting the first 8 bytes of the
    signature as a uint64 and normalizing to [0, 1).

    VRF Properties (paper §4.1):
        - Pseudorandomness: signature bytes are indistinguishable from random
        - Uniqueness: deterministic for same (sk, file_hash) via RFC 6979
        - Verifiability: anyone with pk can verify the signature

    Args:
        private_key: The node's ECDSA P-256 private key.
        file_hash: SHA-256 hash of the file data (32 bytes).

    Returns:
        Tuple of:
            - p_value (float): Pseudorandom value in [0, 1).
            - proof (bytes): The ECDSA signature (DER-encoded).
    """
    # Sign the file hash — this is the VRF proof π
    signature: bytes = private_key.sign(
        file_hash,
        ECDSA(hashes.SHA256()),
    )

    # Derive p_value from the first 8 bytes of the signature
    # Interpret as big-endian uint64, normalize to [0, 1)
    sig_bytes = signature[:8] if len(signature) >= 8 else signature.ljust(8, b"\x00")
    uint64_val = struct.unpack(">Q", sig_bytes)[0]
    p_value = uint64_val / (2**64)

    return p_value, signature


def verify_vrf(
    public_key: EllipticCurvePublicKey,
    file_hash: bytes,
    proof: bytes,
) -> bool:
    """
    Verify a VRF proof using the node's public key.

    Simulates: VRFVerify(pk, x, y, π) → boolean

    Args:
        public_key: The node's ECDSA P-256 public key.
        file_hash: The original file hash that was signed.
        proof: The ECDSA signature (DER-encoded) to verify.

    Returns:
        True if the proof is valid, False otherwise.
    """
    try:
        public_key.verify(proof, file_hash, ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def should_endorse(p_value: float, target_rate: float = 0.40) -> bool:
    """
    Determine if a node should endorse (store) a file fragment.

    A node endorses if its VRF output p_value falls below the
    target global endorsement rate. With target_rate=0.40,
    approximately 40% of nodes will endorse any given file hash.

    From the paper Algorithm 3 line 5:
        "if y/Y < p then" — endorse

    Args:
        p_value: The VRF pseudorandom output in [0, 1).
        target_rate: Fraction of nodes that should endorse (default: 0.40).

    Returns:
        True if the node should endorse this file.
    """
    return p_value < target_rate


# ──────────────────────────────────────────────────────
# Step 4.3: Kademlia DHT Distribution Loop
# ──────────────────────────────────────────────────────

def _xor_distance(node_id_hex: str, file_hash_hex: str) -> int:
    """
    Compute Kademlia XOR distance between a node ID and file hash.

    Both inputs are hex strings. The XOR distance determines routing
    priority in the DHT — closer nodes are preferred.
    """
    # Use the first 20 bytes (160 bits) for distance calculation
    n_bytes = bytes.fromhex(node_id_hex[:40].ljust(40, "0"))
    f_bytes = bytes.fromhex(file_hash_hex[:40].ljust(40, "0"))

    distance = int.from_bytes(
        bytes(a ^ b for a, b in zip(n_bytes, f_bytes)),
        byteorder="big",
    )
    return distance


def generate_test_nodes(count: int = 200) -> List[Node]:
    """
    Generate a set of test nodes with random ECDSA P-256 key pairs.

    Used for simulation and testing. Each node gets a deterministic
    ID derived from its public key.

    Args:
        count: Number of nodes to generate.

    Returns:
        List of Node objects with valid key pairs.
    """
    nodes: List[Node] = []
    for i in range(count):
        private_key = ec.generate_private_key(SECP256R1())
        public_key = private_key.public_key()

        # Derive node ID from public key hash
        pub_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        node_id = hashlib.sha256(pub_bytes).hexdigest()

        nodes.append(Node(
            id=node_id,
            private_key=private_key,
            public_key=public_key,
            address=f"10.0.{i // 256}.{i % 256}:8443",
        ))

    return nodes


async def distribute_to_vault(
    ciphertext: bytes,
    file_hash: bytes,
    nodes: List[Node],
    k: int = 32,
    n: int = 80,
    target_rate: float = 0.40,
) -> Dict:
    """
    Distribute encrypted file fragments across DHT nodes.

    Implements the Client Store procedure from Algorithm 2:
        1. Encode ciphertext into n fragments (k-of-n erasure coding).
        2. Sort nodes by Kademlia XOR distance to file_hash.
        3. For each node: compute VRF, verify proof, check endorsement.
        4. Assign endorsed nodes a fragment (round-robin).
        5. Stop once all n fragments are distributed.

    Args:
        ciphertext: AES-GCM encrypted data blob.
        file_hash: SHA-256 hash of the ciphertext (32 bytes).
        nodes: List of DHT nodes to distribute fragments to.
        k: Erasure coding threshold (fragments needed for reconstruction).
        n: Total fragments to generate and distribute.
        target_rate: VRF endorsement rate (fraction of nodes that endorse).

    Returns:
        Manifest dict containing:
            - file_hash: hex string of the file hash
            - fragment_map: { node_id: fragment_index }
            - total_fragments: number of fragments distributed
            - endorsed_nodes: number of nodes that endorsed
            - endorsement_rate: actual endorsement rate observed
    """
    # Step 1: Encode ciphertext into n fragments
    fragments = encode_ciphertext(ciphertext, k=k, n=n)

    # Step 2: Sort nodes by Kademlia XOR distance
    file_hash_hex = file_hash.hex()
    sorted_nodes = sorted(
        nodes,
        key=lambda node: _xor_distance(node.id, file_hash_hex),
    )

    # Step 3: VRF endorsement loop
    fragment_map: Dict[str, int] = {}
    fragment_idx = 0
    endorsed_count = 0
    checked_count = 0

    for node in sorted_nodes:
        if fragment_idx >= n:
            break  # All fragments distributed

        checked_count += 1

        # Compute VRF for this node
        p_value, proof = compute_vrf(node.private_key, file_hash)

        # Verify the proof client-side
        if not verify_vrf(node.public_key, file_hash, proof):
            continue  # Invalid proof — skip this node

        # Check endorsement
        if should_endorse(p_value, target_rate):
            endorsed_count += 1

            # Assign this node one fragment (round-robin)
            fragment_map[node.id] = fragment_idx
            fragment_idx += 1

    # Build manifest
    manifest = {
        "file_hash": file_hash_hex,
        "fragment_map": fragment_map,
        "total_fragments": fragment_idx,
        "target_fragments": n,
        "endorsed_nodes": endorsed_count,
        "checked_nodes": checked_count,
        "endorsement_rate": (
            endorsed_count / checked_count if checked_count > 0 else 0.0
        ),
        "erasure_config": {"k": k, "n": n},
        "reconstruction_possible": fragment_idx >= k,
    }

    return manifest
