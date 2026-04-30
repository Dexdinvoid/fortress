"""
vault — FortressID Decentralized Storage Module

Provides erasure coding, VRF-based node endorsement, and
simulated Kademlia DHT distribution for encrypted vault data.
"""

from .vault_router import (
    Node,
    encode_ciphertext,
    decode_fragments,
    compute_vrf,
    should_endorse,
    distribute_to_vault,
)

__all__ = [
    "Node",
    "encode_ciphertext",
    "decode_fragments",
    "compute_vrf",
    "should_endorse",
    "distribute_to_vault",
]
