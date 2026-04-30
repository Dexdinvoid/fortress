"""
app.py — FortressID Full Pipeline Demo (CLI)

Wires all 4 cryptographic phases together:
    Phase 2: Validate password entropy + HIBP breach check
    Phase 1: Hash the password with Argon2id
    Phase 3: Encrypt a file using AES-256-GCM
    Phase 4: Distribute encrypted chunks to simulated DHT nodes

Usage:
    python app.py --password "MyStr0ng!Pass#2026" --file requirements.txt
"""

from __future__ import annotations
import argparse, asyncio, hashlib, json, os, sys, time
from pathlib import Path

# Fix Windows console encoding for Unicode output
if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')


async def run_pipeline(password: str, file_path: str | None,
                       skip_breach: bool, node_count: int, entropy_score: int) -> None:
    print("\n" + "="*58)
    print("    FortressID - Production Cryptography Pipeline")
    print("=" * 58 + "\n")

    results: dict = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "phases": {}}

    # ── PHASE 2: PCWQ Validation ──
    print("--- PHASE 2: PCWQ Password Validation ---")
    from auth.password_validator import validate_password, is_compromised, WeakPasswordException

    breach_result = False
    if not skip_breach:
        print("  ⏳ Checking HIBP breach database...")
        try:
            breach_result = await is_compromised(password)
            print(f"  {'⛔ COMPROMISED' if breach_result else '✅ Not found'} in breach databases")
        except Exception as e:
            print(f"  ⚠️  Breach check failed: {e}")
    else:
        print("  ⏭️  Breach check skipped")

    print(f"  📊 Entropy score: {entropy_score}/4")
    try:
        if not skip_breach:
            await validate_password(password, entropy_score)
        print("  ✅ Password validation passed")
        validation_status = "PASSED"
    except WeakPasswordException as e:
        print(f"  ⚠️  {e}")
        validation_status = f"FAILED: {e.reason}"

    results["phases"]["pcwq"] = {"entropy_score": entropy_score,
                                  "compromised": breach_result, "status": validation_status}
    print()

    # ── PHASE 1: Argon2id Hashing ──
    print("--- PHASE 1: Argon2id Credential Hashing ---")
    from auth.password_hashing import hash_credential, verify_credential, DEFAULT_CONFIG

    print(f"  🔧 Config: m={DEFAULT_CONFIG.memory_cost}KiB t={DEFAULT_CONFIG.time_cost} p={DEFAULT_CONFIG.parallelism}")
    t0 = time.perf_counter()
    phc_hash = hash_credential(password)
    ht = time.perf_counter() - t0
    print(f"  ✅ Hash computed in {ht:.3f}s")
    print(f"  📝 PHC: {phc_hash[:60]}...")

    verified = verify_credential(password, phc_hash)
    wrong = verify_credential("wrong_password", phc_hash)
    print(f"  ✅ Verify correct={verified} wrong={wrong}")

    results["phases"]["argon2id"] = {"phc_hash": phc_hash, "time_s": round(ht, 4),
                                      "verify_ok": verified, "verify_wrong": wrong}
    print()

    # ── PHASE 3 & 4: File Encryption + Vault ──
    if file_path:
        fp = Path(file_path)
        if not fp.exists():
            print(f"  ❌ File not found: {file_path}\n")
        else:
            file_bytes = fp.read_bytes()
            print("--- PHASE 3: AES-256-GCM Encryption ---")
            print(f"  📄 {fp.name} ({len(file_bytes):,} bytes)")

            from crypto.file_crypto import encrypt_file, decrypt_file, clear_iv_cache
            key = hashlib.pbkdf2_hmac("sha256", password.encode(), os.urandom(16), 300_000, 32)
            aad = json.dumps({"filename": fp.name, "size": len(file_bytes)}).encode()

            t0 = time.perf_counter()
            blob = encrypt_file(file_bytes, key, aad)
            et = time.perf_counter() - t0
            print(f"  ✅ Encrypted in {et:.4f}s ({len(blob):,} bytes)")
            print(f"  🔑 IV: {blob[:12].hex()}")

            dec = decrypt_file(blob, key, aad)
            print(f"  ✅ Roundtrip: {'PASS' if dec == file_bytes else 'FAIL'}")
            clear_iv_cache()

            results["phases"]["aes_gcm"] = {"file": fp.name, "orig": len(file_bytes),
                                             "enc": len(blob), "time_s": round(et, 4)}
            print()

            print("--- PHASE 4: Vault DHT Distribution ---")
            from vault.vault_router import generate_test_nodes, distribute_to_vault
            from vault.vault_router import encode_ciphertext, decode_fragments

            print(f"  🌐 Generating {node_count} DHT nodes...")
            t0 = time.perf_counter()
            nodes = generate_test_nodes(node_count)
            print(f"  ✅ Nodes ready ({time.perf_counter()-t0:.2f}s)")

            fh = hashlib.sha256(blob).digest()
            print(f"  🔐 Hash: {fh.hex()[:40]}...")

            frags = encode_ciphertext(blob, k=32, n=80)
            print(f"  ✅ {len(frags)} fragments ({len(frags[0]):,} bytes each)")

            indexed = [(i, f) for i, f in enumerate(frags[:32])]
            recon = decode_fragments(indexed, k=32, n=80)
            print(f"  ✅ EC roundtrip: {'PASS' if recon == blob else 'FAIL'}")

            print("  ⏳ VRF endorsement distribution...")
            t0 = time.perf_counter()
            manifest = await distribute_to_vault(blob, fh, nodes, k=32, n=80)
            dt = time.perf_counter() - t0

            print(f"  ✅ Done in {dt:.2f}s")
            print(f"  📊 Endorsed: {manifest['endorsed_nodes']}/{manifest['checked_nodes']}")
            print(f"  📊 Fragments: {manifest['total_fragments']}/{manifest['target_fragments']}")
            print(f"  📊 Rate: {manifest['endorsement_rate']:.2%}")
            print(f"  📊 Reconstructable: {'YES' if manifest['reconstruction_possible'] else 'NO'}")

            results["phases"]["vault"] = {
                "fragments": manifest["total_fragments"],
                "endorsed": manifest["endorsed_nodes"],
                "rate": round(manifest["endorsement_rate"], 4),
                "reconstructable": manifest["reconstruction_possible"],
            }
    else:
        print("  ⏭️  No file — skipping Phases 3 & 4")

    print("\n" + "="*58)
    print("                   PIPELINE MANIFEST")
    print("=" * 58)
    print(json.dumps(results, indent=2, default=str))
    print("\n✅ FortressID pipeline complete.")


def main() -> None:
    p = argparse.ArgumentParser(description="FortressID Pipeline Demo")
    p.add_argument("--password", "-p", type=str)
    p.add_argument("--file", "-f", type=str)
    p.add_argument("--skip-breach", action="store_true")
    p.add_argument("--nodes", type=int, default=200)
    p.add_argument("--entropy-score", type=int, default=4)
    args = p.parse_args()

    password = args.password
    if not password:
        import getpass
        password = getpass.getpass("Enter master password: ")
    if not password:
        print("❌ No password."); sys.exit(1)

    file_path = args.file
    if not file_path:
        file_path = input("File path (Enter to skip): ").strip() or None

    asyncio.run(run_pipeline(password, file_path, args.skip_breach, args.nodes, args.entropy_score))


if __name__ == "__main__":
    main()
