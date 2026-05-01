/**
 * utils/ipfs.js — IPFS gateway fetch with fallback chain.
 *
 * Read-only — no Pinata JWT, no upload capability.
 * All uploads go through the backend API to protect the JWT.
 */

const IPFS_GATEWAYS = [
  'https://gateway.pinata.cloud/ipfs/',
  'https://dweb.link/ipfs/',
  'https://ipfs.io/ipfs/',
];

/**
 * Fetch an encrypted blob from IPFS by CID.
 *
 * Tries multiple gateways in order until one responds.
 *
 * @param {string} cid - IPFS content hash.
 * @returns {Promise<string>} The encrypted blob text.
 * @throws If all gateways fail.
 */
async function fetchFromIPFS(cid) {
  for (const gateway of IPFS_GATEWAYS) {
    try {
      const res = await fetch(gateway + cid, { signal: AbortSignal.timeout(10000) });
      if (res.ok) return await res.text();
    } catch (_) {
      continue;
    }
  }
  throw new Error('Failed to fetch from all IPFS gateways for CID: ' + cid);
}
