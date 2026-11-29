const secrets = require("secrets.js-grempe");

const MIN_THRESHOLD = 2; // secrets.js-grempe requires k >= 2 (mismatch with contract allowing k >= 1)
const MAX_CUSTODIANS = 20; // Bound by ChronoSeal protocol contract MAX_CUSTODIANS
const SECRET_LENGTH = 32; // 256-bit secret (K2)

/**
 * Splits a 32-byte secret into n Shamir shares requiring threshold k.
 * @param {Buffer} secret 32-byte secret (K2)
 * @param {number} n Number of shares to generate (custodian count)
 * @param {number} k Threshold number of shares required to reconstruct
 * @returns {string[]} Array of n hex share strings
 */
function splitSecret(secret, n, k) {
  if (!Buffer.isBuffer(secret) || secret.length !== SECRET_LENGTH) {
    throw new Error(`ChronoSeal: secret must be a 32-byte Buffer, got ${secret ? secret.length : typeof secret}`);
  }

  if (typeof n !== "number" || typeof k !== "number" || !Number.isInteger(n) || !Number.isInteger(k)) {
    throw new Error("ChronoSeal: n and k must be integers");
  }

  if (k < MIN_THRESHOLD) {
    throw new Error(`ChronoSeal: Shamir threshold k must be at least ${MIN_THRESHOLD} (library requirement; contract allows 1)`);
  }

  if (k > n) {
    throw new Error(`ChronoSeal: threshold k (${k}) cannot exceed custodian count n (${n})`);
  }

  if (n > MAX_CUSTODIANS) {
    throw new Error(`ChronoSeal: custodian count n (${n}) exceeds maximum of ${MAX_CUSTODIANS}`);
  }

  const hexSecret = secret.toString("hex");
  return secrets.share(hexSecret, n, k);
}

/**
 * Combines an array of Shamir shares to reconstruct the secret.
 * Note: When given fewer than k shares, secrets.js-grempe does NOT throw;
 * it interpolates an incorrect value. It is the caller's / client's responsibility
 * to verify integrity of the reconstructed key via hash digest comparison.
 * 
 * @param {string[]} shares Array of share strings
 * @returns {Buffer} Reconstructed secret buffer
 */
function combineShares(shares) {
  if (!Array.isArray(shares) || shares.length === 0) {
    throw new Error("ChronoSeal: shares must be a non-empty array of share strings");
  }

  for (const s of shares) {
    if (typeof s !== "string" || s.trim().length === 0) {
      throw new Error("ChronoSeal: every share must be a non-empty string");
    }
  }

  const hex = secrets.combine(shares);
  return Buffer.from(hex, "hex");
}

module.exports = {
  MIN_THRESHOLD,
  MAX_CUSTODIANS,
  SECRET_LENGTH,
  splitSecret,
  combineShares,
};

