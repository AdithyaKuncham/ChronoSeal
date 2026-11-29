const crypto = require("crypto");

const KEY_LENGTH = 32; // 256-bit key

/**
 * Generates fresh 32-byte symmetric key K, random factor K1, and computes K2 = K XOR K1.
 * @returns {{ K: Buffer, K1: Buffer, K2: Buffer }}
 */
function generateKeys() {
  const K = crypto.randomBytes(KEY_LENGTH);
  const K1 = crypto.randomBytes(KEY_LENGTH);
  const K2 = Buffer.alloc(KEY_LENGTH);

  for (let i = 0; i < KEY_LENGTH; i++) {
    K2[i] = K[i] ^ K1[i];
  }

  return { K, K1, K2 };
}

/**
 * Reconstructs symmetric key K = K1 XOR K2.
 * @param {Buffer} K1 
 * @param {Buffer} K2 
 * @returns {Buffer} Reconstructed K
 */
function combine(K1, K2) {
  if (!Buffer.isBuffer(K1) || !Buffer.isBuffer(K2)) {
    throw new Error("ChronoSeal: K1 and K2 must both be Buffers");
  }

  if (K1.length !== KEY_LENGTH || K2.length !== KEY_LENGTH) {
    throw new Error(`ChronoSeal: K1 and K2 must be exactly ${KEY_LENGTH} bytes each (got K1: ${K1.length}, K2: ${K2.length})`);
  }

  const K = Buffer.alloc(KEY_LENGTH);
  for (let i = 0; i < KEY_LENGTH; i++) {
    K[i] = K1[i] ^ K2[i];
  }

  return K;
}

/**
 * Best-effort zeroization helper for in-memory secret buffers.
 * Note: JavaScript runtimes cannot strictly guarantee garbage collector memory zeroization.
 * @param {Buffer} buf 
 */
function zeroBuffer(buf) {
  if (Buffer.isBuffer(buf)) {
    buf.fill(0);
  }
}

module.exports = {
  KEY_LENGTH,
  generateKeys,
  combine,
  zeroBuffer,
};
