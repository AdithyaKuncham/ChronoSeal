const crypto = require("crypto");

const CONTAINER_VERSION = 0x01;
const IV_LENGTH = 12; // Standard 96-bit IV for AES-GCM
const TAG_LENGTH = 16; // Standard 128-bit authentication tag
const KEY_LENGTH = 32; // 256-bit AES key
const PAPER_ID_LENGTH = 32; // 256-bit identifier
const AAD_PREFIX = Buffer.from("ChronoSeal/v1", "utf8");

/**
 * Normalizes a 32-byte paperId from Buffer or hex string.
 * @param {Buffer|string} paperId 
 * @returns {Buffer} 32-byte Buffer
 */
function normalizePaperId(paperId) {
  if (typeof paperId === "string") {
    const cleanHex = paperId.startsWith("0x") ? paperId.slice(2) : paperId;
    if (cleanHex.length !== 64) {
      throw new Error(`ChronoSeal: paperId hex string must be 64 characters (32 bytes), got ${cleanHex.length}`);
    }
    return Buffer.from(cleanHex, "hex");
  }
  if (Buffer.isBuffer(paperId)) {
    if (paperId.length !== PAPER_ID_LENGTH) {
      throw new Error(`ChronoSeal: paperId buffer must be 32 bytes, got ${paperId.length}`);
    }
    return paperId;
  }
  throw new Error("ChronoSeal: paperId must be a Buffer or hex string");
}

/**
 * Encrypts a question paper into an authenticated container.
 * Layout: [1 byte version (0x01)] [12 bytes IV] [N bytes Ciphertext] [16 bytes Tag]
 * 
 * @param {Buffer|string} plaintext Question paper data.
 * @param {Buffer} K 32-byte symmetric AES key.
 * @param {Buffer|string} paperId 32-byte unique paper identifier.
 * @returns {Buffer} Formatted container buffer.
 */
function encryptPaper(plaintext, K, paperId) {
  const pBuf = Buffer.isBuffer(plaintext) ? plaintext : Buffer.from(plaintext, "utf8");
  if (pBuf.length === 0) {
    throw new Error("ChronoSeal: plaintext cannot be empty");
  }

  if (!Buffer.isBuffer(K) || K.length !== KEY_LENGTH) {
    throw new Error(`ChronoSeal: key K must be a 32-byte Buffer, got ${K ? K.length : typeof K}`);
  }

  const paperIdBuf = normalizePaperId(paperId);

  // Generate 12-byte CSPRNG IV
  const iv = crypto.randomBytes(IV_LENGTH);

  // AAD binds protocol version and exact paperId to prevent ciphertext substitution
  const aad = Buffer.concat([AAD_PREFIX, paperIdBuf]);

  const cipher = crypto.createCipheriv("aes-256-gcm", K, iv);
  cipher.setAAD(aad);

  const ciphertext = Buffer.concat([cipher.update(pBuf), cipher.final()]);
  const tag = cipher.getAuthTag();

  return Buffer.concat([
    Buffer.from([CONTAINER_VERSION]),
    iv,
    ciphertext,
    tag,
  ]);
}

/**
 * Decrypts a question paper container and verifies integrity.
 * 
 * @param {Buffer} container Formatted container buffer.
 * @param {Buffer} K 32-byte symmetric AES key.
 * @param {Buffer|string} paperId 32-byte unique paper identifier.
 * @returns {Buffer} Decrypted question paper plaintext.
 */
function decryptPaper(container, K, paperId) {
  if (!Buffer.isBuffer(container)) {
    throw new Error("ChronoSeal: container must be a Buffer");
  }

  const minLength = 1 + IV_LENGTH + TAG_LENGTH;
  if (container.length < minLength) {
    throw new Error(`ChronoSeal: container truncated, minimum length is ${minLength} bytes, got ${container.length}`);
  }

  const version = container[0];
  if (version !== CONTAINER_VERSION) {
    throw new Error(`ChronoSeal: unknown container version 0x${version.toString(16)}, expected 0x01`);
  }

  if (!Buffer.isBuffer(K) || K.length !== KEY_LENGTH) {
    throw new Error(`ChronoSeal: key K must be a 32-byte Buffer, got ${K ? K.length : typeof K}`);
  }

  const paperIdBuf = normalizePaperId(paperId);
  const aad = Buffer.concat([AAD_PREFIX, paperIdBuf]);

  const iv = container.subarray(1, 1 + IV_LENGTH);
  const tag = container.subarray(container.length - TAG_LENGTH);
  const ciphertext = container.subarray(1 + IV_LENGTH, container.length - TAG_LENGTH);

  const decipher = crypto.createDecipheriv("aes-256-gcm", K, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);

  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch (err) {
    throw new Error(`ChronoSeal: decryption failed: ${err.message}`);
  }
}

module.exports = {
  CONTAINER_VERSION,
  IV_LENGTH,
  TAG_LENGTH,
  KEY_LENGTH,
  PAPER_ID_LENGTH,
  normalizePaperId,
  encryptPaper,
  decryptPaper,
};
