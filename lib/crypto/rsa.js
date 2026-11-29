const crypto = require("crypto");

const MIN_MODULUS_LENGTH = 2048;

/**
 * Validates and parses an RSA public key in PEM format.
 * Strictly rejects any input containing private key material.
 * 
 * @param {string|Buffer} pemString 
 * @returns {crypto.KeyObject} Validated KeyObject
 */
function validatePublicKeyPem(pemString) {
  if (!pemString) {
    throw new Error("ChronoSeal: public key PEM cannot be empty");
  }

  const str = Buffer.isBuffer(pemString) ? pemString.toString("utf8") : String(pemString);

  // Security check: Never accept private key material
  if (/PRIVATE\s+KEY/i.test(str)) {
    throw new Error("ChronoSeal: input contains private key material; strictly rejected");
  }

  let keyObj;
  try {
    keyObj = crypto.createPublicKey(str);
  } catch (err) {
    throw new Error(`ChronoSeal: failed to parse public key PEM: ${err.message}`);
  }

  if (keyObj.asymmetricKeyType !== "rsa") {
    throw new Error(`ChronoSeal: key must be an RSA key, got: ${keyObj.asymmetricKeyType}`);
  }

  const modulusLength = keyObj.asymmetricKeyDetails ? keyObj.asymmetricKeyDetails.modulusLength : 0;
  if (modulusLength < MIN_MODULUS_LENGTH) {
    throw new Error(`ChronoSeal: RSA modulus length must be at least ${MIN_MODULUS_LENGTH} bits, got ${modulusLength}`);
  }

  return keyObj;
}

/**
 * Encrypts a payload to an RSA public key using RSA-OAEP with SHA-256 and an OAEP label.
 * 
 * @param {string|Buffer|crypto.KeyObject} publicKeyPem Target recipient's public key
 * @param {Buffer|string} bytes Payload bytes to encrypt
 * @param {Buffer|string} label Cryptographic OAEP label binding paperId and context
 * @returns {Buffer} RSA-OAEP ciphertext buffer
 */
function encryptTo(publicKeyPem, bytes, label) {
  const keyObj = (publicKeyPem && typeof publicKeyPem.export === "function")
    ? publicKeyPem
    : validatePublicKeyPem(publicKeyPem);

  const bytesBuf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes, "utf8");
  const labelBuf = Buffer.isBuffer(label) ? label : Buffer.from(String(label), "utf8");

  try {
    return crypto.publicEncrypt(
      {
        key: keyObj,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
        oaepLabel: labelBuf,
      },
      bytesBuf
    );
  } catch (err) {
    throw new Error(`ChronoSeal: RSA-OAEP encryption failed: ${err.message}`);
  }
}

/**
 * Decrypts an RSA-OAEP ciphertext with a private key, verifying the OAEP label.
 * 
 * @param {string|Buffer|crypto.KeyObject} privateKey Recipient's private key
 * @param {Buffer} ciphertext Ciphertext buffer
 * @param {Buffer|string} label Cryptographic OAEP label binding paperId and context
 * @returns {Buffer} Decrypted plaintext buffer
 */
function decryptWith(privateKey, ciphertext, label) {
  if (!Buffer.isBuffer(ciphertext)) {
    throw new Error("ChronoSeal: ciphertext must be a Buffer");
  }

  const labelBuf = Buffer.isBuffer(label) ? label : Buffer.from(String(label), "utf8");

  try {
    return crypto.privateDecrypt(
      {
        key: privateKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: "sha256",
        oaepLabel: labelBuf,
      },
      ciphertext
    );
  } catch (err) {
    throw new Error(`ChronoSeal: RSA-OAEP decryption failed: ${err.message}`);
  }
}

module.exports = {
  MIN_MODULUS_LENGTH,
  validatePublicKeyPem,
  encryptTo,
  decryptWith,
};

