/**
 * ChronoSeal Exam Center Reconstruction Engine
 *
 * Implements Feature F9 (hash integrity verification) and cryptographic reconstruction:
 * 1. Enforces release time gating (latestBlock.timestamp >= T).
 * 2. Decrypts pre-distributed center package to recover K1.
 * 3. Decrypts collected custodian shares to recover Shamir share strings.
 * 4. Fetches ciphertext container from IPFS adapter.
 * 5. Strictly validates SHA-256(container) === onChain.fileHash BEFORE decryption.
 * 6. Employs combinatorial subset search over received shares to tolerate up to (m - k) corrupt shares.
 * 7. Decrypts AES-256-GCM container bound to AAD "ChronoSeal/v1" + paperId.
 * 8. Atomically writes recovered plaintext to disk.
 * 9. Wipes all intermediate key material from memory (zeroBuffer).
 */

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { decryptWith } = require("../crypto/rsa");
const { combineShares } = require("../crypto/shamir");
const { combine, zeroBuffer } = require("../crypto/keysplit");
const { decryptPaper } = require("../crypto/container");

const DEFAULT_MAX_CONTAINER_BYTES = 50 * 1024 * 1024; // 50 MB bound

/**
 * Generates combinations of size k from array arr, capped at maxCount (default: 200).
 * 
 * SUBSET GENERATION ORDER:
 * Combinations are yielded in deterministic lexicographic order by index via recursive backtracking:
 * e.g. For array [0, 1, 2, 3, 4] with k=3, the order is:
 *   1: [0, 1, 2], 2: [0, 1, 3], 3: [0, 1, 4], 4: [0, 2, 3], 5: [0, 2, 4],
 *   6: [0, 3, 4], 7: [1, 2, 3], 8: [1, 2, 4], 9: [1, 3, 4], 10: [2, 3, 4]
 * Consequently, if a corrupted share resides at an earlier position (e.g. index 0),
 * all combinations containing index 0 fail first (C(n-1, k-1) attempts), requiring the search
 * to advance until the first combination composed exclusively of honest shares is reached.
 */
function getCombinations(arr, k, maxCount = 200) {
  const result = [];
  function backtrack(start, current) {
    if (result.length >= maxCount) return;
    if (current.length === k) {
      result.push([...current]);
      return;
    }
    for (let i = start; i < arr.length; i++) {
      current.push(arr[i]);
      backtrack(i + 1, current);
      current.pop();
    }
  }
  backtrack(0, []);
  return result;
}

/**
 * Reconstructs the question paper at the exam center.
 */
async function reconstructPaper(options) {
  const {
    paperId,
    rsaPrivateKeyPem,
    centerK1Package,
    shares,
    contract,
    ipfs,
    outFilePath,
    maxSubsetAttempts = 200,
    maxContainerBytes = DEFAULT_MAX_CONTAINER_BYTES
  } = options;

  if (!paperId) throw new Error("ChronoSeal: missing paperId for reconstruction");
  if (!rsaPrivateKeyPem) throw new Error("ChronoSeal: missing center RSA private key");
  if (!centerK1Package) throw new Error("ChronoSeal: missing center K1 package");
  if (!shares || !Array.isArray(shares)) throw new Error("ChronoSeal: missing or invalid shares array");
  if (!contract) throw new Error("ChronoSeal: missing contract instance");
  if (!ipfs) throw new Error("ChronoSeal: missing IPFS adapter");

  // 1. Check on-chain paper status and parameters
  let onChainPaper;
  try {
    onChainPaper = await contract.getPaper(paperId);
  } catch (err) {
    throw new Error(`ChronoSeal: paper ${paperId} does not exist on-chain (${err.message})`);
  }

  if (!onChainPaper.active) {
    throw new Error(`ChronoSeal: paper ${paperId} is inactive on-chain`);
  }

  const k = Number(onChainPaper.threshold);
  const releaseTime = Number(onChainPaper.releaseTime);

  // 2. Early threshold validation
  if (shares.length < k) {
    throw new Error(
      `ChronoSeal: insufficient shares received (${shares.length} < threshold k=${k})`
    );
  }

  // 3. Enforce release time gating (latest mined block timestamp >= T)
  const provider = contract.runner?.provider || contract.provider;
  if (!provider) {
    throw new Error("ChronoSeal: contract provider unavailable for timestamp check");
  }

  const latestBlock = await provider.getBlock("latest");
  if (!latestBlock) {
    throw new Error("ChronoSeal: unable to query latest block from provider");
  }

  if (latestBlock.timestamp < releaseTime) {
    throw new Error(
      `ChronoSeal: cannot reconstruct before release time T (chain time ${latestBlock.timestamp} < T ${releaseTime})`
    );
  }

  // 4. Decrypt K1 factor
  const k1CiphertextBase64 = centerK1Package.encryptedK1 || centerK1Package.k1Ciphertext;
  if (!k1CiphertextBase64) {
    throw new Error("ChronoSeal: center K1 package missing encryptedK1 ciphertext");
  }

  const paperIdBuf = Buffer.from(paperId.replace(/^0x/, ""), "hex");
  const k1Label = Buffer.concat([
    Buffer.from("ChronoSeal/v1/center-k1/", "utf8"),
    paperIdBuf
  ]);

  let k1Buf;
  try {
    k1Buf = decryptWith(rsaPrivateKeyPem, Buffer.from(k1CiphertextBase64, "base64"), k1Label);
  } catch (err) {
    throw new Error(`ChronoSeal: failed to decrypt center K1 factor (${err.message})`);
  }

  if (k1Buf.length !== 32) {
    zeroBuffer(k1Buf);
    throw new Error(`ChronoSeal: decrypted K1 length invalid (expected 32 bytes, got ${k1Buf.length})`);
  }

  // 5. Fetch ciphertext container from IPFS
  let containerBuffer;
  try {
    containerBuffer = await ipfs.get(onChainPaper.cid);
  } catch (err) {
    zeroBuffer(k1Buf);
    throw new Error(`ChronoSeal: failed to fetch container from IPFS (CID: ${onChainPaper.cid}): ${err.message}`);
  }

  if (containerBuffer.length > maxContainerBytes) {
    zeroBuffer(k1Buf);
    throw new Error(
      `ChronoSeal: fetched container exceeds max allowed size (${containerBuffer.length} > ${maxContainerBytes} bytes)`
    );
  }

  // 6. Feature F9: Strictly verify container SHA-256 hash BEFORE decryption
  const containerHash = "0x" + crypto.createHash("sha256").update(containerBuffer).digest("hex");
  if (containerHash.toLowerCase() !== onChainPaper.fileHash.toLowerCase()) {
    zeroBuffer(k1Buf);
    throw new Error(
      `ChronoSeal: IPFS container SHA-256 hash mismatch! Expected ${onChainPaper.fileHash}, got ${containerHash}`
    );
  }

  // 7. Decrypt received shares
  const shareLabel = Buffer.concat([
    Buffer.from("ChronoSeal/v1/share-to-center/", "utf8"),
    paperIdBuf
  ]);
  const decryptedShares = [];

  for (const s of shares) {
    const rawCiphertextBase64 = s.shareCiphertext || s.ciphertext;
    if (!rawCiphertextBase64) continue;

    try {
      const shareBuf = decryptWith(rsaPrivateKeyPem, Buffer.from(rawCiphertextBase64, "base64"), shareLabel);
      const shareStr = shareBuf.toString("utf8").trim();
      zeroBuffer(shareBuf);

      if (shareStr) {
        decryptedShares.push({
          custodian: s.custodian,
          shareStr
        });
      }
    } catch (e) {
      // Corrupt or undecryptable share; skip candidate
      continue;
    }
  }

  if (decryptedShares.length < k) {
    zeroBuffer(k1Buf);
    throw new Error(
      `ChronoSeal: insufficient decryptable shares received (${decryptedShares.length} valid < threshold k=${k})`
    );
  }

  // 7. Combinatorial subset search for K2 reconstruction & AES-256-GCM decryption
  // Subsets are evaluated in deterministic lexicographic index order via recursive backtracking
  const candidateSubsets = getCombinations(decryptedShares, k, maxSubsetAttempts);

  let plaintextBuffer = null;
  let successfulSubset = null;

  try {
    for (const subset of candidateSubsets) {
      let k2Buf = null;
      let kBuf = null;
      try {
        const shareStrings = subset.map((s) => s.shareStr);
        k2Buf = combineShares(shareStrings);
        kBuf = combine(k1Buf, k2Buf);

        // Attempt AES-256-GCM decryption
        plaintextBuffer = decryptPaper(containerBuffer, kBuf, paperId);
        successfulSubset = subset.map((s) => s.custodian);
        break; // Successfully decrypted!
      } catch (err) {
        // Tag mismatch or polynomial mismatch on this subset; continue search
      } finally {
        if (k2Buf) zeroBuffer(k2Buf);
        if (kBuf) zeroBuffer(kBuf);
      }
    }
  } finally {
    zeroBuffer(k1Buf);
  }

  if (!plaintextBuffer) {
    throw new Error(
      `ChronoSeal: cryptographic reconstruction failed across all ${candidateSubsets.length} evaluated share subsets`
    );
  }

  // 8. Atomically persist recovered plaintext if outFilePath provided
  if (outFilePath) {
    const dir = path.dirname(outFilePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tempPath = `${outFilePath}.${crypto.randomBytes(8).toString("hex")}.tmp`;
    fs.writeFileSync(tempPath, plaintextBuffer);
    try {
      fs.chmodSync(tempPath, 0o600);
    } catch (e) {}
    fs.renameSync(tempPath, outFilePath);
  }

  return {
    paperId,
    plaintextBuffer,
    outFilePath: outFilePath || null,
    sharesEvaluated: decryptedShares.length,
    threshold: k,
    successfulSubset: successfulSubset ? [...successfulSubset] : null,
    reconstructedAt: Date.now()
  };
}

module.exports = {
  reconstructPaper,
  getCombinations
};
