const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { ethers } = require("ethers");
const { encryptPaper, decryptPaper } = require("../crypto/container");
const { generateKeys, combine, zeroBuffer } = require("../crypto/keysplit");
const { splitSecret, combineShares } = require("../crypto/shamir");
const { validatePublicKeyPem, encryptTo } = require("../crypto/rsa");

const DEFAULT_MIN_LEAD_SECONDS = 60;
const DEFAULT_MAX_PAPER_SIZE_BYTES = 50 * 1024 * 1024; // 50 MB
const MAX_CUSTODIANS = 20;

/**
 * Safely writes content to a file via a temporary file and atomic rename.
 * Applies best-effort mode 0600 (read/write by owner only).
 * 
 * @param {string} targetPath 
 * @param {string|Buffer} content 
 */
function safeWriteFileAtomic(targetPath, content) {
  const dir = path.dirname(targetPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  const tempPath = `${targetPath}.${crypto.randomBytes(8).toString("hex")}.tmp`;
  fs.writeFileSync(tempPath, content);

  try {
    fs.chmodSync(tempPath, 0o600);
  } catch (err) {
    // Mode 0600 is best-effort on Windows
  }

  fs.renameSync(tempPath, targetPath);

  try {
    fs.chmodSync(targetPath, 0o600);
  } catch (err) {
    // Best-effort
  }
}

/**
 * Normalizes paperId string or hex into bytes32 hex string.
 * @param {string} paperIdString 
 * @returns {string} 0x-prefixed 64-char hex string (bytes32)
 */
function computePaperId(paperIdString) {
  if (typeof paperIdString !== "string") {
    throw new Error("ChronoSeal: paperIdString must be a string");
  }
  if (paperIdString.startsWith("0x") && paperIdString.length === 66) {
    return paperIdString;
  }
  return ethers.keccak256(ethers.toUtf8Bytes(paperIdString));
}

/**
 * Executes the complete owner preparation and registration flow in strict sequence.
 * 
 * @param {object} params
 * @param {object} params.config
 * @param {ethers.Signer} params.signer
 * @param {ethers.Contract} params.contract
 * @param {import("../ipfs/adapter").IpfsAdapter} params.ipfs
 * @param {string} [params.outDir]
 * @param {boolean} [params.resume]
 * @returns {Promise<object>} Run summary and manifest
 */
async function runOwnerFlow({ config, signer, contract, ipfs, outDir, resume = false }) {
  if (!config || typeof config !== "object") throw new Error("ChronoSeal: config object required");
  if (!signer) throw new Error("ChronoSeal: signer required");
  if (!contract) throw new Error("ChronoSeal: contract required");
  if (!ipfs) throw new Error("ChronoSeal: IPFS adapter required");

  const minLeadSeconds = typeof config.minLeadSeconds === "number" ? config.minLeadSeconds : DEFAULT_MIN_LEAD_SECONDS;
  const maxPaperSizeBytes = typeof config.maxPaperSizeBytes === "number" ? config.maxPaperSizeBytes : DEFAULT_MAX_PAPER_SIZE_BYTES;
  const resolvedOutDir = outDir || path.resolve(__dirname, "../../out");

  // Derive immutable paperId (bytes32)
  const paperId = computePaperId(config.paperIdString || config.paperId);
  const paperIdHex = paperId.slice(2).toLowerCase();
  const paperDir = path.join(resolvedOutDir, paperIdHex);
  const runStatePath = path.join(paperDir, "run-state.json");
  const manifestPath = path.join(paperDir, "manifest.json");
  const custodianPkgDir = path.join(paperDir, "custodian-packages");
  const centerPkgDir = path.join(paperDir, "center-packages");

  // =========================================================================
  // Guard Checks (Directory & On-Chain State)
  // =========================================================================
  let onChainPaper = null;
  let onChainActive = false;
  try {
    const p = await contract.getPaper(paperId);
    if (p && p.active) {
      onChainActive = true;
      onChainPaper = p;
    }
  } catch (err) {
    // Paper does not exist on-chain yet
    onChainActive = false;
  }

  let runState = null;
  if (onChainActive) {
    if (!resume) {
      throw new Error("ChronoSeal: paperId already registered on-chain. Cannot regenerate keys or overwrite without --resume.");
    }
    if (!fs.existsSync(runStatePath)) {
      throw new Error("ChronoSeal: resume failed: run-state.json is missing for already-registered paper.");
    }
    try {
      runState = JSON.parse(fs.readFileSync(runStatePath, "utf8"));
    } catch (err) {
      throw new Error(`ChronoSeal: resume failed: corrupted run-state.json: ${err.message}`);
    }
    if (runState.cid !== onChainPaper.cid || runState.fileHash !== onChainPaper.fileHash) {
      throw new Error("ChronoSeal: resume failed: local run-state CID/fileHash does not match on-chain record.");
    }
  } else if (fs.existsSync(paperDir) && !resume) {
    // If output directory already exists with files, refuse unless --resume is passed
    const existingFiles = fs.readdirSync(paperDir);
    if (existingFiles.length > 0) {
      throw new Error("ChronoSeal: output directory already exists. Pass --resume to continue an interrupted run.");
    }
  }

  if (resume && fs.existsSync(runStatePath) && !runState) {
    try {
      runState = JSON.parse(fs.readFileSync(runStatePath, "utf8"));
    } catch (err) {
      throw new Error(`ChronoSeal: corrupted run-state.json: ${err.message}`);
    }
  }

  // =========================================================================
  // Step 1: Client-Side Validation (Mirroring contract rules & Shamir limits)
  // All checks happen before any network upload or state-altering tx
  // =========================================================================
  const signerAddress = await signer.getAddress();
  const ownerRole = await contract.OWNER_ROLE();
  const hasOwnerRole = await contract.hasRole(ownerRole, signerAddress);
  if (!hasOwnerRole) {
    throw new Error(`ChronoSeal: signer (${signerAddress}) does not hold OWNER_ROLE`);
  }

  const custodians = config.custodians || [];
  const n = custodians.length;
  const k = config.threshold;

  if (typeof k !== "number" || k < 2) {
    throw new Error("ChronoSeal: threshold k must be at least 2 (Shamir library requirement; contract allows 1)");
  }
  if (k > n) {
    throw new Error(`ChronoSeal: threshold k (${k}) cannot exceed custodian count n (${n})`);
  }
  if (n > MAX_CUSTODIANS) {
    throw new Error(`ChronoSeal: custodian count n (${n}) exceeds MAX_CUSTODIANS (${MAX_CUSTODIANS})`);
  }

  const custodianRole = await contract.CUSTODIAN_ROLE();
  const seenCustodians = new Set();
  const seenCustodianKeys = new Set();
  const validatedCustodians = [];

  for (const c of custodians) {
    if (!c.address || !ethers.isAddress(c.address)) {
      throw new Error(`ChronoSeal: invalid custodian address: ${c.address}`);
    }
    const lower = c.address.toLowerCase();
    if (seenCustodians.has(lower)) {
      throw new Error(`ChronoSeal: duplicate custodian in list: ${c.address}`);
    }
    seenCustodians.add(lower);

    const holdsRole = await contract.hasRole(custodianRole, c.address);
    if (!holdsRole) {
      throw new Error(`ChronoSeal: account ${c.address} lacks CUSTODIAN_ROLE`);
    }

    const pem = c.publicKeyPem || (c.publicKeyPemPath ? fs.readFileSync(c.publicKeyPemPath, "utf8") : null);
    if (!pem) {
      throw new Error(`ChronoSeal: missing public key PEM for custodian ${c.address}`);
    }
    const keyObj = validatePublicKeyPem(pem);
    const keyDer = keyObj.export({ type: "spki", format: "der" }).toString("hex");
    if (seenCustodianKeys.has(keyDer)) {
      throw new Error(`ChronoSeal: duplicate custodian public key detected for ${c.address}`);
    }
    seenCustodianKeys.add(keyDer);

    validatedCustodians.push({
      address: c.address,
      publicKeyPem: pem,
      keyObj,
    });
  }

  const centers = config.centers || [];
  const centerRole = await contract.CENTER_ROLE();
  const seenCenters = new Set();
  const validatedCenters = [];

  for (const ctr of centers) {
    if (!ctr.address || !ethers.isAddress(ctr.address)) {
      throw new Error(`ChronoSeal: invalid center address: ${ctr.address}`);
    }
    const lower = ctr.address.toLowerCase();
    if (seenCenters.has(lower)) {
      throw new Error(`ChronoSeal: duplicate center in list: ${ctr.address}`);
    }
    seenCenters.add(lower);

    const holdsRole = await contract.hasRole(centerRole, ctr.address);
    if (!holdsRole) {
      throw new Error(`ChronoSeal: account ${ctr.address} lacks CENTER_ROLE`);
    }

    if (!ctr.endpoint || typeof ctr.endpoint !== "string" || ctr.endpoint.trim().length === 0) {
      throw new Error(`ChronoSeal: center ${ctr.address} has empty endpoint`);
    }

    const pem = ctr.publicKeyPem || (ctr.publicKeyPemPath ? fs.readFileSync(ctr.publicKeyPemPath, "utf8") : null);
    if (!pem) {
      throw new Error(`ChronoSeal: missing public key PEM for center ${ctr.address}`);
    }
    const keyObj = validatePublicKeyPem(pem);

    validatedCenters.push({
      address: ctr.address,
      publicKeyPem: pem,
      endpoint: ctr.endpoint.trim(),
      keyObj,
    });
  }

  // Validate timing
  const latestBlock = await contract.runner.provider.getBlock("latest");
  let targetReleaseTime;
  if (typeof config.releaseTime === "string" && config.releaseTime.startsWith("+")) {
    const delta = parseInt(config.releaseTime.slice(1), 10);
    targetReleaseTime = latestBlock.timestamp + delta;
  } else {
    targetReleaseTime = parseInt(config.releaseTime, 10);
  }

  if (targetReleaseTime <= latestBlock.timestamp + minLeadSeconds) {
    throw new Error(
      `ChronoSeal: releaseTime (${targetReleaseTime}) must be > current block timestamp (${latestBlock.timestamp}) + minLead (${minLeadSeconds}s)`
    );
  }

  // Paper content validation
  let paperBuffer;
  if (config.paperContent) {
    paperBuffer = Buffer.isBuffer(config.paperContent) ? config.paperContent : Buffer.from(config.paperContent);
  } else if (config.paperPath) {
    if (!fs.existsSync(config.paperPath)) {
      throw new Error(`ChronoSeal: paper file not found at ${config.paperPath}`);
    }
    paperBuffer = fs.readFileSync(config.paperPath);
  } else {
    throw new Error("ChronoSeal: paperPath or paperContent must be provided");
  }

  if (paperBuffer.length === 0) {
    throw new Error("ChronoSeal: paper content cannot be empty");
  }
  if (paperBuffer.length > maxPaperSizeBytes) {
    throw new Error(`ChronoSeal: paper size (${paperBuffer.length} bytes) exceeds maximum (${maxPaperSizeBytes} bytes)`);
  }

  // =========================================================================
  // Steps 2 - 6: Key Generation, Encryption, Self-Check, and Package Persistence
  // Only executed if not resuming an already-registered or already-packaged state
  // =========================================================================
  let containerBuffer = null;
  let fileHashHex = runState ? runState.fileHash : null;
  let cid = runState ? runState.cid : null;

  if (!runState || runState.step === "VALIDATED") {
    // Step 2: Read paper; generate K, K1, K2; encrypt into container; compute H = SHA-256
    const { K, K1, K2 } = generateKeys();
    containerBuffer = encryptPaper(paperBuffer, K, paperId);
    const fileHashDigest = crypto.createHash("sha256").update(containerBuffer).digest();
    fileHashHex = `0x${fileHashDigest.toString("hex")}`;

    // Step 3: Shamir-split K2 into n shares (in custodian list order)
    const shares = splitSecret(K2, n, k);

    // Step 4: Encrypt each share to its custodian's public key, and K1 to each center's public key
    const paperIdBuf = Buffer.from(paperId.slice(2), "hex");
    const custodianLabel = Buffer.concat([Buffer.from("ChronoSeal/v1/custodian-share/", "utf8"), paperIdBuf]);
    const centerLabel = Buffer.concat([Buffer.from("ChronoSeal/v1/center-k1/", "utf8"), paperIdBuf]);

    const encryptedCustodianShares = [];
    for (let i = 0; i < n; i++) {
      const shareUtf8 = Buffer.from(shares[i], "utf8");
      const encShare = encryptTo(validatedCustodians[i].keyObj, shareUtf8, custodianLabel);
      encryptedCustodianShares.push(encShare);
    }

    const encryptedCenterK1List = [];
    for (let j = 0; j < validatedCenters.length; j++) {
      const encK1 = encryptTo(validatedCenters[j].keyObj, K1, centerLabel);
      encryptedCenterK1List.push(encK1);
    }

    // Step 5: Self-check in memory (Rebuild K2 from k shares, compute K, decrypt container, compare SHA-256)
    const testK2 = combineShares(shares.slice(0, k));
    const testK = combine(K1, testK2);
    const decryptedSelf = decryptPaper(containerBuffer, testK, paperId);
    const originalHash = crypto.createHash("sha256").update(paperBuffer).digest();
    const selfHash = crypto.createHash("sha256").update(decryptedSelf).digest();
    if (!originalHash.equals(selfHash)) {
      throw new Error("ChronoSeal: in-memory self-check failed; decrypted plaintext does not match original paper");
    }

    // Best-effort zeroization of transient sensitive buffers
    zeroBuffer(K);
    zeroBuffer(K1);
    zeroBuffer(K2);
    zeroBuffer(testK2);
    zeroBuffer(testK);

    // Step 6: Write packages to disk BEFORE registering on-chain
    // Atomic writes with mode 0600
    for (let i = 0; i < n; i++) {
      const pkgPath = path.join(custodianPkgDir, `custodian-${validatedCustodians[i].address.toLowerCase()}.json`);
      const pkgContent = JSON.stringify(
        {
          paperId,
          custodian: validatedCustodians[i].address,
          encryptedShare: encryptedCustodianShares[i].toString("base64"),
          oaepLabel: custodianLabel.toString("utf8"),
          createdAt: new Date().toISOString(),
        },
        null,
        2
      );
      safeWriteFileAtomic(pkgPath, pkgContent);
    }

    for (let j = 0; j < validatedCenters.length; j++) {
      const pkgPath = path.join(centerPkgDir, `center-${validatedCenters[j].address.toLowerCase()}.json`);
      const pkgContent = JSON.stringify(
        {
          paperId,
          center: validatedCenters[j].address,
          encryptedK1: encryptedCenterK1List[j].toString("base64"),
          endpoint: validatedCenters[j].endpoint,
          oaepLabel: centerLabel.toString("utf8"),
          createdAt: new Date().toISOString(),
        },
        null,
        2
      );
      safeWriteFileAtomic(pkgPath, pkgContent);
    }

    runState = {
      paperId,
      fileHash: fileHashHex,
      cid: null,
      releaseTime: targetReleaseTime,
      threshold: k,
      custodianCount: n,
      custodians: validatedCustodians.map((c) => c.address),
      centers: validatedCenters.map((c) => c.address),
      step: "PACKAGES_PERSISTED",
      authorizedCenters: [],
      txHashes: {},
    };
    safeWriteFileAtomic(runStatePath, JSON.stringify(runState, null, 2));
  }

  // =========================================================================
  // Step 7: Upload Container to IPFS, fetch back, and verify SHA-256 == H
  // =========================================================================
  if (!runState.cid) {
    if (!containerBuffer) {
      // If resuming and containerBuffer not in memory, re-read and re-encrypt?
      // Since container is uploaded once, if packages were persisted we encrypt again with fresh IV
      // or we persist container. Encrypt container with keys already zeroed?
      // Thus containerBuffer must be preserved until upload completes.
      throw new Error("ChronoSeal: cannot resume prior to IPFS upload without local ciphertext container");
    }

    cid = await ipfs.add(containerBuffer);
    const fetched = await ipfs.get(cid);
    const fetchedHash = `0x${crypto.createHash("sha256").update(fetched).digest("hex")}`;
    if (fetchedHash !== fileHashHex) {
      throw new Error(`ChronoSeal: IPFS integrity check failed: fetched hash (${fetchedHash}) != expected (${fileHashHex})`);
    }

    runState.cid = cid;
    runState.step = "UPLOADED";
    safeWriteFileAtomic(runStatePath, JSON.stringify(runState, null, 2));
  } else {
    cid = runState.cid;
  }

  // =========================================================================
  // Step 8: Register Paper On-Chain
  // =========================================================================
  if (!onChainActive && runState.step !== "REGISTERED" && runState.step !== "COMPLETED") {
    const custodianAddrs = validatedCustodians.map((c) => c.address);
    const tx = await contract
      .connect(signer)
      .registerPaper(paperId, cid, fileHashHex, targetReleaseTime, k, custodianAddrs);
    const receipt = await tx.wait();

    runState.step = "REGISTERED";
    runState.txHashes.registerPaper = receipt.hash;
    runState.registerBlockNumber = receipt.blockNumber;
    safeWriteFileAtomic(runStatePath, JSON.stringify(runState, null, 2));
  }

  // =========================================================================
  // Step 9: Authorize Centers On-Chain (Idempotent; checks T < releaseTime)
  // =========================================================================
  const authorizedSoFar = new Set(runState.authorizedCenters || []);
  const skippedCenters = [];
  const newlyAuthorized = [];

  for (const center of validatedCenters) {
    if (authorizedSoFar.has(center.address.toLowerCase())) {
      continue;
    }

    // Check if already authorized on-chain (idempotent)
    try {
      const centerInfo = await contract.getCenterInfo(paperId, center.address);
      if (centerInfo && centerInfo.authorized) {
        authorizedSoFar.add(center.address.toLowerCase());
        continue;
      }
    } catch (err) {
      // Query failed or not authorized
    }

    // Check timing before each transaction
    const curBlock = await contract.runner.provider.getBlock("latest");
    if (curBlock.timestamp >= targetReleaseTime) {
      // Release time reached! Contract will revert if we call authorizeCenter now
      skippedCenters.push({
        center: center.address,
        reason: `Release time T (${targetReleaseTime}) reached at block ${curBlock.number} (timestamp ${curBlock.timestamp})`,
      });
      break;
    }

    const tx = await contract
      .connect(signer)
      .authorizeCenter(paperId, center.address, center.publicKeyPem, center.endpoint);
    const receipt = await tx.wait();

    authorizedSoFar.add(center.address.toLowerCase());
    newlyAuthorized.push(center.address);
    runState.authorizedCenters = Array.from(authorizedSoFar);
    runState.txHashes[`authorize_${center.address.toLowerCase()}`] = receipt.hash;
    safeWriteFileAtomic(runStatePath, JSON.stringify(runState, null, 2));
  }

  // =========================================================================
  // Step 10: Write Manifest (Public metadata only, NO secrets)
  // =========================================================================
  const manifest = {
    paperId,
    paperIdString: config.paperIdString || null,
    cid,
    fileHash: fileHashHex,
    releaseTime: targetReleaseTime,
    threshold: k,
    custodianCount: n,
    custodians: validatedCustodians.map((c) => c.address),
    authorizedCenters: Array.from(authorizedSoFar),
    skippedCenters,
    txHashes: runState.txHashes,
    registerBlockNumber: runState.registerBlockNumber || null,
    completedAt: new Date().toISOString(),
  };

  safeWriteFileAtomic(manifestPath, JSON.stringify(manifest, null, 2));

  runState.step = "COMPLETED";
  safeWriteFileAtomic(runStatePath, JSON.stringify(runState, null, 2));

  return manifest;
}

module.exports = {
  DEFAULT_MIN_LEAD_SECONDS,
  DEFAULT_MAX_PAPER_SIZE_BYTES,
  computePaperId,
  safeWriteFileAtomic,
  runOwnerFlow,
};
