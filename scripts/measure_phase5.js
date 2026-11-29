/**
 * ChronoSeal Phase 5 Preliminary Benchmark Script
 * 
 * Measures:
 * 1. Push receive latency: HTTP request dispatch to 200 response time.
 * 2. Reconstruction latency: end-to-end and component breakdown (RSA-OAEP, Shamir, SHA-256, AES-256-GCM).
 * 3. Disk write latency: atomic file persistence time.
 * 4. Paper size scaling: reconstruction latency across various paper sizes (10 KB, 100 KB, 1 MB, 5 MB).
 * 
 * Label: "Phase 5 preliminary, local, config: Node <version>, Paris EVM"
 */

const fs = require("fs");
const path = require("path");
const http = require("http");
const crypto = require("crypto");
const hre = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

const { runOwnerFlow } = require("../lib/owner/flow");
const { MockIpfsAdapter } = require("../lib/ipfs/mock");
const { CenterService } = require("../lib/center/service");
const { reconstructPaper } = require("../lib/center/reconstruct");
const { computeShareDigest } = require("../lib/custodian/client");
const { encryptTo, decryptWith } = require("../lib/crypto/rsa");
const { combineShares } = require("../lib/crypto/shamir");
const { combine } = require("../lib/crypto/keysplit");
const { decryptPaper } = require("../lib/crypto/container");

function generateRsaKeyPair() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });
}

function makeCustodianLabel(paperId) {
  return Buffer.concat([
    Buffer.from("ChronoSeal/v1/custodian-share/", "utf8"),
    Buffer.from(paperId.replace(/^0x/, ""), "hex")
  ]);
}

function makeShareToCenterLabel(paperId) {
  return Buffer.concat([
    Buffer.from("ChronoSeal/v1/share-to-center/", "utf8"),
    Buffer.from(paperId.replace(/^0x/, ""), "hex")
  ]);
}

function stats(values) {
  if (!values.length) return { min: 0, max: 0, mean: 0, median: 0, std: 0 };
  const sorted = [...values].sort((a, b) => a - b);
  const min = sorted[0];
  const max = sorted[sorted.length - 1];
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const mean = sum / sorted.length;
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 !== 0 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  const variance = sorted.reduce((acc, v) => acc + Math.pow(v - mean, 2), 0) / sorted.length;
  const std = Math.sqrt(variance);
  return { min, max, mean, median, std };
}

function postJson(url, payload) {
  const parsed = new URL(url);
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  return new Promise((resolve, reject) => {
    const t0 = process.hrtime.bigint();
    const req = http.request({
      hostname: parsed.hostname,
      port: parsed.port,
      path: parsed.pathname,
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Content-Length": body.length
      }
    }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const t1 = process.hrtime.bigint();
        const durationMs = Number(t1 - t0) / 1e6;
        const resBody = Buffer.concat(chunks).toString("utf8");
        resolve({ statusCode: res.statusCode, body: resBody, durationMs });
      });
    });
    req.on("error", reject);
    req.write(body);
    req.end();
  });
}

async function runBenchmarks() {
  console.log("=================================================================");
  console.log("          ChronoSeal Phase 5 Preliminary Benchmarks              ");
  console.log("=================================================================");

  const nodeVersion = process.version;
  const evmVersion = hre.config.solidity?.compilers?.[0]?.settings?.evmVersion || "paris";
  const outputLines = [];

  const addLine = (line) => {
    console.log(line);
    outputLines.push(line);
  };

  addLine(`Phase 5 preliminary, local, config: Node ${nodeVersion}, Paris EVM`);
  addLine(`Timestamp: ${new Date().toISOString()}`);
  addLine(`Environment: Windows Local Test Hardhat Network`);
  addLine("-----------------------------------------------------------------");
  addLine("[1] Metric Definitions");
  addLine("  - Push Receive Latency: Time elapsed from HTTP client dispatching a signed share push request to the center service until the complete HTTP 200 {'status':'stored'} response is received. Covers schema validation, EIP-191 signature recovery, role checking, time validation, duplicate detection, and atomic state journal update.");
  addLine("  - Reconstruction Latency: Wall-clock execution time of reconstructPaper() to verify blockchain time, decrypt K1 (RSA-OAEP), decrypt custodian shares (RSA-OAEP), recover K2 via Shamir interpolation, compute K = K1 XOR K2, retrieve IPFS container, verify SHA-256 hash integrity against on-chain record (F9), and decrypt the AES-256-GCM container.");
  addLine("  - Disk Write Latency: Wall-clock time to atomically persist the recovered plaintext paper to disk via a temporary file write and atomic rename.");
  addLine("");

  const scratchDir = path.join(__dirname, "..", "cache", "benchmarks_phase5");
  if (fs.existsSync(scratchDir)) {
    fs.rmSync(scratchDir, { recursive: true, force: true });
  }
  fs.mkdirSync(scratchDir, { recursive: true });

  const signers = await hre.ethers.getSigners();
  const deployer = signers[0];
  const owner = signers[1];
  const custSigners = signers.slice(2, 7); // 5 custodians
  const centerSigner = signers[7];

  const ChronoSeal = await hre.ethers.getContractFactory("ChronoSeal", deployer);
  const contract = await ChronoSeal.deploy();
  await contract.waitForDeployment();
  const contractAddress = await contract.getAddress();
  const network = await hre.ethers.provider.getNetwork();

  const OWNER_ROLE = await contract.OWNER_ROLE();
  const CUSTODIAN_ROLE = await contract.CUSTODIAN_ROLE();
  const CENTER_ROLE = await contract.CENTER_ROLE();

  await contract.grantRole(OWNER_ROLE, owner.address);
  for (const cs of custSigners) {
    await contract.grantRole(CUSTODIAN_ROLE, cs.address);
  }
  await contract.grantRole(CENTER_ROLE, centerSigner.address);

  const ipfs = new MockIpfsAdapter(path.join(scratchDir, "ipfs-store"));
  const centerKeys = generateRsaKeyPair();
  const custKeys = custSigners.map(() => generateRsaKeyPair());

  // Setup center service
  const statePath = path.join(scratchDir, "center-state.json");
  const centerService = new CenterService({
    centerAddress: centerSigner.address,
    rsaPrivateKeyPem: centerKeys.privateKey,
    contract,
    stateFilePath: statePath,
    ipfs,
    adminToken: "benchmark-token-xyz"
  });

  await centerService.init();
  const port = await centerService.start(0);
  const centerUrl = `http://127.0.0.1:${port}`;

  addLine("[2] Measurement: Push Receive Latency");

  // Create test papers and measure push receive latency over multiple custodians
  const pushDurations = [];

  for (let pIdx = 0; pIdx < 4; pIdx++) {
    const paperId = "0x" + crypto.randomBytes(32).toString("hex");
    const paperHex = paperId.slice(2).toLowerCase();
    const curBlock = await hre.ethers.provider.getBlock("latest");
    const releaseTime = curBlock.timestamp + 50;

    const outDir = path.join(scratchDir, `out-${pIdx}`);
    await runOwnerFlow({
      config: {
        paperIdString: paperId,
        paperContent: Buffer.from(`CONFIDENTIAL EXAM BENCHMARK PAPER ${pIdx} - ` + "A".repeat(2048)),
        releaseTime,
        minLeadSeconds: 0,
        threshold: 3,
        custodians: custSigners.map((s, idx) => ({
          address: s.address,
          publicKeyPem: custKeys[idx].publicKey
        })),
        centers: [{
          address: centerSigner.address,
          publicKeyPem: centerKeys.publicKey,
          endpoint: `${centerUrl}/receive-share`
        }]
      },
      signer: owner,
      contract,
      ipfs,
      outDir
    });

    // Advance block time to releaseTime
    await time.increaseTo(releaseTime);

    // Read custodian packages, decrypt and re-encrypt for center, then push
    for (let cIdx = 0; cIdx < 5; cIdx++) {
      const custPkgPath = path.join(
        outDir,
        paperHex,
        "custodian-packages",
        `custodian-${custSigners[cIdx].address.toLowerCase()}.json`
      );
      const custPkg = JSON.parse(fs.readFileSync(custPkgPath, "utf8"));
      const custSigner = custSigners[cIdx];

      // Custodian decrypts its share
      const shareLabel = makeCustodianLabel(paperId);
      const decryptedShareBuf = decryptWith(
        custKeys[cIdx].privateKey,
        Buffer.from(custPkg.encryptedShare, "base64"),
        shareLabel
      );

      // Re-encrypt for target center
      const toCenterLabel = makeShareToCenterLabel(paperId);
      const encToCenter = encryptTo(centerKeys.publicKey, decryptedShareBuf, toCenterLabel);
      const ciphertextBase64 = encToCenter.toString("base64");

      const digest = computeShareDigest(
        network.chainId,
        contractAddress,
        paperId,
        custSigner.address,
        centerSigner.address,
        ciphertextBase64
      );

      const signature = await custSigner.signMessage(hre.ethers.getBytes(digest));

      const payload = {
        version: "1.0",
        paperId,
        custodian: custSigner.address,
        center: centerSigner.address,
        shareCiphertext: ciphertextBase64,
        sentAtBlockTimestamp: releaseTime,
        signature
      };

      const httpRes = await postJson(`${centerUrl}/receive-share`, payload);
      if (httpRes.statusCode === 200) {
        pushDurations.push(httpRes.durationMs);
      } else {
        console.warn(`Unexpected push status ${httpRes.statusCode}: ${httpRes.body}`);
      }
    }
  }

  const pushStats = stats(pushDurations);
  addLine(`  - Sample count: ${pushDurations.length} successful pushes`);
  addLine(`  - Mean Latency:   ${pushStats.mean.toFixed(2)} ms`);
  addLine(`  - Median Latency: ${pushStats.median.toFixed(2)} ms`);
  addLine(`  - Min Latency:    ${pushStats.min.toFixed(2)} ms`);
  addLine(`  - Max Latency:    ${pushStats.max.toFixed(2)} ms`);
  addLine(`  - Std Dev:        ${pushStats.std.toFixed(2)} ms`);
  addLine("");

  addLine("[3] Measurement: Reconstruction Latency & Component Breakdown");

  // Create a paper dedicated to reconstruction timing
  const recPaperId = "0x" + crypto.randomBytes(32).toString("hex");
  const recPaperHex = recPaperId.slice(2).toLowerCase();
  const curBlock = await hre.ethers.provider.getBlock("latest");
  const recReleaseTime = curBlock.timestamp + 50;
  const recOutDir = path.join(scratchDir, "out-rec");

  const recFlowRes = await runOwnerFlow({
    config: {
      paperIdString: recPaperId,
      paperContent: Buffer.from("ChronoSeal Final Examination Master Copy 2026 - Confidential - " + "Z".repeat(4000)),
      releaseTime: recReleaseTime,
      minLeadSeconds: 0,
      threshold: 3,
      custodians: custSigners.map((s, idx) => ({
        address: s.address,
        publicKeyPem: custKeys[idx].publicKey
      })),
      centers: [{
        address: centerSigner.address,
        publicKeyPem: centerKeys.publicKey,
        endpoint: `${centerUrl}/receive-share`
      }]
    },
    signer: owner,
    contract,
    ipfs,
    outDir: recOutDir
  });

  await time.increaseTo(recReleaseTime);

  const centerPkgPath = path.join(
    recOutDir,
    recPaperHex,
    "center-packages",
    `center-${centerSigner.address.toLowerCase()}.json`
  );
  const centerPkg = JSON.parse(fs.readFileSync(centerPkgPath, "utf8"));

  // Deliver 3 shares to center service state
  for (let cIdx = 0; cIdx < 3; cIdx++) {
    const custPkgPath = path.join(
      recOutDir,
      recPaperHex,
      "custodian-packages",
      `custodian-${custSigners[cIdx].address.toLowerCase()}.json`
    );
    const custPkg = JSON.parse(fs.readFileSync(custPkgPath, "utf8"));
    const custSigner = custSigners[cIdx];

    const shareLabel = makeCustodianLabel(recPaperId);
    const decryptedShareBuf = decryptWith(
      custKeys[cIdx].privateKey,
      Buffer.from(custPkg.encryptedShare, "base64"),
      shareLabel
    );

    const toCenterLabel = makeShareToCenterLabel(recPaperId);
    const encToCenter = encryptTo(centerKeys.publicKey, decryptedShareBuf, toCenterLabel);
    const ciphertextBase64 = encToCenter.toString("base64");

    const digest = computeShareDigest(
      network.chainId,
      contractAddress,
      recPaperId,
      custSigner.address,
      centerSigner.address,
      ciphertextBase64
    );
    const signature = await custSigner.signMessage(hre.ethers.getBytes(digest));

    await postJson(`${centerUrl}/receive-share`, {
      version: "1.0",
      paperId: recPaperId,
      custodian: custSigner.address,
      center: centerSigner.address,
      shareCiphertext: ciphertextBase64,
      sentAtBlockTimestamp: recReleaseTime,
      signature
    });
  }

  // Set the centerK1Package on service for reconstruction
  centerService.centerK1Package = centerPkg;

  const reconstructionDurations = [];
  const k1DecryptDurations = [];
  const shareDecryptDurations = [];
  const shamirDurations = [];
  const ipfsHashDurations = [];
  const aesGcmDurations = [];

  // Read recorded shares from center state for component testing
  const recordedShares = centerService.state.getSharesForPaper(recPaperId);

  const k1Label = Buffer.concat([
    Buffer.from("ChronoSeal/v1/center-k1/", "utf8"),
    Buffer.from(recPaperId.replace(/^0x/, ""), "hex")
  ]);
  const shareToCenterLabel = makeShareToCenterLabel(recPaperId);

  for (let r = 0; r < 20; r++) {
    // 1. K1 decrypt
    const tK1Start = process.hrtime.bigint();
    const k1 = decryptWith(centerKeys.privateKey, Buffer.from(centerPkg.encryptedK1, "base64"), k1Label);
    const tK1End = process.hrtime.bigint();
    k1DecryptDurations.push(Number(tK1End - tK1Start) / 1e6);

    // 2. Share decrypt (3 shares)
    const tShareStart = process.hrtime.bigint();
    const rawShares = recordedShares.map((s) => {
      const shareBuf = decryptWith(centerKeys.privateKey, Buffer.from(s.shareCiphertext, "base64"), shareToCenterLabel);
      return shareBuf.toString("utf8");
    });
    const tShareEnd = process.hrtime.bigint();
    shareDecryptDurations.push(Number(tShareEnd - tShareStart) / 1e6);

    // 3. Shamir combine + XOR
    const tShamirStart = process.hrtime.bigint();
    const k2 = combineShares(rawShares);
    const kFinal = combine(k1, k2);
    const tShamirEnd = process.hrtime.bigint();
    shamirDurations.push(Number(tShamirEnd - tShamirStart) / 1e6);

    // 4. IPFS fetch + SHA-256 hash check
    const tIpfsStart = process.hrtime.bigint();
    const containerBuf = await ipfs.get(recFlowRes.cid);
    const actualHash = "0x" + crypto.createHash("sha256").update(containerBuf).digest("hex");
    if (actualHash.toLowerCase() !== recFlowRes.fileHash.toLowerCase()) {
      throw new Error("Hash integrity check failed");
    }
    const tIpfsEnd = process.hrtime.bigint();
    ipfsHashDurations.push(Number(tIpfsEnd - tIpfsStart) / 1e6);

    // 5. AES-256-GCM decrypt
    const tAesStart = process.hrtime.bigint();
    const decryptedPaper = decryptPaper(containerBuf, kFinal, recPaperId);
    const tAesEnd = process.hrtime.bigint();
    aesGcmDurations.push(Number(tAesEnd - tAesStart) / 1e6);

    // End-to-end triggerReconstruction()
    const recOutFile = path.join(scratchDir, `bench-rec-${r}.txt`);
    const tRecStart = process.hrtime.bigint();
    await centerService.triggerReconstruction(recPaperId, recOutFile);
    const tRecEnd = process.hrtime.bigint();
    reconstructionDurations.push(Number(tRecEnd - tRecStart) / 1e6);
  }

  const recStats = stats(reconstructionDurations);
  const k1Stats = stats(k1DecryptDurations);
  const shareStats = stats(shareDecryptDurations);
  const shamirStats = stats(shamirDurations);
  const ipfsStats = stats(ipfsHashDurations);
  const aesStats = stats(aesGcmDurations);

  addLine(`  - End-to-End Reconstruction (n=20 runs):`);
  addLine(`      * Mean:   ${recStats.mean.toFixed(2)} ms`);
  addLine(`      * Median: ${recStats.median.toFixed(2)} ms`);
  addLine(`      * Min:    ${recStats.min.toFixed(2)} ms`);
  addLine(`      * Max:    ${recStats.max.toFixed(2)} ms`);
  addLine(`      * Std:    ${recStats.std.toFixed(2)} ms`);
  addLine(`  - Component Breakdown (Mean Execution Times):`);
  addLine(`      * 1. K1 Decryption (RSA-2048 OAEP):            ${k1Stats.mean.toFixed(2)} ms`);
  addLine(`      * 2. Share Decryption (3x RSA-2048 OAEP):       ${shareStats.mean.toFixed(2)} ms`);
  addLine(`      * 3. Shamir Secret Sharing (k=3 combine + XOR): ${shamirStats.mean.toFixed(2)} ms`);
  addLine(`      * 4. IPFS Fetch & SHA-256 Verification (F9):    ${ipfsStats.mean.toFixed(2)} ms`);
  addLine(`      * 5. AES-256-GCM Decryption (4 KB payload):     ${aesStats.mean.toFixed(2)} ms`);
  addLine("");

  addLine("[4] Measurement: Atomic Disk Persistence Latency");
  const writeDurations = [];
  const sampleData = Buffer.from("EXAMINATION QUESTION PAPER RECOVERED".repeat(200), "utf8");

  for (let w = 0; w < 30; w++) {
    const dest = path.join(scratchDir, `write-test-${w}.pdf`);
    const tmp = `${dest}.tmp.${crypto.randomBytes(4).toString("hex")}`;
    const tWStart = process.hrtime.bigint();
    fs.writeFileSync(tmp, sampleData);
    fs.renameSync(tmp, dest);
    const tWEnd = process.hrtime.bigint();
    writeDurations.push(Number(tWEnd - tWStart) / 1e6);
  }

  const writeStats = stats(writeDurations);
  addLine(`  - Atomic write & rename (n=30 runs):`);
  addLine(`      * Mean:   ${writeStats.mean.toFixed(2)} ms`);
  addLine(`      * Median: ${writeStats.median.toFixed(2)} ms`);
  addLine(`      * Min:    ${writeStats.min.toFixed(2)} ms`);
  addLine(`      * Max:    ${writeStats.max.toFixed(2)} ms`);
  addLine("");

  addLine("[5] Measurement: Reconstruction Scaling with Paper Size");
  const sizes = [
    { label: "10 KB", bytes: 10 * 1024 },
    { label: "100 KB", bytes: 100 * 1024 },
    { label: "1 MB", bytes: 1024 * 1024 },
    { label: "5 MB", bytes: 5 * 1024 * 1024 }
  ];

  for (const s of sizes) {
    const scalePaperId = "0x" + crypto.randomBytes(32).toString("hex");
    const scalePaperHex = scalePaperId.slice(2).toLowerCase();
    const curBlock = await hre.ethers.provider.getBlock("latest");
    const scaleReleaseTime = curBlock.timestamp + 50;
    const scaleOutDir = path.join(scratchDir, `out-scale-${s.label.replace(" ", "")}`);

    const scaleOwnerRes = await runOwnerFlow({
      config: {
        paperIdString: scalePaperId,
        paperContent: crypto.randomBytes(s.bytes),
        releaseTime: scaleReleaseTime,
        minLeadSeconds: 0,
        threshold: 3,
        custodians: custSigners.map((cs, idx) => ({
          address: cs.address,
          publicKeyPem: custKeys[idx].publicKey
        })),
        centers: [{
          address: centerSigner.address,
          publicKeyPem: centerKeys.publicKey,
          endpoint: `${centerUrl}/receive-share`
        }]
      },
      signer: owner,
      contract,
      ipfs,
      outDir: scaleOutDir
    });

    await time.increaseTo(scaleReleaseTime);

    const scaleCenterPkgPath = path.join(
      scaleOutDir,
      scalePaperHex,
      "center-packages",
      `center-${centerSigner.address.toLowerCase()}.json`
    );
    const scaleCenterPkg = JSON.parse(fs.readFileSync(scaleCenterPkgPath, "utf8"));

    // Push 3 shares for this paper
    for (let i = 0; i < 3; i++) {
      const custPkgPath = path.join(
        scaleOutDir,
        scalePaperHex,
        "custodian-packages",
        `custodian-${custSigners[i].address.toLowerCase()}.json`
      );
      const custPkg = JSON.parse(fs.readFileSync(custPkgPath, "utf8"));
      const custSigner = custSigners[i];

      const shareLabel = makeCustodianLabel(scalePaperId);
      const decryptedShareBuf = decryptWith(
        custKeys[i].privateKey,
        Buffer.from(custPkg.encryptedShare, "base64"),
        shareLabel
      );

      const toCenterLabel = makeShareToCenterLabel(scalePaperId);
      const encToCenter = encryptTo(centerKeys.publicKey, decryptedShareBuf, toCenterLabel);
      const ciphertextBase64 = encToCenter.toString("base64");

      const digest = computeShareDigest(
        network.chainId,
        contractAddress,
        scalePaperId,
        custSigner.address,
        centerSigner.address,
        ciphertextBase64
      );
      const signature = await custSigner.signMessage(hre.ethers.getBytes(digest));

      await postJson(`${centerUrl}/receive-share`, {
        version: "1.0",
        paperId: scalePaperId,
        custodian: custSigner.address,
        center: centerSigner.address,
        shareCiphertext: ciphertextBase64,
        sentAtBlockTimestamp: scaleReleaseTime,
        signature
      });
    }

    centerService.centerK1Package = scaleCenterPkg;
    const scaleTimes = [];

    for (let i = 0; i < 5; i++) {
      const recOutFile = path.join(scratchDir, `bench-scale-${s.label.replace(" ", "")}-${i}.bin`);
      const t0 = process.hrtime.bigint();
      const rec = await centerService.triggerReconstruction(scalePaperId, recOutFile);
      const t1 = process.hrtime.bigint();
      scaleTimes.push(Number(t1 - t0) / 1e6);
      if (rec.plaintextBuffer.length !== s.bytes) {
        throw new Error(`Size mismatch for ${s.label}: got ${rec.plaintextBuffer.length}`);
      }
    }

    const sStats = stats(scaleTimes);
    addLine(`  - Paper Size: ${s.label.padEnd(6)} | Mean: ${sStats.mean.toFixed(2)} ms | Median: ${sStats.median.toFixed(2)} ms | Min: ${sStats.min.toFixed(2)} ms | Max: ${sStats.max.toFixed(2)} ms`);
  }

  addLine("-----------------------------------------------------------------");
  addLine("Notice: All figures above are preliminary local benchmark estimates on a local developer chain.");
  addLine("Formal paper results tables remain 'NOT MEASURED' until physical multi-node testbed runs.");
  addLine("=================================================================");

  // Cleanup
  await centerService.stop();
  fs.rmSync(scratchDir, { recursive: true, force: true });

  const rawResultsPath = path.join(__dirname, "..", "cache", "raw-results", "phase5_preliminary_metrics.txt");
  fs.mkdirSync(path.dirname(rawResultsPath), { recursive: true });
  fs.writeFileSync(rawResultsPath, outputLines.join("\n") + "\n", "utf8");
  console.log(`Saved preliminary metrics to ${rawResultsPath}`);
}

runBenchmarks()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error("Benchmark failed:", err);
    process.exit(1);
  });
