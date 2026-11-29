/**
 * ChronoSeal Phase 3 Preliminary Benchmark Script
 *
 * Measures:
 * 1. AES-256-GCM container encryption and decryption latency (1MB, 5MB, 20MB).
 * 2. Shamir secret sharing split & combine latencies (32-byte secret, varying n and k).
 * 3. On-chain gas consumption for registerPaper and authorizeCenter with real 2048-bit RSA PEMs.
 *
 * Note: These are preliminary local benchmarks and MUST NOT be cited as production or
 * final evaluation numbers in paper tables.
 */

const crypto = require("crypto");
const { performance } = require("perf_hooks");
const hre = require("hardhat");
const { encryptPaper, decryptPaper } = require("../lib/crypto/container");
const { splitSecret, combineShares } = require("../lib/crypto/shamir");

async function main() {
  const lines = [];
  function log(msg = "") {
    console.log(msg);
    lines.push(msg);
  }

  log("Phase 3 preliminary, local, config: Node v22.17.1, Paris EVM");
  log("Timestamp: " + new Date().toISOString());
  log("Platform: " + process.platform + " " + process.arch);
  log("============================================================");
  log();

  // ----------------------------------------------------------------
  // 1. AES-256-GCM Container Encryption & Decryption
  // ----------------------------------------------------------------
  log("--- 1. AES-256-GCM Container Latency ---");
  const sizes = [
    { label: "1 MB", bytes: 1 * 1024 * 1024, iterations: 10 },
    { label: "5 MB", bytes: 5 * 1024 * 1024, iterations: 10 },
    { label: "20 MB", bytes: 20 * 1024 * 1024, iterations: 5 }
  ];

  const dummyPaperId = "0x" + crypto.randomBytes(32).toString("hex");
  const testKey = crypto.randomBytes(32);

  for (const s of sizes) {
    const payload = crypto.randomBytes(s.bytes);
    const encTimes = [];
    const decTimes = [];

    // Warm-up
    const warmEnc = encryptPaper(payload, testKey, dummyPaperId);
    decryptPaper(warmEnc, testKey, dummyPaperId);

    for (let i = 0; i < s.iterations; i++) {
      const t0 = performance.now();
      const container = encryptPaper(payload, testKey, dummyPaperId);
      const t1 = performance.now();
      encTimes.push(t1 - t0);

      const t2 = performance.now();
      const recovered = decryptPaper(container, testKey, dummyPaperId);
      const t3 = performance.now();
      decTimes.push(t3 - t2);

      if (!recovered.equals(payload)) {
        throw new Error("Integrity check failed during benchmark");
      }
    }

    const avgEnc = (encTimes.reduce((a, b) => a + b, 0) / encTimes.length).toFixed(2);
    const minEnc = Math.min(...encTimes).toFixed(2);
    const maxEnc = Math.max(...encTimes).toFixed(2);

    const avgDec = (decTimes.reduce((a, b) => a + b, 0) / decTimes.length).toFixed(2);
    const minDec = Math.min(...decTimes).toFixed(2);
    const maxDec = Math.max(...decTimes).toFixed(2);

    log(`Payload: ${s.label} (${s.bytes} bytes, N=${s.iterations})`);
    log(`  Encryption: avg = ${avgEnc} ms (min = ${minEnc} ms, max = ${maxEnc} ms)`);
    log(`  Decryption: avg = ${avgDec} ms (min = ${minDec} ms, max = ${maxDec} ms)`);
    log();
  }

  // ----------------------------------------------------------------
  // 2. Shamir Secret Sharing Latency (32-byte secret K2)
  // ----------------------------------------------------------------
  log("--- 2. Shamir Secret Sharing Latency (secrets.js-grempe) ---");
  const secret = crypto.randomBytes(32);
  const shamirConfigs = [
    { n: 3, k: 2, iterations: 20 },
    { n: 5, k: 3, iterations: 20 },
    { n: 10, k: 5, iterations: 20 }
  ];

  for (const cfg of shamirConfigs) {
    const splitTimes = [];
    const combineTimes = [];

    // Warm-up
    const warmShares = splitSecret(secret, cfg.n, cfg.k);
    combineShares(warmShares.slice(0, cfg.k));

    for (let i = 0; i < cfg.iterations; i++) {
      const t0 = performance.now();
      const shares = splitSecret(secret, cfg.n, cfg.k);
      const t1 = performance.now();
      splitTimes.push(t1 - t0);

      const subset = shares.slice(0, cfg.k);
      const t2 = performance.now();
      const recovered = combineShares(subset);
      const t3 = performance.now();
      combineTimes.push(t3 - t2);

      if (!recovered.equals(secret)) {
        throw new Error("Shamir recovery failed during benchmark");
      }
    }

    const avgSplit = (splitTimes.reduce((a, b) => a + b, 0) / splitTimes.length).toFixed(2);
    const minSplit = Math.min(...splitTimes).toFixed(2);
    const maxSplit = Math.max(...splitTimes).toFixed(2);

    const avgComb = (combineTimes.reduce((a, b) => a + b, 0) / combineTimes.length).toFixed(2);
    const minComb = Math.min(...combineTimes).toFixed(2);
    const maxComb = Math.max(...combineTimes).toFixed(2);

    log(`Config: n=${cfg.n}, k=${cfg.k} (32-byte secret, N=${cfg.iterations})`);
    log(`  Split:   avg = ${avgSplit} ms (min = ${minSplit} ms, max = ${maxSplit} ms)`);
    log(`  Combine: avg = ${avgComb} ms (min = ${minComb} ms, max = ${maxComb} ms)`);
    log();
  }

  // ----------------------------------------------------------------
  // 3. On-Chain Gas Consumption
  // ----------------------------------------------------------------
  log("--- 3. On-Chain Gas Consumption (ChronoSeal.sol on Hardhat Network) ---");
  const [deployer, owner, center1, center2, cust1, cust2, cust3, cust4, cust5] = await hre.ethers.getSigners();
  const ChronoSeal = await hre.ethers.getContractFactory("ChronoSeal");
  const chronoSeal = await ChronoSeal.deploy();
  await chronoSeal.waitForDeployment();
  const contractAddress = await chronoSeal.getAddress();
  log(`Deployed ChronoSeal to ${contractAddress}`);

  const OWNER_ROLE = await chronoSeal.OWNER_ROLE();
  const CENTER_ROLE = await chronoSeal.CENTER_ROLE();
  const CUSTODIAN_ROLE = await chronoSeal.CUSTODIAN_ROLE();

  await chronoSeal.grantRole(OWNER_ROLE, owner.address);
  await chronoSeal.grantRole(CENTER_ROLE, center1.address);
  await chronoSeal.grantRole(CENTER_ROLE, center2.address);

  const custodianSigners = [cust1, cust2, cust3, cust4, cust5];
  for (const c of custodianSigners) {
    await chronoSeal.grantRole(CUSTODIAN_ROLE, c.address);
  }
  const custodianAddrs = custodianSigners.map(c => c.address);

  // Generate real 2048-bit RSA key
  log("Generating real 2048-bit RSA public key for center authorization payload...");
  const { publicKey: rsaPub1 } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" }
  });
  const { publicKey: rsaPub2 } = crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" }
  });
  log(`RSA Public Key length: ${rsaPub1.length} chars (PEM SPKI)`);

  const paperId = "0x" + crypto.randomBytes(32).toString("hex");
  const cid = "Qm" + crypto.randomBytes(21).toString("hex");
  const ciphertextHash = "0x" + crypto.randomBytes(32).toString("hex");
  const block = await hre.ethers.provider.getBlock("latest");
  const releaseTime = block.timestamp + 3600;

  // registerPaper gas
  const regTx = await chronoSeal.connect(owner).registerPaper(
    paperId,
    cid,
    ciphertextHash,
    releaseTime,
    3, // kThreshold
    custodianAddrs // custodians array (n=5)
  );
  const regReceipt = await regTx.wait();
  log(`registerPaper gasUsed (n=5, k=3): ${regReceipt.gasUsed.toString()} units`);

  // authorizeCenter gas for Center 1 (first center)
  const authTx1 = await chronoSeal.connect(owner).authorizeCenter(
    paperId,
    center1.address,
    rsaPub1,
    "https://center1.exam.edu/chrono/k1"
  );
  const authReceipt1 = await authTx1.wait();
  log(`authorizeCenter gasUsed (Center 1, initial insert): ${authReceipt1.gasUsed.toString()} units`);

  // authorizeCenter gas for Center 2 (second center)
  const authTx2 = await chronoSeal.connect(owner).authorizeCenter(
    paperId,
    center2.address,
    rsaPub2,
    "https://center2.exam.edu/chrono/k1"
  );
  const authReceipt2 = await authTx2.wait();
  log(`authorizeCenter gasUsed (Center 2, second insert): ${authReceipt2.gasUsed.toString()} units`);

  // authorizeCenter update (existing center modified)
  const authUpdateTx = await chronoSeal.connect(owner).authorizeCenter(
    paperId,
    center1.address,
    rsaPub1,
    "https://center1-backup.exam.edu/chrono/k1"
  );
  const authUpdateReceipt = await authUpdateTx.wait();
  log(`authorizeCenter gasUsed (Center 1 update): ${authUpdateReceipt.gasUsed.toString()} units`);

  log();
  log("============================================================");
  log("End of Phase 3 preliminary benchmarks.");
  log("STATUS: PRELIMINARY ONLY - DO NOT CITE IN PAPER FINAL TABLES");

  // Write directly to file
  const fs = require("fs");
  const path = require("path");
  const outPath = path.join(__dirname, "..", "cache", "raw-results", "phase3_preliminary_metrics.txt");
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, lines.join("\n") + "\n", "utf8");
  log(`Wrote results to ${outPath}`);
}

main().catch((err) => {
  console.error("Benchmark failed:", err);
  process.exit(1);
});
