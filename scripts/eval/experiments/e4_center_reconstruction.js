/**
 * Experiment E4: Exam Center Reconstruction & Combinatorial Subset Search
 *
 * Measures:
 * - Clean reconstruction latency with 1MB paper for (2,3), (3,5), (5,9) (30 runs)
 * - Subset-search latency with 1 corrupt share at worst-case position (index 0) (30 runs)
 * - Clean failure latency when unrecoverable (insufficient authentic shares) (30 runs)
 */

const crypto = require("crypto");
const { BenchmarkTimer } = require("../timer");
const { reconstructPaper } = require("../../../lib/center/reconstruct");
const { generateKeys } = require("../../../lib/crypto/keysplit");
const { encryptPaper } = require("../../../lib/crypto/container");
const { splitSecret } = require("../../../lib/crypto/shamir");
const { encryptTo } = require("../../../lib/crypto/rsa");

function generateRsaKeyPair() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });
}

async function runExperimentE4(options = {}) {
  // Read this experiment's own section of eval.config.json (previously only top-level keys were read,
  // so values in e4_center had no effect).
  const cfg = options.e4_center || {};
  const isQuick = Boolean(options.quick);
  const runs = isQuick ? 1 : (cfg.runs ?? 30);
  const warmupRuns = isQuick ? 0 : (cfg.warmupRuns ?? options.warmupRuns ?? 3);
  const totalRuns = runs + warmupRuns;
  const paperSizeMB = cfg.paperSizeMB ?? 1;

  const configs = isQuick ? [{ k: 2, n: 3 }] : (cfg.configs || [
    { k: 2, n: 3 },
    { k: 3, n: 5 },
    { k: 5, n: 9 }
  ]);

  const benchmarks = [];
  const rawMeasurements = {};

  console.log(`\n--- Running Experiment E4: Center Reconstruction Latency (quick=${isQuick}, runs=${runs}, warmup=${warmupRuns}) ---`);

  const paperSizeBytes = Math.round(paperSizeMB * 1024 * 1024);
  const plaintext = crypto.randomBytes(paperSizeBytes);

  for (const cfg of configs) {
    const { k, n } = cfg;
    console.log(`  - Benchmarking reconstruction (k=${k}, n=${n}) across ${totalRuns} runs...`);

    const cleanTimes = [];
    const corruptWorstTimes = [];
    const cleanFailTimes = [];

    for (let r = 0; r < totalRuns; r++) {
      const { K, K1, K2 } = generateKeys();
      const paperId = "0x" + crypto.randomBytes(32).toString("hex");
      const container = encryptPaper(plaintext, K, paperId);
      const fileHash = "0x" + crypto.createHash("sha256").update(container).digest("hex");

      const centerRsa = generateRsaKeyPair();
      const k1Label = Buffer.concat([
        Buffer.from("ChronoSeal/v1/center-k1/", "utf8"),
        Buffer.from(paperId.slice(2), "hex")
      ]);
      const centerK1Package = {
        paperId,
        center: "0x" + "1".repeat(40),
        encryptedK1: encryptTo(centerRsa.publicKey, K1, k1Label).toString("base64")
      };

      const rawShares = splitSecret(K2, n, k);
      const shareLabel = Buffer.concat([
        Buffer.from("ChronoSeal/v1/share-to-center/", "utf8"),
        Buffer.from(paperId.slice(2), "hex")
      ]);

      const mockContract = {
        async getPaper(pId) {
          return { paperId: pId, fileHash, cid: "mock-cid", releaseTime: 1000, threshold: k, active: true };
        },
        runner: { provider: { async getBlock() { return { timestamp: 2000 }; } } }
      };
      const ipfsMock = { async get() { return container; } };

      // 1. Clean Reconstruction (all shares authentic)
      const cleanShares = rawShares.map((s, idx) => ({
        custodian: "0x" + (idx + 1).toString().padStart(40, "0"),
        shareCiphertext: encryptTo(centerRsa.publicKey, Buffer.from(s, "utf8"), shareLabel).toString("base64")
      }));

      const timerClean = new BenchmarkTimer().start();
      const resClean = await reconstructPaper({
        paperId,
        rsaPrivateKeyPem: centerRsa.privateKey,
        centerK1Package,
        shares: cleanShares,
        contract: mockContract,
        ipfs: ipfsMock,
        maxSubsetAttempts: 200
      });
      timerClean.stop();
      if (!resClean.plaintextBuffer.equals(plaintext)) throw new Error("Clean reconstruction mismatch");
      cleanTimes.push(timerClean.durationMs);

      // 2. Corrupted Share at Worst-Case Position (index 0)
      const corruptShares = cleanShares.map((s, idx) => {
        if (idx === 0) {
          const badShare = "80101" + crypto.randomBytes(32).toString("hex");
          return {
            ...s,
            shareCiphertext: encryptTo(centerRsa.publicKey, Buffer.from(badShare, "utf8"), shareLabel).toString("base64")
          };
        }
        return s;
      });

      const timerCorrupt = new BenchmarkTimer().start();
      const resCorrupt = await reconstructPaper({
        paperId,
        rsaPrivateKeyPem: centerRsa.privateKey,
        centerK1Package,
        shares: corruptShares,
        contract: mockContract,
        ipfs: ipfsMock,
        maxSubsetAttempts: 200
      });
      timerCorrupt.stop();
      if (!resCorrupt.plaintextBuffer.equals(plaintext)) throw new Error("Corrupted share reconstruction mismatch");
      corruptWorstTimes.push(timerCorrupt.durationMs);

      // 3. Unrecoverable (too many corrupted shares: n - k + 1 corrupted)
      const unrecoverableShares = cleanShares.map((s, idx) => {
        if (idx < (n - k + 1)) {
          const badShare = "80101" + crypto.randomBytes(32).toString("hex");
          return {
            ...s,
            shareCiphertext: encryptTo(centerRsa.publicKey, Buffer.from(badShare, "utf8"), shareLabel).toString("base64")
          };
        }
        return s;
      });

      const timerFail = new BenchmarkTimer().start();
      let failedCleanly = false;
      try {
        await reconstructPaper({
          paperId,
          rsaPrivateKeyPem: centerRsa.privateKey,
          centerK1Package,
          shares: unrecoverableShares,
          contract: mockContract,
          ipfs: ipfsMock,
          maxSubsetAttempts: 200
        });
      } catch (err) {
        failedCleanly = true;
      }
      timerFail.stop();
      if (!failedCleanly) throw new Error("Expected unrecoverable reconstruction to fail");
      cleanFailTimes.push(timerFail.durationMs);
    }

    rawMeasurements[`${k}_of_${n}`] = {
      cleanTimes,
      corruptWorstTimes,
      cleanFailTimes
    };

    benchmarks.push({
      condition: `Center Reconstruct Clean (${k}, ${n})`,
      key: `${k}_of_${n}.cleanTimes`,
      unit: "ms",
      warmupRuns,
      rawValues: cleanTimes
    });
    benchmarks.push({
      condition: `Center Reconstruct 1-Corrupt (${k}, ${n})`,
      key: `${k}_of_${n}.corruptWorstTimes`,
      unit: "ms",
      warmupRuns,
      rawValues: corruptWorstTimes
    });
    benchmarks.push({
      condition: `Center Reconstruct Fail Cleanly (${k}, ${n})`,
      key: `${k}_of_${n}.cleanFailTimes`,
      unit: "ms",
      warmupRuns,
      rawValues: cleanFailTimes
    });
  }

  return {
    experiment: "E4",
    effectiveConfig: { runs, warmupRuns, paperSizeMB, paperSizeBytes, configs },
    benchmarks,
    rawMeasurements
  };
}

module.exports = {
  runExperimentE4
};
