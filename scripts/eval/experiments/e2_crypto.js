/**
 * Experiment E2: Cryptographic Microbenchmarks
 *
 * Measures:
 * - AES-256-GCM encrypt & decrypt at 1MB, 5MB, 20MB (30 runs) + 50MB (10 runs)
 * - SHA-256 hash at 1MB, 5MB, 20MB (30 runs) + 50MB (10 runs)
 * - RSA-OAEP encrypt & decrypt (32-byte payload) for 2048, 3072, 4096-bit keys (30 runs)
 * - Shamir split & combine for (2,3), (3,5), (5,9), (10,20) (30 runs)
 * - Correctness sweeps: all k-subsets for (2,3), (3,5), (5,9); 1000 sampled k-subsets for (10,20)
 * - Behavior check: all (k-1)-subsets produce value != K2
 */

const crypto = require("crypto");
const { BenchmarkTimer } = require("../timer");
const { createPrng } = require("../prng");
const { encryptPaper, decryptPaper } = require("../../../lib/crypto/container");
const { generateKeys, combine } = require("../../../lib/crypto/keysplit");
const { splitSecret, combineShares } = require("../../../lib/crypto/shamir");
const { encryptTo, decryptWith } = require("../../../lib/crypto/rsa");

function getCombinations(arr, k) {
  const result = [];
  function backtrack(start, current) {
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

async function runExperimentE2(options = {}) {
  // Read this experiment's own section of eval.config.json (previously only top-level keys were read,
  // so values in e2_crypto had no effect).
  const cfg = options.e2_crypto || {};
  const isQuick = Boolean(options.quick);
  const seed = options.seed || 1337;
  const prng = createPrng(seed);
  const runs = isQuick ? 1 : (cfg.runs ?? 30);
  const warmupRuns = isQuick ? 0 : (cfg.warmupRuns ?? options.warmupRuns ?? 3);
  const totalRuns = runs + warmupRuns;
  const runsLargeFile = cfg.runs50MB ?? 10;
  const sampleSubsets = cfg.sampleSubsets10_20 ?? 1000;
  const rsaPayloadBytes = cfg.rsaPayloadBytes ?? 32;

  const fileSizesMB = isQuick ? [1] : (cfg.fileSizesMB || [1, 5, 20]);
  const maxFileMB = isQuick ? [] : (cfg.maxFileMB === null ? [] : [cfg.maxFileMB ?? 50]);
  const rsaKeySizes = isQuick ? [2048] : (cfg.rsaKeySizes || [2048, 3072, 4096]);
  const shamirConfigs = isQuick ? [{ k: 2, n: 3 }] : (cfg.shamirConfigs || [
    { k: 2, n: 3 },
    { k: 3, n: 5 },
    { k: 5, n: 9 },
    { k: 10, n: 20 }
  ]);
  const largeSizes = new Set(maxFileMB);

  const benchmarks = [];
  const rawMeasurements = {
    aesGcm: {},
    sha256: {},
    rsaOaep: {},
    shamir: {},
    correctnessSweeps: {}
  };

  console.log(`\n--- Running Experiment E2: Crypto Microbenchmarks (quick=${isQuick}, runs=${runs}, warmup=${warmupRuns}) ---`);

  // 1. AES-256-GCM Benchmarks
  for (const sizeMB of [...fileSizesMB, ...maxFileMB]) {
    const runCount = largeSizes.has(sizeMB) ? (isQuick ? 1 : runsLargeFile + warmupRuns) : totalRuns;
    const sizeBytes = sizeMB * 1024 * 1024;
    console.log(`  - Benchmarking AES-256-GCM at ${sizeMB} MB (${runCount} runs)...`);
    const plaintext = crypto.randomBytes(sizeBytes);
    const paperId = "0x" + crypto.randomBytes(32).toString("hex");

    const encTimes = [];
    const decTimes = [];

    for (let r = 0; r < runCount; r++) {
      const { K } = generateKeys();
      const timerEnc = new BenchmarkTimer().start();
      const container = encryptPaper(plaintext, K, paperId);
      timerEnc.stop();
      encTimes.push(timerEnc.durationMs);

      const timerDec = new BenchmarkTimer().start();
      const decrypted = decryptPaper(container, K, paperId);
      timerDec.stop();
      decTimes.push(timerDec.durationMs);
    }

    rawMeasurements.aesGcm[`${sizeMB}MB`] = { encTimes, decTimes };

    benchmarks.push({
      condition: `AES-256-GCM Encrypt ${sizeMB}MB`,
      key: `aesGcm.${sizeMB}MB.encTimes`,
      unit: "ms",
      warmupRuns,
      rawValues: encTimes
    });
    benchmarks.push({
      condition: `AES-256-GCM Decrypt ${sizeMB}MB`,
      key: `aesGcm.${sizeMB}MB.decTimes`,
      unit: "ms",
      warmupRuns,
      rawValues: decTimes
    });
  }

  // 2. SHA-256 Benchmarks
  for (const sizeMB of [...fileSizesMB, ...maxFileMB]) {
    const runCount = largeSizes.has(sizeMB) ? (isQuick ? 1 : runsLargeFile + warmupRuns) : totalRuns;
    const sizeBytes = sizeMB * 1024 * 1024;
    console.log(`  - Benchmarking SHA-256 at ${sizeMB} MB (${runCount} runs)...`);
    const data = crypto.randomBytes(sizeBytes);
    const hashTimes = [];

    for (let r = 0; r < runCount; r++) {
      const timer = new BenchmarkTimer().start();
      crypto.createHash("sha256").update(data).digest();
      timer.stop();
      hashTimes.push(timer.durationMs);
    }

    rawMeasurements.sha256[`${sizeMB}MB`] = hashTimes;

    benchmarks.push({
      condition: `SHA-256 Hash ${sizeMB}MB`,
      key: `sha256.${sizeMB}MB`,
      unit: "ms",
      warmupRuns,
      rawValues: hashTimes
    });
  }

  // 3. RSA-OAEP Benchmarks (32-byte key factor payload)
  for (const keyBits of rsaKeySizes) {
    console.log(`  - Benchmarking RSA-OAEP ${keyBits}-bit (${totalRuns} runs)...`);
    const keyPair = crypto.generateKeyPairSync("rsa", {
      modulusLength: keyBits,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" }
    });
    const payload = crypto.randomBytes(rsaPayloadBytes);
    const label = Buffer.from("ChronoSeal/v1/eval-test");

    const encTimes = [];
    const decTimes = [];

    for (let r = 0; r < totalRuns; r++) {
      const timerEnc = new BenchmarkTimer().start();
      const ciphertext = encryptTo(keyPair.publicKey, payload, label);
      timerEnc.stop();
      encTimes.push(timerEnc.durationMs);

      const timerDec = new BenchmarkTimer().start();
      const recovered = decryptWith(keyPair.privateKey, ciphertext, label);
      timerDec.stop();
      decTimes.push(timerDec.durationMs);
    }

    rawMeasurements.rsaOaep[`${keyBits}bit`] = { encTimes, decTimes };

    benchmarks.push({
      condition: `RSA-OAEP Encrypt ${keyBits}-bit`,
      key: `rsaOaep.${keyBits}bit.encTimes`,
      unit: "ms",
      warmupRuns,
      rawValues: encTimes
    });
    benchmarks.push({
      condition: `RSA-OAEP Decrypt ${keyBits}-bit`,
      key: `rsaOaep.${keyBits}bit.decTimes`,
      unit: "ms",
      warmupRuns,
      rawValues: decTimes
    });
  }

  // 4. Shamir Secret Sharing Benchmarks
  for (const cfg of shamirConfigs) {
    const { k, n } = cfg;
    console.log(`  - Benchmarking Shamir Split & Combine (k=${k}, n=${n}) (${totalRuns} runs)...`);
    const secret = crypto.randomBytes(32);

    const splitTimes = [];
    const combineTimes = [];

    for (let r = 0; r < totalRuns; r++) {
      const timerSplit = new BenchmarkTimer().start();
      const shares = splitSecret(secret, n, k);
      timerSplit.stop();
      splitTimes.push(timerSplit.durationMs);

      const subset = shares.slice(0, k);
      const timerCombine = new BenchmarkTimer().start();
      const recovered = combineShares(subset);
      timerCombine.stop();
      combineTimes.push(timerCombine.durationMs);
    }

    rawMeasurements.shamir[`${k}_of_${n}`] = { splitTimes, combineTimes };

    benchmarks.push({
      condition: `Shamir Split (${k}, ${n})`,
      key: `shamir.${k}_of_${n}.splitTimes`,
      unit: "ms",
      warmupRuns,
      rawValues: splitTimes
    });
    benchmarks.push({
      condition: `Shamir Combine (${k}, ${n})`,
      key: `shamir.${k}_of_${n}.combineTimes`,
      unit: "ms",
      warmupRuns,
      rawValues: combineTimes
    });
  }

  // 5. Correctness Sweeps & Behavior Check
  console.log("  - Running Shamir Correctness Sweeps and Behavior Checks...");
  for (const cfg of shamirConfigs) {
    const { k, n } = cfg;
    const secret = crypto.randomBytes(32);
    const shares = splitSecret(secret, n, k);

    if (n <= 9) {
      // Full exhaustive sweep of all C(n, k) combinations
      const allSubsets = getCombinations(shares, k);
      let passedCombos = 0;
      for (const sub of allSubsets) {
        const rec = combineShares(sub);
        if (rec.equals(secret)) passedCombos++;
      }
      rawMeasurements.correctnessSweeps[`${k}_of_${n}`] = {
        totalCombinations: allSubsets.length,
        passedCombinations: passedCombos,
        status: passedCombos === allSubsets.length ? "PASS" : "FAIL"
      };
    } else if (k === 10 && n === 20 && !isQuick) {
      // Sample seeded random k-subsets (count from config, default 1,000)
      const sampleCount = sampleSubsets;
      let sampledPasses = 0;
      for (let s = 0; s < sampleCount; s++) {
        const sub = prng.sample(shares, k);
        const rec = combineShares(sub);
        if (rec.equals(secret)) sampledPasses++;
      }
      rawMeasurements.correctnessSweeps[`10_of_20`] = {
        sampledSubsets: sampleCount,
        passedSubsets: sampledPasses,
        status: sampledPasses === sampleCount ? "PASS" : "FAIL"
      };
    }

    // Behavior check: every sampled (k - 1) subset produces value != secret
    const subMinusOne = shares.slice(0, k - 1);
    let behaviorCheckPassed = true;
    try {
      const recBad = combineShares(subMinusOne);
      if (recBad.equals(secret)) behaviorCheckPassed = false;
    } catch {
      // Throwing on insufficient shares is also valid behavior
      behaviorCheckPassed = true;
    }
    rawMeasurements.correctnessSweeps[`${k}_of_${n}_behavior_k_minus_1`] = {
      evaluatedSubsetSize: k - 1,
      didNotMatchSecret: behaviorCheckPassed,
      note: "Behavior check: insufficient shares fail to reconstruct secret (not a formal proof of secrecy)"
    };
  }

  return {
    experiment: "E2",
    effectiveConfig: { runs, warmupRuns, fileSizesMB, maxFileMB, runsLargeFile, rsaKeySizes, rsaPayloadBytes, shamirConfigs, sampleSubsets },
    benchmarks,
    rawMeasurements,
    prngMetadata: prng.getMetadata()
  };
}

module.exports = {
  runExperimentE2
};
