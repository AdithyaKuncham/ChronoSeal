/**
 * Experiment E9: Real-IPFS End-to-End Release (golden path on a real Kubo daemon)
 *
 * Each run (real processes, nothing simulated):
 *   1. scripts/owner.js --kubo encrypts the paper, pins the container to the Kubo daemon and registers it
 *      on the standalone node (the run is rejected if the owner silently fell back to the mock adapter).
 *   2. Real custodian processes push shares to real center processes once chain time reaches T (manual advance).
 *   3. Each center's container is fetched from Kubo (`cat`), its SHA-256 is checked against the on-chain
 *      fileHash by lib/center/reconstruct.js, K is rebuilt from K1 + k shares and the paper decrypted.
 *   4. Recovered plaintext is compared byte-for-byte with the original paper.
 *   5. Independently of the center code, the evaluation re-fetches the CID from Kubo and recomputes SHA-256.
 *
 * Requires BOTH the standalone node (standaloneRpcUrl) and the Kubo daemon (kuboApiUrl).
 * If either is unreachable the experiment is reported NOT RUN with the reason; nothing is labeled MEASURED.
 */

const crypto = require("crypto");
const { KuboIpfsAdapter } = require("../../../lib/ipfs/kubo");
const { probeRpc, attachNode, runReleaseTrial } = require("../release_trial");

async function runExperimentE9(options = {}) {
  const cfg = options.e9_real_ipfs_e2e || {};
  const isQuick = Boolean(options.quick);
  const runs = isQuick ? 1 : cfg.runs || 5;
  const n = cfg.n || 5;
  const k = cfg.k || 3;
  const C = cfg.C || 3;
  const kuboApiUrl = options.kuboApiUrl || "http://127.0.0.1:5001";
  const standaloneRpcUrl = options.standaloneRpcUrl || "http://127.0.0.1:8545";

  console.log(`\n--- Running Experiment E9: Real-IPFS End-to-End Release (quick=${isQuick}) ---`);

  const kubo = new KuboIpfsAdapter(kuboApiUrl);
  let kuboAvailable = false;
  try {
    kuboAvailable = await kubo.isAvailable();
  } catch {
    kuboAvailable = false;
  }
  const rpc = await probeRpc(standaloneRpcUrl);

  if (!kuboAvailable || !rpc.reachable) {
    const reasons = [];
    if (!kuboAvailable) reasons.push(`Kubo daemon unreachable at ${kuboApiUrl}`);
    if (!rpc.reachable) reasons.push(`standalone node unreachable at ${standaloneRpcUrl} (${rpc.reason})`);
    console.log(`  - NOT RUN: ${reasons.join("; ")}`);
    console.log(`    [PREREQUISITES]: ipfs daemon  +  npx hardhat node --hostname 127.0.0.1 --port 8545`);
    return {
      experiment: "E9",
      status: "NOT RUN",
      reason: reasons.join("; "),
      reproduceCommand: "npm run eval -- --config eval.config.json --only E9",
      featureF4Status: "IMPLEMENTED",
      benchmarks: [],
    };
  }

  const node = attachNode(standaloneRpcUrl);
  const runResults = [];
  try {
    for (let r = 0; r < runs; r++) {
      console.log(`  - Run ${r + 1}/${runs}: n=${n}, k=${k}, C=${C}, IPFS=kubo`);
      let trial;
      try {
        trial = await runReleaseTrial(node, { n, k, C, mode: "manual", ipfsMode: "kubo", kuboApiUrl });
      } catch (err) {
        runResults.push({ run: r + 1, error: err.message, passed: false });
        console.log(`    x run failed: ${err.message}`);
        continue;
      }

      const usedRealIpfs = typeof trial.cid === "string" && !trial.cid.startsWith("MOCK-");
      let independentHashMatch = null;
      let containerBytes = null;
      if (usedRealIpfs) {
        const fetched = await kubo.get(trial.cid);
        containerBytes = fetched.length;
        const digest = "0x" + crypto.createHash("sha256").update(fetched).digest("hex");
        independentHashMatch = digest.toLowerCase() === String(trial.fileHashOnChain).toLowerCase();
      }

      const passed =
        usedRealIpfs &&
        independentHashMatch === true &&
        trial.allCentersRecovered &&
        trial.allByteIdentical &&
        trial.deliveryEvents.complete &&
        trial.deliveryEvents.successTrue === n * C;
      runResults.push({
        run: r + 1,
        passed,
        usedRealIpfs,
        cid: trial.cid,
        containerBytes,
        independentHashMatch,
        recoveredCenters: trial.recoveredCenters,
        allByteIdentical: trial.allByteIdentical,
        preTSharesStored: trial.preT.sharesStoredAtCenters,
        latencies: trial.latencies,
        deliveryEvents: trial.deliveryEvents,
        trial,
      });
      console.log(
        `    ${passed ? "ok" : "x"} cid=${trial.cid} recovered=${trial.recoveredCenters}/${C} ` +
          `byteIdentical=${trial.allByteIdentical} hashMatch=${independentHashMatch} ` +
          `release=${trial.latencies.releaseLatencyMs}ms`
      );
    }
  } finally {
    await node.stop();
  }

  const passedRuns = runResults.filter((r) => r.passed).length;
  const okRuns = runResults.filter((r) => r.passed);
  const benchmarks = [
    {
      kind: "count",
      condition: `Real-IPFS golden path runs fully recovered byte-for-byte (n=${n}, k=${k}, C=${C})`,
      key: "golden_path.passed",
      passed: passedRuns,
      total: runResults.length,
      summary: `${passedRuns} of ${runResults.length} runs passed`,
    },
  ];
  if (okRuns.length) {
    benchmarks.push({
      condition: `Real-IPFS release latency, tBlock to first plaintext (n=${n}, k=${k}, C=${C})`,
      key: "releaseLatencyMs",
      unit: "ms",
      rawValues: okRuns.map((r) => r.latencies.releaseLatencyMs),
    });
    benchmarks.push({
      condition: `Real-IPFS full recovery latency, tBlock to all ${C} centers (n=${n}, k=${k})`,
      key: "fullRecoveryLatencyMs",
      unit: "ms",
      rawValues: okRuns.map((r) => r.latencies.fullRecoveryLatencyMs),
    });
  }

  const status = runResults.length > 0 && passedRuns === runResults.length ? "MEASURED" : "FAILED";
  return {
    experiment: "E9",
    status,
    featureF4Status:
      status === "MEASURED" ? "VERIFIED BY EXPERIMENT: scripts/eval/experiments/e9_real_ipfs_e2e.js" : "IMPLEMENTED",
    kuboApiUrl,
    standaloneRpcUrl,
    chainId: rpc.chainId,
    golden_path: { passed: passedRuns, total: runResults.length },
    releaseLatencyMs: okRuns.map((r) => r.latencies.releaseLatencyMs),
    fullRecoveryLatencyMs: okRuns.map((r) => r.latencies.fullRecoveryLatencyMs),
    runs: runResults,
    benchmarks,
  };
}

module.exports = {
  runExperimentE9,
};
