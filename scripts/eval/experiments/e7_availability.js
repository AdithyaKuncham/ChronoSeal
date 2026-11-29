/**
 * Experiment E7: Custodian Availability & Resilience
 *
 * 1. EMPIRICAL availability (real processes): for (n=5, k=3, C=1) and 0..5 custodian processes killed
 *    before T, run a real release and record whether the center actually reconstructed the paper and how
 *    many shares it actually stored. Outcomes are observed, never derived from "online >= k".
 * 2. EMPIRICAL late-center characterization (real processes): centers are started only AFTER T, with a short
 *    custodian retry window. Two conditions:
 *      - late:   centers start after the retry window has expired
 *      - inside: centers start inside the retry window (positive control)
 *    Recorded: shares stored, recovery, custodian delivery states and on-chain success/failure records.
 * 3. ARITHMETIC MODEL WITH ASSUMED UPTIME (never a measurement):
 *    P(success) = sum_{i=k}^n C(n,i) p^i (1-p)^(n-i)
 */

const { probeRpc, attachNode, runReleaseTrial } = require("../release_trial");

function factorial(n) {
  let res = 1;
  for (let i = 2; i <= n; i++) res *= i;
  return res;
}

function combinations(n, k) {
  if (k < 0 || k > n) return 0;
  return factorial(n) / (factorial(k) * factorial(n - k));
}

function binomialThresholdProbability(n, k, p) {
  let prob = 0;
  for (let i = k; i <= n; i++) {
    prob += combinations(n, i) * Math.pow(p, i) * Math.pow(1 - p, n - i);
  }
  return prob;
}

function arithmeticModel(n, k, uptimes) {
  return {
    label: "ARITHMETIC MODEL WITH ASSUMED UPTIME",
    n,
    k,
    formula: "P(success) = sum_{i=k}^n C(n,i) p^i (1-p)^(n-i)",
    points: uptimes.map((p) => ({
      assumedCustodianUptimeP: p,
      computedSystemSuccessProbability: Number(binomialThresholdProbability(n, k, p).toFixed(6)),
      singleFailureProbability: Number((1 - Math.pow(p, n)).toFixed(6)),
      unrecoverableProbability: Number((1 - binomialThresholdProbability(n, k, p)).toFixed(6)),
    })),
  };
}

function summarizeL40Trial(t, retryWindowMs) {
  const perCenterStatuses = t.custodianDeliveryStatus.map((c) => c.perCenter[0].status);
  return {
    centersStartedAfterBlockMs: t.centersStartedAfterBlockMs,
    // Center process boot takes seconds; what matters is when /health first answered, not when spawn was issued
    centerHealthyInsideRetryWindow: t.centersStartedAfterBlockMs < retryWindowMs,
    sharesStoredAtCenter: t.centers[0].sharesStored,
    recovered: t.centers[0].recovered,
    byteIdentical: t.centers[0].byteIdentical,
    custodianStatuses: perCenterStatuses,
    onChainDeliveryRecords: t.deliveryEvents,
  };
}

async function runExperimentE7(options = {}) {
  const cfg = options.e7_availability || {};
  const isQuick = Boolean(options.quick);
  const n = cfg.n || 5;
  const k = cfg.k || 3;
  const offlineList = isQuick ? [0, 3] : cfg.offlineCustodians || [0, 1, 2, 3, 4, 5];
  const runsPerPoint = isQuick ? 1 : cfg.runs || 3;
  const uptimes = cfg.uptimeProbabilities || [0.9, 0.95, 0.99];
  const l40 = {
    retryWindowMs: cfg.l40RetryWindowMs || 3000,
    retryIntervalMs: cfg.l40RetryIntervalMs || 500,
    lateStartMarginMs: cfg.l40LateStartMarginMs || 2000,
    insideStartMs: cfg.l40InsideStartMs || 1000,
    observeMs: cfg.l40ObserveMs || 6000,
    runs: isQuick ? 1 : cfg.l40Runs || 2,
  };
  const standaloneRpcUrl = options.standaloneRpcUrl || "http://127.0.0.1:8545";

  console.log(`\n--- Running Experiment E7: Availability & Resilience (quick=${isQuick}, n=${n}, k=${k}) ---`);

  const model = arithmeticModel(n, k, uptimes);
  const rpc = await probeRpc(standaloneRpcUrl);
  if (!rpc.reachable) {
    console.log(`  - NOT RUN (empirical parts): standalone node unreachable at ${standaloneRpcUrl} (${rpc.reason})`);
    console.log(`    [PREREQUISITE]: npx hardhat node --hostname 127.0.0.1 --port 8545`);
    return {
      experiment: "E7",
      status: "NOT RUN",
      reason: `standalone node unreachable at ${standaloneRpcUrl}: ${rpc.reason}`,
      reproduceCommand: "npm run eval -- --config eval.config.json --only E7",
      arithmeticModel: model,
      benchmarks: [],
    };
  }

  const node = attachNode(standaloneRpcUrl);
  const benchmarks = [];
  const availability = {};
  const l40Results = { config: l40, late: [], inside: [], errors: [] };
  let errors = 0;

  try {
    // ---- 1. Empirical availability ----
    console.log(`  - Empirical availability: offline custodians ${offlineList.join(", ")} (${runsPerPoint} runs each, C=1)`);
    for (const off of offlineList) {
      // Kill the highest-indexed custodians
      const offlineIdx = Array.from({ length: off }, (_, i) => n - 1 - i);
      const runs = [];
      for (let r = 0; r < runsPerPoint; r++) {
        try {
          const t = await runReleaseTrial(node, {
            n,
            k,
            C: 1,
            mode: "manual",
            offlineCustodians: offlineIdx,
            custodianConfigOverrides: { pollIntervalMs: 500 },
            recoveryTimeoutMs: 30000,
            expectRecovery: false,
            expectedDeliveryEvents: n - off,
            auditWaitMs: 15000,
          });
          runs.push({
            run: r + 1,
            offlineCustodians: off,
            onlineCustodians: n - off,
            sharesStoredAtCenter: t.centers[0].sharesStored,
            recovered: t.centers[0].recovered,
            byteIdentical: t.centers[0].byteIdentical,
            releaseLatencyMs: t.latencies.releaseLatencyMs,
            lastReconstructionError: t.centers[0].lastReconstructionError,
            onChainDeliveryRecords: t.deliveryEvents,
          });
          console.log(
            `    [offline=${off}] run ${r + 1}: shares=${t.centers[0].sharesStored} recovered=${t.centers[0].recovered}`
          );
        } catch (err) {
          errors++;
          runs.push({ run: r + 1, error: err.message });
          console.log(`    [offline=${off}] run ${r + 1}: ERROR ${err.message}`);
        }
      }
      const valid = runs.filter((r) => !r.error);
      const recoveredCount = valid.filter((r) => r.recovered && r.byteIdentical).length;
      availability[`offline_${off}`] = {
        offlineCustodians: off,
        onlineCustodians: n - off,
        requiredThreshold: k,
        runsCompleted: valid.length,
        recoveredRuns: recoveredCount,
        successRate: valid.length ? recoveredCount / valid.length : null,
        sharesStoredPerRun: valid.map((r) => r.sharesStoredAtCenter),
        runs,
      };
      benchmarks.push({
        kind: "count",
        condition: `Observed recovery with ${off} of ${n} custodians offline (k=${k}, C=1)`,
        key: `availability.offline_${off}.recoveredRuns`,
        passed: recoveredCount,
        total: valid.length,
        summary: `${recoveredCount} of ${valid.length} runs recovered`,
      });
    }

    // ---- 2. Empirical late-center characterization ----
    const lateStartMs = l40.retryWindowMs + l40.lateStartMarginMs;
    const conditions = isQuick
      ? [["late", lateStartMs]]
      : [
          ["late", lateStartMs],
          ["inside", l40.insideStartMs],
        ];
    for (const [name, startAfter] of conditions) {
      console.log(
        `  - late-center ${name}: centers start ${startAfter} ms after T (custodian retry window ${l40.retryWindowMs} ms, ${l40.runs} runs)`
      );
      for (let r = 0; r < l40.runs; r++) {
        try {
          const t = await runReleaseTrial(node, {
            n,
            k,
            C: 1,
            mode: "manual",
            startCentersAfterMs: startAfter,
            settleAfterStartMs: l40.observeMs,
            custodianConfigOverrides: {
              pollIntervalMs: 250,
              retryWindowMs: l40.retryWindowMs,
              retryIntervalMs: l40.retryIntervalMs,
            },
            expectRecovery: false,
            expectedDeliveryEvents: n,
            auditWaitMs: 10000,
          });
          const s = summarizeL40Trial(t, l40.retryWindowMs);
          l40Results[name].push({ run: r + 1, ...s });
          console.log(
            `    [late-center ${name}] run ${r + 1}: centerHealthyAfterT=${s.centersStartedAfterBlockMs}ms ` +
              `insideWindow=${s.centerHealthyInsideRetryWindow} shares=${s.sharesStoredAtCenter} recovered=${s.recovered} ` +
              `custodianStatuses=${s.custodianStatuses.join("/")} onChain(true/false)=${s.onChainDeliveryRecords.successTrue}/${s.onChainDeliveryRecords.successFalse}`
          );
        } catch (err) {
          errors++;
          l40Results.errors.push({ condition: name, run: r + 1, error: err.message });
          console.log(`    [late-center ${name}] run ${r + 1}: ERROR ${err.message}`);
        }
      }
      const list = l40Results[name];
      const recovered = list.filter((x) => x.recovered && x.byteIdentical).length;
      const mislabeled = list.filter((x) => x.centerHealthyInsideRetryWindow !== (name === "inside")).length;
      if (mislabeled > 0) {
        errors++;
        l40Results.errors.push({
          condition: name,
          error: `${mislabeled} run(s) had the center become healthy on the wrong side of the retry window; adjust l40* timings`,
        });
      }
      benchmarks.push({
        kind: "count",
        condition: `late-center ${name}: center started ${startAfter} ms after T recovered the paper (retry window ${l40.retryWindowMs} ms)`,
        key: `l40Characterization.${name}`,
        passed: recovered,
        total: list.length,
        summary: `${recovered} of ${list.length} runs recovered`,
      });
    }
  } finally {
    await node.stop();
  }

  return {
    experiment: "E7",
    status: errors === 0 ? "MEASURED" : "PARTIAL",
    standaloneRpcUrl,
    chainId: rpc.chainId,
    availability,
    l40Characterization: l40Results,
    arithmeticModel: model,
    benchmarks,
  };
}

module.exports = {
  runExperimentE7,
  binomialThresholdProbability,
};
