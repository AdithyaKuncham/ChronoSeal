/**
 * Experiment E5: Multi-Process End-to-End Release & Latency Decomposition
 *
 * Every run is a real release on the operator's standalone node: real owner, custodian and center OS
 * processes (Phase 6 harness), real HTTP pushes, real on-chain audit records, real reconstruction.
 *
 * Timestamps (wall clock, same host, ms resolution) - see scripts/eval/release_trial.js:
 *   tBlock          block with timestamp >= T first observed (manual: hardhat_mine returned;
 *                   interval modes: first 20 ms latest-block poll showing timestamp >= T)
 *   tFirstShare     earliest share STORED by any center (CenterStateManager receivedAt; this is after the
 *                   center's signature / role / time / decryptability checks, not raw socket arrival)
 *   tAllShares      latest, over centers, of the time each center stored its k-th share
 *   tFirstPlaintext earliest center whose plaintext was reconstructed byte-identical
 *   tAllRecovered   last center reconstructed
 * Derived:
 *   detection delay       = tFirstShare - tBlock
 *   all-shares latency    = tAllShares - tBlock
 *   release latency       = tFirstPlaintext - tBlock
 *   full-recovery latency = tAllRecovered - tBlock
 *   block wait (interval modes only) = tBlock - wall time at which chain time reached T
 *     (chain is set to T - 3 s when interval mining starts; second-granularity block timestamps add up to ~1 s jitter)
 *
 * Release-block phase: custodian processes are spawned together and poll in lockstep, so detection delay
 * depends on where the release block lands in their shared poll cycle. With
 * randomizeReleasePhase (default on), each run waits a seeded-random delay drawn uniformly from
 * [0, pollIntervalMs + phaseJitterExtraMs] before the release block is set up, so every point averages over
 * phase instead of inheriting the harness's fixed timing. The delays used are recorded per run.
 *
 * Caveat recorded in the output: reconstruction for every center runs inside the evaluation process
 * (lib/center/reconstruct.js, the same code scripts/center.js --reconstruct calls), so for C > 1 the
 * reconstructions share one CPU thread and tAllRecovered is an upper bound on a truly distributed deployment.
 *
 * Sub-experiments:
 *   S1 block-production modes (manual, interval_1s, interval_12s) at the baseline topology
 *   S2 custodian poll interval sweep
 *   S3 custodian count sweep (k = floor(n/2) + 1)
 *   S4 center count sweep (points exceeding maxChildProcesses are reported NOT RUN with the reason)
 *   S5 concurrent-paper sweep: NOT IMPLEMENTED (reported as such)
 */

const { probeRpc, attachNode, runReleaseTrial } = require("../release_trial");
const { createPrng } = require("../prng");

/**
 * Seeded sampler for the pre-release delay. Each call draws one delay, uniform integer in
 * [0, pollIntervalMs + extraMs], from a Mulberry32 stream started at `seed`. Exported so tests can
 * prove the delays are reproducible from the seed.
 */
function createPhaseSampler({ seed, extraMs }) {
  const prng = createPrng(seed);
  return (pollIntervalMs) => prng.randInt(0, pollIntervalMs + extraMs);
}

// Set per experiment run in runExperimentE5; null means "no phase randomization"
let phaseSampler = null;

function pickPreReleaseDelay(trialOpts) {
  if (!phaseSampler) return 0;
  const poll = (trialOpts.custodianConfigOverrides || {}).pollIntervalMs || 2000;
  return phaseSampler(poll);
}

function parseMode(mode) {
  if (mode === "manual") return { mode: "manual" };
  const m = /^interval_(\d+)s$/.exec(mode);
  if (!m) throw new Error(`Unknown E5 mode '${mode}'`);
  return { mode: "interval", blockIntervalMs: Number(m[1]) * 1000 };
}

function latencyBenchmarks(label, keyPrefix, okTrials, includeBlockWait) {
  const fields = [
    ["detectionDelayMs", "detection delay (tFirstShare - tBlock)"],
    ["allSharesLatencyMs", "all-shares latency (tAllShares - tBlock)"],
    ["releaseLatencyMs", "release latency (tFirstPlaintext - tBlock)"],
    ["fullRecoveryLatencyMs", "full-recovery latency (tAllRecovered - tBlock)"],
  ];
  const out = fields.map(([f, desc]) => ({
    condition: `${label}: ${desc}`,
    key: `${keyPrefix}.${f}`,
    unit: "ms",
    rawValues: okTrials.map((t) => t.latencies[f]),
  }));
  if (includeBlockWait) {
    out.push({
      condition: `${label}: block wait (tBlock - wall time chain reached T)`,
      key: `${keyPrefix}.blockWaitMs`,
      unit: "ms",
      rawValues: okTrials.map((t) => t.blockWaitMs),
    });
  }
  return out;
}

async function runPoint(node, label, keyPrefix, trialOpts, runs, store, benchmarks) {
  const trials = [];
  const errors = [];
  for (let r = 0; r < runs; r++) {
    try {
      const t = await runReleaseTrial(node, { ...trialOpts, preReleaseDelayMs: pickPreReleaseDelay(trialOpts) });
      trials.push(t);
      const ok = t.allCentersRecovered && t.allByteIdentical && t.deliveryEvents.complete;
      console.log(
        `    [${label}] run ${r + 1}/${runs}: ${ok ? "ok" : "INCOMPLETE"} ` +
          `detect=${t.latencies.detectionDelayMs}ms release=${t.latencies.releaseLatencyMs}ms ` +
          `full=${t.latencies.fullRecoveryLatencyMs}ms` +
          (t.blockWaitMs !== null ? ` blockWait=${t.blockWaitMs}ms` : "")
      );
    } catch (err) {
      errors.push({ run: r + 1, error: err.message });
      console.log(`    [${label}] run ${r + 1}/${runs}: ERROR ${err.message}`);
    }
  }
  const okTrials = trials.filter((t) => t.allCentersRecovered && t.allByteIdentical && t.deliveryEvents.complete);

  // Flat per-field arrays so benchmark keys resolve as JSON paths in E5.json
  const point = {
    label,
    config: trialOpts,
    runsAttempted: runs,
    runsSucceeded: okTrials.length,
    errors,
    detectionDelayMs: okTrials.map((t) => t.latencies.detectionDelayMs),
    allSharesLatencyMs: okTrials.map((t) => t.latencies.allSharesLatencyMs),
    releaseLatencyMs: okTrials.map((t) => t.latencies.releaseLatencyMs),
    fullRecoveryLatencyMs: okTrials.map((t) => t.latencies.fullRecoveryLatencyMs),
    blockWaitMs: trialOpts.mode === "interval" ? okTrials.map((t) => t.blockWaitMs) : null,
    preReleaseDelayMs: trials.map((t) => t.config.preReleaseDelayMs),
    trials,
  };
  store[keyPrefix.split(".").pop()] = point;

  benchmarks.push({
    kind: "count",
    condition: `${label}: runs fully recovered byte-for-byte with complete audit trail`,
    key: `${keyPrefix}.runsSucceeded`,
    passed: okTrials.length,
    total: runs,
    summary: `${okTrials.length} of ${runs} runs succeeded`,
  });
  if (okTrials.length) {
    benchmarks.push(...latencyBenchmarks(label, keyPrefix, okTrials, trialOpts.mode === "interval"));
  }
  return okTrials.length === runs;
}

async function runExperimentE5(options = {}) {
  const cfg = options.e5_e2e || {};
  const isQuick = Boolean(options.quick);
  const standaloneRpcUrl = options.standaloneRpcUrl || "http://127.0.0.1:8545";

  console.log(`\n--- Running Experiment E5: Multi-Process E2E Release (quick=${isQuick}) ---`);

  const rpc = await probeRpc(standaloneRpcUrl);
  if (!rpc.reachable) {
    console.log(`  - NOT RUN: standalone node unreachable at ${standaloneRpcUrl} (${rpc.reason})`);
    console.log(`    [PREREQUISITE]: npx hardhat node --hostname 127.0.0.1 --port 8545`);
    return {
      experiment: "E5",
      status: "NOT RUN",
      reason: `standalone node unreachable at ${standaloneRpcUrl}: ${rpc.reason}`,
      reproduceCommand: "npm run eval -- --config eval.config.json --only E5",
      benchmarks: [],
    };
  }

  const runs = isQuick ? 1 : cfg.runs || 10;
  const sweepRuns = isQuick ? 1 : cfg.sweepRuns || 3;
  const base = { n: cfg.n || 5, k: cfg.k || 3, C: cfg.C || 3 };
  const basePoll = cfg.baselinePollIntervalMs || 500;
  const maxProcs = cfg.maxChildProcesses || 16;
  const modes = isQuick ? ["manual"] : cfg.modes || ["manual"];
  const randomizePhase = cfg.randomizeReleasePhase !== false;
  const phaseSeed = cfg.phaseSeed ?? options.seed ?? 1337;
  const phaseExtraMs = cfg.phaseJitterExtraMs ?? 100;
  phaseSampler = randomizePhase ? createPhaseSampler({ seed: phaseSeed, extraMs: phaseExtraMs }) : null;

  const node = attachNode(standaloneRpcUrl);
  const benchmarks = [];
  const result = {
    experiment: "E5",
    standaloneRpcUrl,
    chainId: rpc.chainId,
    releasePhase: randomizePhase
      ? {
          randomized: true,
          prng: "Mulberry32 (scripts/eval/prng.js)",
          seed: phaseSeed,
          delayRangeMs: "uniform integer in [0, custodian pollIntervalMs + phaseJitterExtraMs] per run",
          phaseJitterExtraMs: phaseExtraMs,
        }
      : { randomized: false },
    caveats: [
      "tFirstShare/tAllShares are center 'share stored' times (after validation), not raw socket arrival.",
      "Reconstruction for all centers runs in the evaluation process; for C > 1 tAllRecovered is an upper bound.",
      "Block wait in interval modes carries up to ~1 s jitter from second-granularity block timestamps.",
    ],
    S1_modes: {},
    S2_pollInterval: {},
    S3_custodians: {},
    S4_centers: {},
    S5_papers: {
      status: "NOT IMPLEMENTED",
      reason: "Concurrent multi-paper release is not implemented in the evaluation harness; no values recorded.",
      requestedSweep: cfg.paperSweepP || null,
    },
  };
  let allOk = true;

  try {
    // ---- S1: block-production modes ----
    console.log(`  - S1: modes ${modes.join(", ")} at n=${base.n}, k=${base.k}, C=${base.C}, poll=${basePoll}ms (${runs} runs each)`);
    for (const modeName of modes) {
      const m = parseMode(modeName);
      const ok = await runPoint(
        node,
        `S1 ${modeName} (n=${base.n}, k=${base.k}, C=${base.C})`,
        `S1_modes.${modeName}`,
        { ...base, ...m, custodianConfigOverrides: { pollIntervalMs: basePoll } },
        runs,
        result.S1_modes,
        benchmarks
      );
      allOk = allOk && ok;
    }

    if (isQuick) {
      result.S2_pollInterval = { status: "SKIPPED (quick)" };
      result.S3_custodians = { status: "SKIPPED (quick)" };
      result.S4_centers = { status: "SKIPPED (quick)" };
    } else {
      // ---- S2: custodian poll interval ----
      const polls = cfg.custodianPollIntervalsMs || [];
      console.log(`  - S2: custodian poll intervals ${polls.join(", ")} ms (${sweepRuns} runs each, manual mode)`);
      for (const p of polls) {
        const ok = await runPoint(
          node,
          `S2 poll=${p}ms (n=${base.n}, k=${base.k}, C=${base.C})`,
          `S2_pollInterval.poll_${p}`,
          { ...base, mode: "manual", custodianConfigOverrides: { pollIntervalMs: p } },
          sweepRuns,
          result.S2_pollInterval,
          benchmarks
        );
        allOk = allOk && ok;
      }

      // ---- S3: custodian count ----
      const ns = cfg.custodianSweepN || [];
      console.log(`  - S3: custodian counts ${ns.join(", ")} (${sweepRuns} runs each, manual mode)`);
      for (const n of ns) {
        const k = Math.floor(n / 2) + 1;
        const key = `n_${n}`;
        if (n + base.C > maxProcs) {
          result.S3_custodians[key] = {
            status: "NOT RUN",
            reason: `n + C = ${n + base.C} child processes exceeds maxChildProcesses = ${maxProcs}`,
          };
          console.log(`    [S3 n=${n}] NOT RUN: ${result.S3_custodians[key].reason}`);
          continue;
        }
        const ok = await runPoint(
          node,
          `S3 n=${n}, k=${k} (C=${base.C})`,
          `S3_custodians.${key}`,
          { n, k, C: base.C, mode: "manual", custodianConfigOverrides: { pollIntervalMs: basePoll } },
          sweepRuns,
          result.S3_custodians,
          benchmarks
        );
        allOk = allOk && ok;
      }

      // ---- S4: center count ----
      const cs = cfg.centerSweepC || [];
      console.log(`  - S4: center counts ${cs.join(", ")} (${sweepRuns} runs each, manual mode)`);
      for (const C of cs) {
        const key = `C_${C}`;
        if (base.n + C > maxProcs) {
          result.S4_centers[key] = {
            status: "NOT RUN",
            reason: `n + C = ${base.n + C} child processes exceeds maxChildProcesses = ${maxProcs} (one OS process per center on this host)`,
          };
          console.log(`    [S4 C=${C}] NOT RUN: ${result.S4_centers[key].reason}`);
          continue;
        }
        const ok = await runPoint(
          node,
          `S4 C=${C} (n=${base.n}, k=${base.k})`,
          `S4_centers.${key}`,
          { n: base.n, k: base.k, C, mode: "manual", custodianConfigOverrides: { pollIntervalMs: basePoll } },
          sweepRuns,
          result.S4_centers,
          benchmarks
        );
        allOk = allOk && ok;
      }
    }
  } finally {
    await node.stop();
  }

  // PARTIAL: some runs did not fully recover / errored; successful runs are still reported, failures listed per point
  const anyLatency = benchmarks.some((b) => b.kind !== "count");
  result.status = allOk ? "MEASURED" : anyLatency ? "PARTIAL" : "FAILED";
  result.benchmarks = benchmarks;
  return result;
}

module.exports = {
  runExperimentE5,
  createPhaseSampler,
};
