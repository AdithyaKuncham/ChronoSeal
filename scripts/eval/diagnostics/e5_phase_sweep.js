#!/usr/bin/env node
/**
 * Diagnostic: does E5's "detection delay" depend on where the release block lands in the custodians'
 * poll cycle?
 *
 * Custodian processes are spawned together and each re-arms setTimeout(pollIntervalMs) after every tick,
 * so they poll roughly in lockstep. If that is what drives detection delay, delaying the release block by
 * d ms (d swept across one poll cycle) should move the delay in a sawtooth, independent of block mode.
 *
 * Runs real trials (scripts/eval/release_trial.js) on the standalone node, manual mode, n=5, k=3, C=3,
 * custodian poll 500 ms. Writes cache/raw-results/diag-e5-phase-<timestamp>/phase_sweep.json.
 *
 * Usage: node scripts/eval/diagnostics/e5_phase_sweep.js [--rpc http://127.0.0.1:8545] [--runs 2]
 */
const fs = require("fs");
const path = require("path");
const { probeRpc, attachNode, runReleaseTrial } = require("../release_trial");

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i !== -1 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

async function main() {
  const rpcUrl = arg("--rpc", "http://127.0.0.1:8545");
  const runsPerDelay = Number(arg("--runs", "2"));
  const pollIntervalMs = 500;
  const delays = [0, 100, 200, 300, 400, 500, 600];

  const rpc = await probeRpc(rpcUrl);
  if (!rpc.reachable) {
    console.error(`NOT RUN: standalone node unreachable at ${rpcUrl} (${rpc.reason})`);
    process.exit(1);
  }

  const node = attachNode(rpcUrl);
  const runs = [];
  try {
    for (let r = 0; r < runsPerDelay; r++) {
      for (const d of delays) {
        const t = await runReleaseTrial(node, {
          n: 5,
          k: 3,
          C: 3,
          mode: "manual",
          preReleaseDelayMs: d,
          custodianConfigOverrides: { pollIntervalMs },
        });
        const firstPerCenter = t.centers.map((c) => c.receivedAtMinusTBlockMs[0]);
        const center0 = t.centers[0].receivedAtMinusTBlockMs;
        const row = {
          preReleaseDelayMs: d,
          repeat: r + 1,
          detectionDelayMs: t.latencies.detectionDelayMs,
          releaseLatencyMs: t.latencies.releaseLatencyMs,
          center0ShareSpreadMs: center0.length ? center0[center0.length - 1] - center0[0] : null,
          firstShareAtEachCenterMs: firstPerCenter,
          allCentersRecovered: t.allCentersRecovered,
        };
        runs.push(row);
        console.log(
          `delay=${String(d).padStart(3)} ms  detection=${row.detectionDelayMs} ms  spread(center0)=${row.center0ShareSpreadMs} ms  recovered=${row.allCentersRecovered}`
        );
      }
    }
  } finally {
    await node.stop();
  }

  const byDelay = delays.map((d) => {
    const vals = runs.filter((x) => x.preReleaseDelayMs === d).map((x) => x.detectionDelayMs);
    return { preReleaseDelayMs: d, detectionDelayMs: vals };
  });

  const now = new Date();
  const stamp = `${now.getFullYear()}${String(now.getMonth() + 1).padStart(2, "0")}${String(now.getDate()).padStart(2, "0")}-${String(now.getHours()).padStart(2, "0")}${String(now.getMinutes()).padStart(2, "0")}${String(now.getSeconds()).padStart(2, "0")}`;
  const outDir = path.resolve(__dirname, "../../../cache/raw-results", `diag-e5-phase-${stamp}`);
  fs.mkdirSync(outDir, { recursive: true });
  const outFile = path.join(outDir, "phase_sweep.json");
  fs.writeFileSync(
    outFile,
    JSON.stringify(
      {
        diagnostic: "E5 detection delay vs release-block phase",
        status: "MEASURED",
        rpcUrl,
        chainId: rpc.chainId,
        config: { n: 5, k: 3, C: 3, mode: "manual", pollIntervalMs, delays, runsPerDelay },
        definitions: {
          preReleaseDelayMs: "wall-clock sleep in the evaluation process before the release block is mined",
          detectionDelayMs: "earliest share stored at any center minus tBlock (same definition as E5)",
          center0ShareSpreadMs: "last minus first share stored at center 0 (how tightly custodians are synchronised)",
        },
        byDelay,
        runs,
      },
      null,
      2
    ),
    "utf8"
  );
  console.log(`\nWrote ${outFile}`);
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
