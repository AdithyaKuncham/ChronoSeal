/**
 * ChronoSeal Evaluation: Real Multi-Process Release Trial
 *
 * Shared driver for experiments E5 (end-to-end release), E7 (availability) and
 * E9 (real-IPFS golden path). Every number this module returns is observed from a real
 * run: a standalone Hardhat node, real owner/custodian/center OS processes (spawned via
 * the Phase 6 harness in test/e2e/harness.js) and, for E9, a real Kubo daemon.
 *
 * Timestamp sources (all wall-clock Date.now() on the same host, millisecond resolution):
 *   tBlock          - evaluation process: manual mode = hardhat_mine for the block at T returned;
 *                     interval modes = first eth_getBlockByNumber("latest") poll (20 ms) that shows timestamp >= T
 *   share receivedAt- center process: CenterStateManager.recordShare() (share accepted and stored,
 *                     i.e. AFTER signature / role / time / decryptability checks, not raw socket arrival)
 *   tPlaintext      - evaluation process: lib/center/reconstruct.js reconstructPaper() resolved with
 *                     byte-identical plaintext; reconstruction starts on the first 20 ms poll of the center
 *                     state file that shows >= k shares
 */

const fs = require("fs");
const path = require("path");
const http = require("http");
const { ethers } = require("ethers");

const harness = require("../../test/e2e/harness");
const { reconstructPaper } = require("../../lib/center/reconstruct");
const { MockIpfsAdapter } = require("../../lib/ipfs/mock");
const { KuboIpfsAdapter } = require("../../lib/ipfs/kubo");

const ARTIFACT_PATH = path.resolve(__dirname, "../../artifacts/contracts/ChronoSeal.sol/ChronoSeal.json");
const MOCK_IPFS_DIR = path.resolve(__dirname, "../../out/mock-ipfs");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * Raw JSON-RPC call with a hard timeout (ethers' provider retries network detection forever).
 */
function rpcCall(url, method, params = [], timeoutMs = 1500) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method, params });
    const u = new URL(url);
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: u.pathname || "/",
        method: "POST",
        agent: false,
        headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) },
      },
      (res) => {
        let d = "";
        res.on("data", (c) => (d += c));
        res.on("end", () => {
          try {
            const parsed = JSON.parse(d);
            if (parsed.error) reject(new Error(parsed.error.message));
            else resolve(parsed.result);
          } catch (e) {
            reject(e);
          }
        });
      }
    );
    req.on("error", reject);
    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`RPC timeout after ${timeoutMs}ms`));
    });
    req.write(body);
    req.end();
  });
}

/**
 * Probe a standalone node. Returns { reachable, reason?, chainId?, blockGasLimit? }.
 */
async function probeRpc(url) {
  try {
    const chainId = await rpcCall(url, "eth_chainId");
    const block = await rpcCall(url, "eth_getBlockByNumber", ["latest", false]);
    return {
      reachable: true,
      chainId: Number(chainId),
      blockGasLimit: Number(block.gasLimit),
      latestTimestamp: Number(block.timestamp),
    };
  } catch (err) {
    return { reachable: false, reason: err.message };
  }
}

/**
 * Attach to an already-running standalone node (started by the operator in its own window).
 * Exposes the same controller surface as harness.startStandaloneNode(), minus process ownership.
 */
function attachNode(rpcUrl) {
  const provider = new ethers.JsonRpcProvider(rpcUrl, undefined, { staticNetwork: true, cacheTimeout: -1 });
  return {
    rpcUrl,
    provider,
    async setAutomine(auto) {
      await provider.send("evm_setAutomine", [auto]);
    },
    async setIntervalMining(intervalMs) {
      await provider.send("evm_setIntervalMining", [intervalMs]);
    },
    async setNextBlockTimestamp(ts) {
      await provider.send("evm_setNextBlockTimestamp", [Number(ts)]);
    },
    async mine(blocks = 1) {
      await provider.send("hardhat_mine", ["0x" + Number(blocks).toString(16)]);
    },
    async getTimestamp() {
      const b = await provider.getBlock("latest");
      return b.timestamp;
    },
    async increaseTimeTo(ts) {
      await provider.send("evm_setNextBlockTimestamp", [Number(ts)]);
      await provider.send("hardhat_mine", ["0x1"]);
    },
    async stop() {
      provider.destroy();
    },
  };
}

function readJsonSafe(filePath) {
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      if (!fs.existsSync(filePath)) return null;
      return JSON.parse(fs.readFileSync(filePath, "utf8"));
    } catch {
      // atomic rename in progress; retry
    }
  }
  return null;
}

function centerShares(ctr, paperIdLower) {
  const st = readJsonSafe(ctr.statePath);
  if (!st || !st.papers || !st.papers[paperIdLower]) return [];
  return Object.values(st.papers[paperIdLower].shares || {});
}

function custodianDeliveries(cust, paperIdLower) {
  const st = readJsonSafe(cust.statePath);
  if (!st || !st.deliveries || !st.deliveries[paperIdLower]) return {};
  return st.deliveries[paperIdLower];
}

/**
 * Run one real release trial.
 *
 * @param {object} node controller from attachNode()
 * @param {object} opts
 *   n, k, C                       topology
 *   mode                          "manual" | "interval"
 *   blockIntervalMs               interval mining period (interval mode)
 *   intervalLeadSeconds           chain is set to T - lead before interval mining starts (default 3)
 *   ipfsMode, kuboApiUrl          "mock" | "kubo"
 *   custodianConfigOverrides      e.g. { pollIntervalMs: 2000 }
 *   offlineCustodians             custodian indexes killed before T
 *   startCentersAfterMs           if set, centers are NOT started before T; they start this long after tBlock
 *   recoveryTimeoutMs             max wait after tBlock for all centers to recover
 *   settleAfterStartMs            (late-center mode) observation window after centers start
 */
async function runReleaseTrial(node, opts = {}) {
  const n = opts.n || 5;
  const k = opts.k || 3;
  const C = opts.C || 3;
  const mode = opts.mode || "manual";
  const blockIntervalMs = opts.blockIntervalMs || 1000;
  const intervalLeadSeconds = opts.intervalLeadSeconds || 3;
  const offline = opts.offlineCustodians || [];
  const recoveryTimeoutMs = opts.recoveryTimeoutMs || 60000;
  const lateCenters = typeof opts.startCentersAfterMs === "number";

  const tSetupStart = Date.now();
  const top = await harness.setupE2ETopology(node, {
    n,
    k,
    C,
    releaseLeadSeconds: 3600,
    ipfsMode: opts.ipfsMode || "mock",
    kuboApiUrl: opts.kuboApiUrl,
    custodianConfigOverrides: opts.custodianConfigOverrides || {},
  });
  const setupMs = Date.now() - tSetupStart;
  const paperIdLower = top.paperIdBytes32.toLowerCase();
  const T = Number(top.releaseTime);

  const result = {
    paperId: top.paperIdBytes32,
    runId: top.runId,
    config: {
      n,
      k,
      C,
      mode,
      blockIntervalMs: mode === "interval" ? blockIntervalMs : null,
      ipfsMode: top.ipfsMode,
      offlineCustodians: offline,
      startCentersAfterMs: lateCenters ? opts.startCentersAfterMs : null,
      preReleaseDelayMs: opts.preReleaseDelayMs || 0,
      custodianConfigOverrides: opts.custodianConfigOverrides || {},
    },
    cid: top.manifest.cid,
    fileHashOnChain: null,
    releaseTime: T,
    setupMs,
  };

  const contract = new ethers.Contract(
    top.contractAddress,
    JSON.parse(fs.readFileSync(ARTIFACT_PATH, "utf8")).abi,
    node.provider
  );
  const onChainPaper = await contract.getPaper(top.paperIdBytes32);
  result.fileHashOnChain = onChainPaper.fileHash;

  const ipfs =
    top.ipfsMode === "kubo" ? new KuboIpfsAdapter(top.kuboApiUrl) : new MockIpfsAdapter(MOCK_IPFS_DIR);

  const procs = await harness.spawnE2EProcesses(top, { skipCenters: lateCenters });
  let intervalMiningOn = false;

  try {
    for (const idx of offline) procs.stopCustodian(idx);

    // ---- Pre-T observation: nothing may have been delivered yet ----
    result.preT = {
      chainTimestamp: await node.getTimestamp(),
      sharesStoredAtCenters: lateCenters ? null : top.centers.map((c) => centerShares(c, paperIdLower).length),
    };

    // ---- Reach T ----
    let tBlock;
    let tIntervalStart = null;
    // Optional wall-clock delay before the release block is set up. Custodians spawned together poll in
    // lockstep, so this shifts where the block lands in their poll cycle (phase diagnostic, randomized E5).
    if (opts.preReleaseDelayMs > 0) await sleep(opts.preReleaseDelayMs);
    if (mode === "manual") {
      await node.setNextBlockTimestamp(T);
      await node.mine(1);
      tBlock = Date.now();
    } else {
      await node.setNextBlockTimestamp(T - intervalLeadSeconds);
      await node.mine(1);
      await node.setAutomine(false);
      await node.setIntervalMining(blockIntervalMs);
      intervalMiningOn = true;
      tIntervalStart = Date.now();
      const pollDeadline = tIntervalStart + intervalLeadSeconds * 1000 + blockIntervalMs * 3 + 10000;
      for (;;) {
        const b = await node.provider.getBlock("latest");
        if (b && b.timestamp >= T) break;
        if (Date.now() > pollDeadline) throw new Error("Block with timestamp >= T was not observed in time");
        await sleep(20);
      }
      tBlock = Date.now();
    }
    result.tBlock = tBlock;
    result.blockWaitMs =
      mode === "interval" ? tBlock - (tIntervalStart + intervalLeadSeconds * 1000) : null;

    let tCentersStarted = null;
    if (lateCenters) {
      await sleep(opts.startCentersAfterMs);
      for (let j = 0; j < top.centers.length; j++) procs.restartCenter(j);
      await harness.pollUntil(async () => {
        for (const ctr of top.centers) {
          const ok = await new Promise((res) => {
            const req = http.get(`http://127.0.0.1:${ctr.port}/health`, { agent: false }, (resp) => {
              resp.resume();
              res(resp.statusCode === 200);
            });
            req.on("error", () => res(false));
          });
          if (!ok) return false;
        }
        return true;
      }, 20000, 100);
      tCentersStarted = Date.now();
      result.centersStartedAfterBlockMs = tCentersStarted - tBlock;
    }

    // ---- Observe deliveries and reconstruct as soon as each center holds >= k shares ----
    const onlineCustodians = n - offline.length;
    const centerRuns = top.centers.map((ctr) => ({
      index: ctr.index,
      address: ctr.address,
      recovered: false,
      inFlight: null,
      tPlaintext: null,
      byteIdentical: null,
      attempts: 0,
      lastError: null,
    }));
    const k1Packages = top.centers.map((ctr) => readJsonSafe(ctr.k1PackagePath));
    const expectedPlaintext = Buffer.from(top.paperContent, "utf8");

    const deadline = (tCentersStarted || tBlock) + (lateCenters ? opts.settleAfterStartMs || 5000 : recoveryTimeoutMs);
    let stalledSince = null;

    while (Date.now() < deadline) {
      let allDone = true;
      let allStalled = true;
      for (let j = 0; j < top.centers.length; j++) {
        const run = centerRuns[j];
        if (run.recovered) continue;
        allDone = false;
        const shares = centerShares(top.centers[j], paperIdLower);
        if (shares.length < onlineCustodians) allStalled = false;
        if (shares.length >= k && !run.inFlight) {
          run.attempts++;
          const outFilePath = path.join(top.centers[j].outDir, "recovered_paper.txt");
          run.inFlight = reconstructPaper({
            paperId: top.paperIdBytes32,
            rsaPrivateKeyPem: top.centers[j].rsaPrivateKeyPem,
            centerK1Package: k1Packages[j],
            shares,
            contract,
            ipfs,
            outFilePath,
          })
            .then((r) => {
              run.tPlaintext = Date.now();
              run.recovered = true;
              run.byteIdentical = Buffer.from(r.plaintextBuffer).equals(expectedPlaintext);
              run.sharesUsed = shares.length;
            })
            .catch((err) => {
              run.lastError = err.message;
            })
            .finally(() => {
              run.inFlight = null;
            });
        }
      }
      if (allDone) break;
      // Early exit when every pending center already holds every share that can still arrive and it is < k
      if (allStalled && onlineCustodians < k) {
        stalledSince = stalledSince || Date.now();
        if (Date.now() - stalledSince > 1500) break;
      } else {
        stalledSince = null;
      }
      await sleep(20);
    }
    await Promise.all(centerRuns.filter((r) => r.inFlight).map((r) => r.inFlight));
    result.observationEndedAt = Date.now();

    // ---- Final per-center share records (exact receivedAt from center processes) ----
    const centerDetails = top.centers.map((ctr, j) => {
      const shares = centerShares(ctr, paperIdLower);
      const receivedAts = shares.map((s) => s.receivedAt).sort((a, b) => a - b);
      return {
        index: ctr.index,
        sharesStored: shares.length,
        receivedAtMinusTBlockMs: receivedAts.map((t) => t - tBlock),
        kthShareMinusTBlockMs: receivedAts.length >= k ? receivedAts[k - 1] - tBlock : null,
        recovered: centerRuns[j].recovered,
        byteIdentical: centerRuns[j].byteIdentical,
        plaintextMinusTBlockMs: centerRuns[j].tPlaintext ? centerRuns[j].tPlaintext - tBlock : null,
        reconstructionAttempts: centerRuns[j].attempts,
        lastReconstructionError: centerRuns[j].recovered ? null : centerRuns[j].lastError,
      };
    });
    result.centers = centerDetails;

    const allReceived = centerDetails.flatMap((c) => c.receivedAtMinusTBlockMs);
    const recovered = centerDetails.filter((c) => c.recovered);
    result.recoveredCenters = recovered.length;
    result.allCentersRecovered = recovered.length === C;
    result.allByteIdentical = recovered.length === C && recovered.every((c) => c.byteIdentical === true);
    result.latencies = {
      detectionDelayMs: allReceived.length ? Math.min(...allReceived) : null,
      allSharesLatencyMs: centerDetails.every((c) => c.kthShareMinusTBlockMs !== null)
        ? Math.max(...centerDetails.map((c) => c.kthShareMinusTBlockMs))
        : null,
      releaseLatencyMs: recovered.length ? Math.min(...recovered.map((c) => c.plaintextMinusTBlockMs)) : null,
      fullRecoveryLatencyMs: recovered.length === C ? Math.max(...recovered.map((c) => c.plaintextMinusTBlockMs)) : null,
    };

    // ---- On-chain audit events, then custodian-side delivery state ----
    if (intervalMiningOn) {
      // Let pending audit transactions land before reading events
      await node.setIntervalMining(0);
      await node.setAutomine(true);
      intervalMiningOn = false;
      await node.mine(1);
    }
    // Custodians record deliveries on-chain after their HTTP push succeeds, so audit events can trail
    // plaintext recovery. Wait (bounded) until every expected (online custodian x center) record lands.
    const expectedEvents = opts.expectedDeliveryEvents ?? onlineCustodians * C;
    const auditWaitMs = opts.auditWaitMs ?? 20000;
    const filter = contract.filters.ShareDeliveryRecorded(top.paperIdBytes32);
    const tAuditStart = Date.now();
    let events = await contract.queryFilter(filter);
    while (events.length < expectedEvents && Date.now() - tAuditStart < auditWaitMs) {
      await sleep(250);
      events = await contract.queryFilter(filter);
    }
    result.deliveryEvents = {
      expected: expectedEvents,
      total: events.length,
      successTrue: events.filter((e) => e.args[3] === true).length,
      successFalse: events.filter((e) => e.args[3] === false).length,
      complete: events.length >= expectedEvents,
      waitedMs: Date.now() - tAuditStart,
    };

    result.custodianDeliveryStatus = top.custodians.map((cust) => {
      const d = custodianDeliveries(cust, paperIdLower);
      return {
        index: cust.index,
        offline: offline.includes(cust.index),
        perCenter: top.centers.map((ctr) => {
          const rec = d[ctr.address.toLowerCase()] || null;
          return rec
            ? {
                status: rec.status,
                attempts: rec.attempts || 0,
                recordedOnChain: Boolean(rec.recordedOnChain),
                lastError: rec.lastError || null,
              }
            : { status: "none", attempts: 0, recordedOnChain: false, lastError: null };
        }),
      };
    });
  } finally {
    if (intervalMiningOn) {
      try {
        await node.setIntervalMining(0);
        await node.setAutomine(true);
        await node.mine(1);
      } catch {}
    }
    procs.stopAll();
    await sleep(300);
  }

  // Keep run artifacts only when something went wrong (they contain synthetic test keys)
  const ok = opts.expectRecovery === false ? true : result.allCentersRecovered;
  if (ok && !opts.keepRunDir) {
    try {
      fs.rmSync(top.runDir, { recursive: true, force: true });
    } catch {}
  } else {
    result.runDir = top.runDir;
  }

  return result;
}

module.exports = {
  rpcCall,
  probeRpc,
  attachNode,
  runReleaseTrial,
};
