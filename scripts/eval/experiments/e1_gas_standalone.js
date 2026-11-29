/**
 * Experiment E1: Gas on the Standalone Node
 *
 * Every value is receipt.gasUsed of a real transaction mined by the operator's standalone Hardhat node
 * (standaloneRpcUrl). Each run deploys a fresh ChronoSeal contract and replays the same deterministic
 * transaction sequence, so run-to-run differences would expose non-determinism.
 *
 * Cases:
 *   - deployment
 *   - grantRole per role (first grant of each role to a fresh account)
 *   - registerPaper for n in custodianCounts (CID length 46) and for each CID length in cidLengths (n = 5)
 *   - authorizeCenter per RSA modulus: first insert, second insert, update of an existing center
 *   - revokeCenter: middle element (swap-and-pop) and last element (pop only)
 *   - recordShareDelivery success=true and success=false
 * Per transaction: calldata zero / non-zero byte accounting (EIP-2028).
 * Run 1 only: debug_traceTransaction SSTORE census (count, gas) per case.
 * Derived (labeled ARITHMETIC FROM MEASURED VALUES): per-exam gas
 *   register(n) + authorizeFirst + (C - 1) * authorizeSubsequent + n * C * recordTrue
 *   as a fraction of the node's own reported block gas limit.
 * Reconciliation: side-by-side with the in-process gas audit (cache/raw-results/gas-audit-*) where the
 * audit recorded the same case and parameters.
 *
 * If the node is unreachable the experiment is reported NOT RUN; nothing is labeled MEASURED.
 */

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { ethers } = require("ethers");
const { probeRpc } = require("../release_trial");
const { HARDHAT_PREFUNDED_KEYS } = require("../../../test/e2e/harness");

const ARTIFACT_PATH = path.resolve(__dirname, "../../../artifacts/contracts/ChronoSeal.sol/ChronoSeal.json");
const GAS_AUDIT_DIR = path.resolve(__dirname, "../../../cache/raw-results/gas-audit-baseline");

function computeCalldataMeta(txData) {
  const bytes = Buffer.from(txData.startsWith("0x") ? txData.slice(2) : txData, "hex");
  let zeroBytes = 0;
  let nonZeroBytes = 0;
  for (const b of bytes) {
    if (b === 0) zeroBytes++;
    else nonZeroBytes++;
  }
  const calldataGas = zeroBytes * 4 + nonZeroBytes * 16;
  return {
    totalBytes: bytes.length,
    zeroBytes,
    nonZeroBytes,
    calldataGas,
    intrinsicGas: 21000 + calldataGas,
  };
}

/** Deterministic, non-secret address derived from a label (no private key exists for it). */
function labelAddress(label) {
  return ethers.getAddress("0x" + ethers.keccak256(ethers.toUtf8Bytes(`ChronoSeal/E1/${label}`)).slice(26));
}

/** Deterministic CID-shaped string of exact length (contract stores it opaquely). */
function cidOfLength(len, label) {
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const prefix = len >= 59 ? "bafy" : "Qm";
  let out = prefix;
  let counter = 0;
  while (out.length < len) {
    const h = crypto.createHash("sha256").update(`${label}:${counter++}`).digest();
    for (const b of h) {
      if (out.length >= len) break;
      out += alphabet[b % alphabet.length];
    }
  }
  return out;
}

function paperIdFor(label) {
  return ethers.keccak256(ethers.toUtf8Bytes(`ChronoSeal/E1/paper/${label}`));
}

function fileHashFor(label) {
  return "0x" + crypto.createHash("sha256").update(`ChronoSeal/E1/container/${label}`).digest("hex");
}

async function traceSstores(provider, txHash) {
  const trace = await provider.send("debug_traceTransaction", [
    txHash,
    { disableMemory: true, disableStack: true, disableStorage: true },
  ]);
  let count = 0;
  let gas = 0;
  const costs = {};
  for (const step of trace.structLogs || []) {
    if (step.op === "SSTORE") {
      count++;
      gas += step.gasCost;
      costs[step.gasCost] = (costs[step.gasCost] || 0) + 1;
    }
  }
  return { sstoreCount: count, sstoreGas: gas, sstoreGasCostHistogram: costs, totalSteps: (trace.structLogs || []).length };
}

function loadAuditBaseline() {
  try {
    const raw = JSON.parse(fs.readFileSync(path.join(GAS_AUDIT_DIR, "raw_measurements.json"), "utf8"));
    const auth = JSON.parse(fs.readFileSync(path.join(GAS_AUDIT_DIR, "authorize_center_pems.json"), "utf8"));
    const rec = JSON.parse(fs.readFileSync(path.join(GAS_AUDIT_DIR, "record_share_delivery.json"), "utf8"));
    return { raw, auth, rec, dir: path.relative(path.resolve(__dirname, "../../../cache"), GAS_AUDIT_DIR) };
  } catch (err) {
    return { error: err.message };
  }
}

async function runExperimentE1(options = {}) {
  const cfg = options.e1_gas || {};
  const isQuick = Boolean(options.quick);
  const standaloneRpcUrl = options.standaloneRpcUrl || "http://127.0.0.1:8545";
  const runs = isQuick ? 1 : cfg.runs || 3;
  const custodianCounts = isQuick ? [5] : cfg.custodianCounts || [3, 5, 7, 10, 20];
  const cidLengths = isQuick ? [46] : cfg.cidLengths || [44, 46, 59];
  const rsaKeySizes = isQuick ? [2048] : cfg.rsaKeySizes || [2048, 3072, 4096];
  const scalingPairs = cfg.scalingPairs || [
    { n: 5, C: 3 },
    { n: 5, C: 50 },
    { n: 5, C: 100 },
    { n: 10, C: 100 },
  ];

  console.log(`\n--- Running Experiment E1: Standalone Node Gas Evaluation (quick=${isQuick}) ---`);

  const rpc = await probeRpc(standaloneRpcUrl);
  if (!rpc.reachable) {
    console.log(`  - NOT RUN: standalone node unreachable at ${standaloneRpcUrl} (${rpc.reason})`);
    console.log(`    [PREREQUISITE]: npx hardhat node --hostname 127.0.0.1 --port 8545`);
    return {
      experiment: "E1",
      status: "NOT RUN",
      reason: `standalone node unreachable at ${standaloneRpcUrl}: ${rpc.reason}`,
      reproduceCommand: "npm run eval -- --config eval.config.json --only E1",
      benchmarks: [],
    };
  }

  const artifact = JSON.parse(fs.readFileSync(ARTIFACT_PATH, "utf8"));
  const provider = new ethers.JsonRpcProvider(standaloneRpcUrl, undefined, { staticNetwork: true, cacheTimeout: -1 });
  const owner = new ethers.NonceManager(new ethers.Wallet(HARDHAT_PREFUNDED_KEYS[0], provider));
  // Funded signers for recordShareDelivery (custodians must send their own transactions)
  const deliveryCustodians = [1, 2].map((i) => new ethers.NonceManager(new ethers.Wallet(HARDHAT_PREFUNDED_KEYS[i], provider)));
  const deliveryCustodianAddrs = await Promise.all(deliveryCustodians.map((s) => s.getAddress()));

  // RSA public keys (one per modulus; reused across runs so every run sends identical calldata lengths)
  console.log(`  - Generating RSA public keys for moduli ${rsaKeySizes.join(", ")}...`);
  const pems = {};
  for (const bits of rsaKeySizes) {
    pems[bits] = [0, 1].map(
      () =>
        crypto.generateKeyPairSync("rsa", {
          modulusLength: bits,
          publicKeyEncoding: { type: "spki", format: "pem" },
          privateKeyEncoding: { type: "pkcs8", format: "pem" },
        }).publicKey
    );
  }

  const cases = {}; // caseKey -> { condition, gasUsed: [], calldata, trace }
  function record(caseKey, condition, receipt, tx, extra = {}) {
    if (!cases[caseKey]) {
      cases[caseKey] = { condition, gasUsed: [], txHashes: [], calldata: computeCalldataMeta(tx.data), ...extra };
    }
    cases[caseKey].gasUsed.push(Number(receipt.gasUsed));
    cases[caseKey].txHashes.push(receipt.hash);
  }

  async function send(contractFn, args) {
    const tx = await contractFn(...args);
    const receipt = await tx.wait();
    if (receipt.status !== 1) throw new Error(`Transaction reverted: ${tx.hash}`);
    return { tx, receipt };
  }

  const latestBlock = await provider.getBlock("latest");
  const blockGasLimit = Number(latestBlock.gasLimit);

  for (let run = 1; run <= runs; run++) {
    console.log(`  - Run ${run}/${runs}: fresh deployment and transaction sequence`);
    const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode, owner);
    const deployTx = await factory.getDeployTransaction();
    const deployed = await factory.deploy();
    const deployReceipt = await deployed.deploymentTransaction().wait();
    record("deploy", "Contract deployment", deployReceipt, { data: deployTx.data });
    const c = deployed.connect(owner);

    const OWNER_ROLE = await c.OWNER_ROLE();
    const CUSTODIAN_ROLE = await c.CUSTODIAN_ROLE();
    const CENTER_ROLE = await c.CENTER_ROLE();
    const AUDITOR_ROLE = await c.AUDITOR_ROLE();

    // grantRole: first grant of each role
    const ownerAddr = await owner.getAddress();
    for (const [name, role, who] of [
      ["OWNER_ROLE", OWNER_ROLE, ownerAddr],
      ["CUSTODIAN_ROLE", CUSTODIAN_ROLE, labelAddress("custodian-0")],
      ["CENTER_ROLE", CENTER_ROLE, labelAddress("center-0")],
      ["AUDITOR_ROLE", AUDITOR_ROLE, labelAddress("auditor-0")],
    ]) {
      const { tx, receipt } = await send(c.grantRole, [role, who]);
      record(`grantRole.${name}`, `grantRole(${name}) first grant`, receipt, tx);
    }

    // Custodian roles for all register cases (not measured separately beyond the first grant above)
    const maxN = Math.max(...custodianCounts, 5);
    const custAddrs = [labelAddress("custodian-0")];
    for (let i = 1; i < maxN; i++) {
      const a = labelAddress(`custodian-${i}`);
      await send(c.grantRole, [CUSTODIAN_ROLE, a]);
      custAddrs.push(a);
    }
    for (const a of deliveryCustodianAddrs) await send(c.grantRole, [CUSTODIAN_ROLE, a]);

    const now = (await provider.getBlock("latest")).timestamp;
    const T = now + 3600;

    // registerPaper sweep over n (CID length 46)
    for (const n of custodianCounts) {
      const k = Math.min(3, n);
      const label = `reg-n${n}`;
      const { tx, receipt } = await send(c.registerPaper, [
        paperIdFor(label),
        cidOfLength(46, label),
        fileHashFor(label),
        T,
        k,
        custAddrs.slice(0, n),
      ]);
      record(`registerPaper.n_${n}`, `registerPaper n=${n}, k=${k}, CID 46 chars`, receipt, tx, { n, k, cidLength: 46 });
    }

    // registerPaper sweep over CID length (n = 5, k = 3)
    for (const len of cidLengths) {
      const label = `reg-cid${len}`;
      const { tx, receipt } = await send(c.registerPaper, [
        paperIdFor(label),
        cidOfLength(len, label),
        fileHashFor(label),
        T,
        3,
        custAddrs.slice(0, 5),
      ]);
      record(`registerPaper.cid_${len}`, `registerPaper n=5, k=3, CID ${len} chars`, receipt, tx, {
        n: 5,
        k: 3,
        cidLength: len,
      });
    }

    // authorizeCenter per RSA modulus, each on its own paper so "first insert" is the first center of that paper
    for (const bits of rsaKeySizes) {
      const label = `auth-${bits}`;
      const pid = paperIdFor(label);
      await send(c.registerPaper, [pid, cidOfLength(46, label), fileHashFor(label), T, 3, custAddrs.slice(0, 5)]);
      const centerA = labelAddress(`center-${bits}-A`);
      const centerB = labelAddress(`center-${bits}-B`);
      await send(c.grantRole, [CENTER_ROLE, centerA]);
      await send(c.grantRole, [CENTER_ROLE, centerB]);
      const endpointA = "https://center-a.example.org/receive-share";
      const endpointB = "https://center-b.example.org/receive-share";
      let r = await send(c.authorizeCenter, [pid, centerA, pems[bits][0], endpointA]);
      record(`authorizeCenter.rsa${bits}.firstInsert`, `authorizeCenter RSA-${bits} PEM (${pems[bits][0].length} B), first center on paper`, r.receipt, r.tx, { pemBytes: pems[bits][0].length });
      r = await send(c.authorizeCenter, [pid, centerB, pems[bits][1], endpointB]);
      record(`authorizeCenter.rsa${bits}.secondInsert`, `authorizeCenter RSA-${bits} PEM, second center on paper`, r.receipt, r.tx, { pemBytes: pems[bits][1].length });
      r = await send(c.authorizeCenter, [pid, centerA, pems[bits][0], endpointA]);
      record(`authorizeCenter.rsa${bits}.update`, `authorizeCenter RSA-${bits} PEM, update existing center (identical PEM and endpoint re-sent)`, r.receipt, r.tx, { pemBytes: pems[bits][0].length });
    }

    // revokeCenter: swap-and-pop (middle) and pop-only (last), on a 3-center paper with 2048-bit keys
    {
      const bits = rsaKeySizes[0];
      const label = "revoke";
      const pid = paperIdFor(label);
      await send(c.registerPaper, [pid, cidOfLength(46, label), fileHashFor(label), T, 3, custAddrs.slice(0, 5)]);
      const centers = ["R0", "R1", "R2"].map((s) => labelAddress(`center-${s}`));
      for (let i = 0; i < centers.length; i++) {
        await send(c.grantRole, [CENTER_ROLE, centers[i]]);
        await send(c.authorizeCenter, [pid, centers[i], pems[bits][i % 2], `https://r${i}.example.org/receive-share`]);
      }
      let r = await send(c.revokeCenter, [pid, centers[0]]);
      record("revokeCenter.swapAndPop", `revokeCenter non-last center (swap-and-pop), RSA-${bits} entry`, r.receipt, r.tx);
      r = await send(c.revokeCenter, [pid, centers[1]]);
      record("revokeCenter.popLast", `revokeCenter last center (pop only), RSA-${bits} entry`, r.receipt, r.tx);
    }

    // recordShareDelivery after T
    {
      const bits = rsaKeySizes[0];
      const label = "delivery";
      const pid = paperIdFor(label);
      await send(c.registerPaper, [pid, cidOfLength(46, label), fileHashFor(label), T, 1, deliveryCustodianAddrs]);
      const center = labelAddress("center-delivery");
      await send(c.grantRole, [CENTER_ROLE, center]);
      await send(c.authorizeCenter, [pid, center, pems[bits][0], "https://d.example.org/receive-share"]);
      const nowTs = (await provider.getBlock("latest")).timestamp;
      await provider.send("evm_setNextBlockTimestamp", [Math.max(T, nowTs + 1)]);
      await provider.send("hardhat_mine", ["0x1"]);
      let r = await send(c.connect(deliveryCustodians[0]).recordShareDelivery, [pid, center, true]);
      record("recordShareDelivery.true", "recordShareDelivery success=true (first record)", r.receipt, r.tx);
      r = await send(c.connect(deliveryCustodians[1]).recordShareDelivery, [pid, center, false]);
      record("recordShareDelivery.false", "recordShareDelivery success=false", r.receipt, r.tx);
    }
  }

  // ---- SSTORE census from run 1 transactions ----
  console.log("  - Tracing run-1 transactions with debug_traceTransaction (SSTORE census)...");
  for (const [key, cs] of Object.entries(cases)) {
    try {
      cs.traceRun1 = await traceSstores(provider, cs.txHashes[0]);
    } catch (err) {
      cs.traceRun1 = { error: err.message };
    }
  }

  provider.destroy();

  // ---- Benchmarks ----
  const median = (arr) => {
    const s = [...arr].sort((a, b) => a - b);
    const m = Math.floor(s.length / 2);
    return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
  };
  const benchmarks = Object.entries(cases).map(([key, cs]) => ({
    condition: cs.condition,
    key: `cases.${key}.gasUsed`,
    unit: "gas",
    rawValues: cs.gasUsed,
  }));
  const deterministic = Object.fromEntries(
    Object.entries(cases).map(([k, cs]) => [k, new Set(cs.gasUsed).size === 1])
  );

  // ---- Per-exam arithmetic from measured medians ----
  const authBits = rsaKeySizes[0];
  const scalingTable = scalingPairs
    .filter((p) => cases[`registerPaper.n_${p.n}`])
    .map((p) => {
      const reg = median(cases[`registerPaper.n_${p.n}`].gasUsed);
      const a1 = median(cases[`authorizeCenter.rsa${authBits}.firstInsert`].gasUsed);
      const a2 = median(cases[`authorizeCenter.rsa${authBits}.secondInsert`].gasUsed);
      const rec = median(cases["recordShareDelivery.true"].gasUsed);
      const authorizeGas = a1 + (p.C - 1) * a2;
      const deliveryGas = p.n * p.C * rec;
      const total = reg + authorizeGas + deliveryGas;
      return {
        custodiansN: p.n,
        centersC: p.C,
        registerGas: reg,
        authorizeGas,
        deliveryGas,
        totalExamGas: total,
        nodeBlockGasLimit: blockGasLimit,
        fractionOfNodeBlockGasLimit: Number((total / blockGasLimit).toFixed(4)),
        maxSingleTxGas: Math.max(reg, a1, a2, rec),
      };
    });

  // ---- Reconciliation with the in-process gas audit (same parameters only) ----
  const audit = loadAuditBaseline();
  const reconciliation = [];
  if (!audit.error) {
    const auditReg = audit.raw.phase3Measurements || [];
    const auditReg44 = auditReg.filter((m) => m.n === 5 && m.k === 3 && m.cidLength === 44).map((m) => m.gasUsed);
    if (auditReg44.length && cases["registerPaper.cid_44"]) {
      reconciliation.push({
        case: "registerPaper n=5, k=3, CID 44 chars",
        standaloneMedian: median(cases["registerPaper.cid_44"].gasUsed),
        auditValues: auditReg44,
        auditSource: `${audit.dir}/raw_measurements.json#phase3Measurements`,
      });
    }
    for (const a of audit.auth.authResults || []) {
      for (const [phase, auditField] of [
        ["firstInsert", "firstInsertGas"],
        ["secondInsert", "secondInsertGas"],
        ["update", "updateGas"],
      ]) {
        const cs = cases[`authorizeCenter.rsa${a.keySizeBits}.${phase}`];
        if (!cs || typeof a[auditField] !== "number") continue;
        reconciliation.push({
          case: `authorizeCenter RSA-${a.keySizeBits} ${phase}`,
          standaloneMedian: median(cs.gasUsed),
          standalonePemBytes: cs.pemBytes,
          auditValues: [a[auditField]],
          auditPemBytes: a.pemLengthBytes,
          auditSource: `${audit.dir}/authorize_center_pems.json#authResults[keySizeBits=${a.keySizeBits}].${auditField}`,
          note: "Gas also depends on the endpoint string length, which may differ between the two harnesses.",
        });
      }
    }
    if (audit.rec.firstCallSuccessTrue && cases["recordShareDelivery.true"]) {
      reconciliation.push({
        case: "recordShareDelivery success=true",
        standaloneMedian: median(cases["recordShareDelivery.true"].gasUsed),
        auditValues: [audit.rec.firstCallSuccessTrue.gasUsed],
        auditSource: `${audit.dir}/record_share_delivery.json#firstCallSuccessTrue`,
      });
    }
  }

  const allDeterministic = Object.values(deterministic).every(Boolean);
  console.log(
    `  - ${Object.keys(cases).length} cases x ${runs} runs measured; identical across runs: ${allDeterministic}; block gas limit ${blockGasLimit}`
  );

  return {
    experiment: "E1",
    status: "MEASURED",
    standaloneRpcUrl,
    chainId: rpc.chainId,
    runs,
    nodeBlockGasLimit: blockGasLimit,
    identicalAcrossRuns: deterministic,
    cases,
    scalingFormula: "register(n) + authorizeFirst + (C - 1) * authorizeSubsequent + n * C * recordTrue",
    scalingTableLabel: "ARITHMETIC FROM MEASURED VALUES",
    scalingTable,
    reconciliationWithInProcessAudit: audit.error ? { unavailable: audit.error } : reconciliation,
    benchmarks,
  };
}

module.exports = {
  runExperimentE1,
  computeCalldataMeta,
};
