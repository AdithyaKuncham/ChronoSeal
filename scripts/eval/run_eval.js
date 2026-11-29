#!/usr/bin/env node
/**
 * ChronoSeal Official Evaluation Harness & CLI Entrypoint
 *
 * Usage:
 *   node scripts/eval/run_eval.js --config <path> [--only <expId>] [--quick]
 *   npm run eval -- --config eval.config.json [--only E2] [--quick]
 */

const fs = require("fs");
const path = require("path");
const { gatherEnvironmentFacts } = require("./environment");
const { summarizeEvaluationResults } = require("./summarizer");

// Import experiment runners
const { runExperimentE1 } = require("./experiments/e1_gas_standalone");
const { runExperimentE2 } = require("./experiments/e2_crypto");
const { runExperimentE3 } = require("./experiments/e3_ipfs");
const { runExperimentE4 } = require("./experiments/e4_center_reconstruction");
const { runExperimentE5 } = require("./experiments/e5_e2e_release");
const { runExperimentE6 } = require("./experiments/e6_rejection_trials");
const { runExperimentE7 } = require("./experiments/e7_availability");
const { runExperimentE8 } = require("./experiments/e8_overheads");
const { runExperimentE9 } = require("./experiments/e9_real_ipfs_e2e");

function parseArgs() {
  const args = process.argv.slice(2);
  const options = {
    configPath: "eval.config.json",
    only: null,
    quick: false,
    outDir: null
  };

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--config" && args[i + 1]) {
      options.configPath = args[i + 1];
      i++;
    } else if (args[i] === "--only" && args[i + 1]) {
      options.only = args[i + 1].toUpperCase();
      i++;
    } else if (args[i] === "--quick") {
      options.quick = true;
    } else if (args[i] === "--outDir" && args[i + 1]) {
      options.outDir = args[i + 1];
      i++;
    }
  }

  return options;
}

function validateConfig(config) {
  // Reject non-localhost RPC URLs
  if (config.standaloneRpcUrl) {
    const isLocal = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?/i.test(config.standaloneRpcUrl);
    if (!isLocal) {
      throw new Error(`Security rejection: non-localhost RPC URL detected: '${config.standaloneRpcUrl}'`);
    }
  }
  if (config.kuboApiUrl) {
    const isLocal = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?/i.test(config.kuboApiUrl);
    if (!isLocal) {
      throw new Error(`Security rejection: non-localhost IPFS API URL detected: '${config.kuboApiUrl}'`);
    }
  }

  // Reject invalid run counts below 1
  for (const [key, section] of Object.entries(config)) {
    if (section && typeof section === "object" && typeof section.runs === "number") {
      if (section.runs < 1) {
        throw new Error(`Invalid configuration: runs in section '${key}' must be >= 1 (got ${section.runs})`);
      }
    }
  }
}

function getFormattedTimestamp() {
  const now = new Date();
  const yyyy = now.getFullYear();
  const mm = String(now.getMonth() + 1).padStart(2, "0");
  const dd = String(now.getDate()).padStart(2, "0");
  const hh = String(now.getHours()).padStart(2, "0");
  const min = String(now.getMinutes()).padStart(2, "0");
  const ss = String(now.getSeconds()).padStart(2, "0");
  // Seconds included so two runs started in the same minute never share (and overwrite) one folder
  return `${yyyy}${mm}${dd}-${hh}${min}${ss}`;
}

async function main() {
  console.log("==================================================================");
  console.log("          CHRONOSEAL OFFICIAL EVALUATION HARNESS (PHASE 7)        ");
  console.log("==================================================================");

  const options = parseArgs();
  const rootDir = path.resolve(__dirname, "../..");
  const fullConfigPath = path.resolve(rootDir, options.configPath);

  if (!fs.existsSync(fullConfigPath)) {
    console.error(`Evaluation configuration file not found at: ${fullConfigPath}`);
    process.exit(1);
  }

  const config = JSON.parse(fs.readFileSync(fullConfigPath, "utf8"));
  validateConfig(config);

  const timestampStr = getFormattedTimestamp();
  const rawResultsBase = path.resolve(rootDir, "cache/raw-results");
  const evalOutputDir = options.outDir
    ? path.resolve(rootDir, options.outDir)
    : path.join(rawResultsBase, `eval-${timestampStr}`);

  if (!fs.existsSync(evalOutputDir)) {
    fs.mkdirSync(evalOutputDir, { recursive: true });
  }

  console.log(`\nGathering system environment facts...`);
  const envFacts = await gatherEnvironmentFacts(config);
  fs.writeFileSync(path.join(evalOutputDir, "environment.json"), JSON.stringify(envFacts, null, 2), "utf8");
  console.log(`Environment saved to: ${path.join(evalOutputDir, "environment.json")}`);

  const resultsMap = {};
  const runOptions = {
    ...config,
    quick: options.quick
  };

  const expRunners = [
    { id: "E1", name: "Gas Standalone", fn: runExperimentE1 },
    { id: "E2", name: "Crypto Microbenchmarks", fn: runExperimentE2 },
    { id: "E3", name: "IPFS Performance", fn: runExperimentE3 },
    { id: "E4", name: "Center Reconstruction", fn: runExperimentE4 },
    { id: "E5", name: "Multi-Process E2E Release", fn: runExperimentE5 },
    { id: "E6", name: "Rejection Trials", fn: runExperimentE6 },
    { id: "E7", name: "Availability & Modeling", fn: runExperimentE7 },
    { id: "E8", name: "Overheads & Wire Footprint", fn: runExperimentE8 },
    { id: "E9", name: "Real-IPFS E2E Release", fn: runExperimentE9 }
  ];

  const failures = [];
  for (const exp of expRunners) {
    if (options.only && options.only !== exp.id) {
      continue;
    }

    try {
      const startTime = Date.now();
      const res = await exp.fn(runOptions);
      const durationMs = Date.now() - startTime;
      res.durationMs = durationMs;

      // Anti-fabrication guard: an experiment may not claim MEASURED without any recorded benchmark
      if (res.status === "MEASURED" && (!Array.isArray(res.benchmarks) || res.benchmarks.length === 0)) {
        res.status = "FAILED";
        res.error = "Experiment reported MEASURED but recorded zero benchmarks";
      }

      resultsMap[exp.id] = res;
      fs.writeFileSync(path.join(evalOutputDir, `${exp.id}.json`), JSON.stringify(res, null, 2), "utf8");
      const statusLabel = res.status ? ` [${res.status}]` : "";
      console.log(`  -> Experiment ${exp.id} completed in ${(durationMs / 1000).toFixed(2)}s${statusLabel}`);
      if (res.status === "FAILED" || res.status === "PARTIAL") {
        failures.push(`${exp.id}: ${res.status}${res.error ? ` (${res.error})` : ""}`);
      }
    } catch (err) {
      console.error(`  -> ERROR in Experiment ${exp.id}: ${err.stack || err.message}`);
      resultsMap[exp.id] = { experiment: exp.id, status: "FAILED", error: err.message };
      fs.writeFileSync(path.join(evalOutputDir, `${exp.id}.json`), JSON.stringify(resultsMap[exp.id], null, 2), "utf8");
      failures.push(`${exp.id}: FAILED (${err.message})`);
    }
  }

  console.log(`\nSummarizing evaluation metrics into summary.json and CSV files...`);
  const summary = summarizeEvaluationResults(evalOutputDir, resultsMap, envFacts);

  console.log("\n==================================================================");
  if (failures.length === 0) {
    console.log(`EVALUATION COMPLETED SUCCESSFULLY.`);
  } else {
    console.log(`EVALUATION COMPLETED WITH FAILURES:`);
    for (const f of failures) console.log(`  - ${f}`);
  }
  console.log(`Output Directory: ${evalOutputDir}`);
  console.log(`Total Summarized Metrics: ${summary.totalSummaries}`);
  console.log("==================================================================");

  process.exit(failures.length === 0 ? 0 : 1);
}

if (require.main === module) {
  main().catch((err) => {
    console.error("FATAL ERROR in run_eval.js:", err);
    process.exit(1);
  });
}

module.exports = {
  validateConfig,
  parseArgs,
  main
};
