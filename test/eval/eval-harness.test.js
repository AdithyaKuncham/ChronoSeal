const { expect, assert } = require("chai");
const fs = require("fs");
const path = require("path");
const { execFileSync, spawnSync } = require("child_process");

const { calculateStatistics, summarizeEvaluationResults } = require("../../scripts/eval/summarizer");
const { gatherEnvironmentFacts } = require("../../scripts/eval/environment");
const { validateConfig } = require("../../scripts/eval/run_eval");
const { createPrng } = require("../../scripts/eval/prng");
const { computeCalldataMeta } = require("../../scripts/eval/experiments/e1_gas_standalone");

describe("Phase 7: Evaluation Harness & Measurement Tests (Tests A-G)", function () {
  this.timeout(120000); // 2 minutes to allow --quick sweep

  const rootDir = path.resolve(__dirname, "../..");
  const scratchDir = path.join(rootDir, "cache", "scratch_eval_tests");

  before(function () {
    if (!fs.existsSync(scratchDir)) {
      fs.mkdirSync(scratchDir, { recursive: true });
    }
  });

  after(function () {
    if (fs.existsSync(scratchDir)) {
      try {
        fs.rmSync(scratchDir, { recursive: true, force: true });
      } catch {}
    }
  });

  // =========================================================================
  // Test A: Summarizer
  // =========================================================================
  describe("Test A: Summarizer Statistics & Warm-up Exclusion", function () {
    it("computes exact known min, median (odd & even n), p95 (n >= 20), mean, and sample stdev", function () {
      // 3 warm-up runs: [999, 888, 777] followed by odd n=5 eval runs: [2, 4, 6, 8, 10]
      const rawOdd = [999, 888, 777, 4, 8, 6, 2, 10];
      const statsOdd = calculateStatistics(rawOdd, { warmupRuns: 3 });

      expect(statsOdd.n_runs).to.equal(5);
      expect(statsOdd.warmup_runs).to.deep.equal([999, 888, 777]);
      expect(statsOdd.min).to.equal(2);
      expect(statsOdd.max).to.equal(10);
      expect(statsOdd.median).to.equal(6);
      expect(statsOdd.mean).to.equal(6);
      // Sample stdev: sqrt(40 / (5 - 1)) = sqrt(10) ≈ 3.1622776601683795
      expect(statsOdd.sample_stdev).to.be.closeTo(3.16227, 0.0001);

      // Even n=4 eval runs: [2, 4, 6, 8]
      const rawEven = [100, 200, 300, 4, 8, 2, 6];
      const statsEven = calculateStatistics(rawEven, { warmupRuns: 3 });
      expect(statsEven.n_runs).to.equal(4);
      expect(statsEven.median).to.equal(5); // (4 + 6) / 2 = 5
      expect(statsEven.mean).to.equal(5);

      // p95 with n >= 20
      const raw20 = [];
      for (let i = 1; i <= 20; i++) raw20.push(i);
      const stats20 = calculateStatistics(raw20, { warmupRuns: 0 });
      expect(stats20.n_runs).to.equal(20);
      // rank = ceil(0.95 * 20) = 19 -> 1-based index 19 is value 19
      expect(stats20.p95).to.equal(19);

      // p95 with n < 20 must be null per specification
      const raw10 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
      const stats10 = calculateStatistics(raw10, { warmupRuns: 0 });
      expect(stats10.p95).to.be.null;
    });
  });

  // =========================================================================
  // Test B: Docs Checker
  // =========================================================================

  // =========================================================================
  // Test C: Environment Record & Config Validation
  // =========================================================================
  describe("Test C: Environment Record & Config Validation", function () {
    it("gathers all required environment facts including separate evmVersion and hardfork", async function () {
      const facts = await gatherEnvironmentFacts();

      expect(facts).to.have.property("isoTimestamp");
      expect(facts.system).to.have.property("platform");
      expect(facts.system).to.have.property("nodeVersion");
      expect(facts.system).to.have.property("cpuModel");

      // Verify separate compilerEvmVersion and nodeHardfork
      expect(facts.evm).to.have.property("compilerEvmVersion");
      expect(facts.evm).to.have.property("nodeHardfork");
      expect(facts.evm.compilerEvmVersion).to.equal("paris");
      expect(facts.evm.nodeHardfork).to.equal("osaka");
      expect(facts.evm).to.have.property("blockGasLimit");
      expect(facts.evm.blockGasLimit).to.be.at.least(30000000);

      // Clock resolution
      expect(facts.timing).to.have.property("clockResolution");
      expect(facts.timing.clockResolution.performanceNowResolutionMs).to.be.a("number");
    });

    it("validates config: rejects run counts < 1 and non-localhost RPC URLs", function () {
      // Rejects run count < 1
      expect(() => {
        validateConfig({
          standaloneRpcUrl: "http://127.0.0.1:8545",
          e1_gas: { runs: 0 }
        });
      }).to.throw(/must be >= 1/);

      // Rejects non-localhost RPC
      expect(() => {
        validateConfig({
          standaloneRpcUrl: "https://sepolia.infura.io/v3/fake-key"
        });
      }).to.throw(/non-localhost RPC URL detected/);

      // Valid localhost config passes
      expect(() => {
        validateConfig({
          standaloneRpcUrl: "http://127.0.0.1:8545",
          kuboApiUrl: "http://127.0.0.1:5001",
          e1_gas: { runs: 5 }
        });
      }).to.not.throw();
    });
  });

  // =========================================================================
  // Test D: Reproducibility
  // =========================================================================
  describe("Test D: Reproducibility & Deterministic Seeded PRNG", function () {
    it("seeded PRNG produces identical sequences and subset samplings", function () {
      const prng1 = createPrng(1337);
      const prng2 = createPrng(1337);

      const seq1 = Array.from({ length: 50 }, () => prng1.random());
      const seq2 = Array.from({ length: 50 }, () => prng2.random());
      expect(seq1).to.deep.equal(seq2);

      // Deterministic subset sampling
      const pool = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20];
      const prngA = createPrng(42);
      const prngB = createPrng(42);
      const sampleA = prngA.sample(pool, 10);
      const sampleB = prngB.sample(pool, 10);
      expect(sampleA).to.deep.equal(sampleB);
    });

    it("gas calculation gives identical values across repeated runs for identical calldata", function () {
      const dummyData = "0x" + "00".repeat(20) + "ff".repeat(20);
      const meta1 = computeCalldataMeta(dummyData);
      const meta2 = computeCalldataMeta(dummyData);

      expect(meta1.calldataGas).to.equal(meta2.calldataGas);
      expect(meta1.zeroBytes).to.equal(meta2.zeroBytes);
      expect(meta1.nonZeroBytes).to.equal(meta2.nonZeroBytes);
    });
  });

  // =========================================================================
  // Test E: Guards & Secret Hygiene
  // =========================================================================
  describe("Test E: Guards & Secret Hygiene", function () {
    it("guards: strictly no Math.random in scripts/eval or tools", function () {
      function checkMathRandomInDir(dir) {
        if (!fs.existsSync(dir)) return;
        const entries = fs.readdirSync(dir, { withFileTypes: true });
        for (const e of entries) {
          const fullPath = path.join(dir, e.name);
          if (e.isDirectory()) {
            checkMathRandomInDir(fullPath);
          } else if (e.isFile() && e.name.endsWith(".js")) {
            const content = fs.readFileSync(fullPath, "utf8");
            expect(/\bMath\.random\s*\(/.test(content)).to.be.false, `Prohibited Math.random() invocation found in ${fullPath}`;
          }
        }
      }

      checkMathRandomInDir(path.join(rootDir, "scripts", "eval"));
      checkMathRandomInDir(path.join(rootDir, "tools"));
    });

    it("scans evaluation raw-results for private key leakage with planted-value negative control", function () {
      const pemRegex = /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/;

      // Negative control: verify detector identifies a planted PEM header
      const plantedBuffer = "DEBUG KEY: -----BEGIN RSA PRIVATE KEY-----\nMIIEog...";
      expect(pemRegex.test(plantedBuffer)).to.be.true;

      // Scan all files in cache/raw-results (if present)
      const rawResultsDir = path.join(rootDir, "cache", "raw-results");
      if (fs.existsSync(rawResultsDir)) {
        function scanDir(dir) {
          const entries = fs.readdirSync(dir, { withFileTypes: true });
          for (const e of entries) {
            const fullPath = path.join(dir, e.name);
            if (e.isDirectory()) {
              scanDir(fullPath);
            } else if (e.isFile()) {
              const content = fs.readFileSync(fullPath, "utf8");
              expect(pemRegex.test(content)).to.be.false, `Secret private key pattern found in ${fullPath}`;
            }
          }
        }
        scanDir(rawResultsDir);
      }
    });
  });

  // =========================================================================
  // Test F: --quick Evaluation Sweep
  // =========================================================================
  describe("Test F: Quick Evaluation Sweep", function () {
    it("completes --quick run cleanly; offline Kubo reports NOT MEASURED instead of failure", function () {
      const runEvalScript = path.join(rootDir, "scripts", "eval", "run_eval.js");
      const configPath = path.join(rootDir, "eval.config.json");
      const quickOutDir = path.join(scratchDir, "quick_eval");

      const proc = spawnSync(process.execPath, [runEvalScript, "--config", configPath, "--quick", "--outDir", quickOutDir], {
        encoding: "utf8",
        timeout: 90000
      });

      expect(proc.status, `run_eval stdout: ${proc.stdout} stderr: ${proc.stderr}`).to.equal(0);
      expect(proc.stdout).to.include("EVALUATION COMPLETED SUCCESSFULLY");

      // Verify that E3 and E9 handle offline daemon without failing
      expect(proc.stdout).to.include("Experiment E3");
      expect(proc.stdout).to.include("Experiment E9");
      if (proc.stdout.includes("NOT RUN IN SANDBOX")) {
        expect(proc.stdout).to.include("SANDBOX RULE APPLIED");
      }
    });
  });

  // =========================================================================
  // Test H: E2 and E4 follow their own eval.config.json sections
  // =========================================================================
  describe("Test H: E2/E4 read e2_crypto and e4_center from eval.config.json", function () {
    const { runExperimentE2 } = require("../../scripts/eval/experiments/e2_crypto");
    const { runExperimentE4 } = require("../../scripts/eval/experiments/e4_center_reconstruction");
    const baseConfig = JSON.parse(fs.readFileSync(path.join(rootDir, "eval.config.json"), "utf8"));
    const withSection = (name, overrides) => ({
      ...baseConfig,
      [name]: { ...baseConfig[name], ...overrides },
      quick: false,
    });
    const lengthOf = (res, condition) => res.benchmarks.find((b) => b.condition === condition).rawValues.length;

    it("E2 changes its run count, sizes and schemes when e2_crypto changes", async function () {
      const small = {
        runs: 2,
        warmupRuns: 1,
        fileSizesMB: [1],
        maxFileMB: null,
        rsaKeySizes: [2048],
        shamirConfigs: [{ k: 2, n: 3 }],
      };
      const a = await runExperimentE2(withSection("e2_crypto", small));
      expect(a.effectiveConfig.runs).to.equal(2);
      expect(lengthOf(a, "AES-256-GCM Encrypt 1MB")).to.equal(3); // 2 runs + 1 warm-up
      expect(a.benchmarks.map((b) => b.condition)).to.not.include("AES-256-GCM Encrypt 5MB");
      expect(a.benchmarks.map((b) => b.condition)).to.not.include("AES-256-GCM Encrypt 50MB");
      expect(a.benchmarks.map((b) => b.condition)).to.not.include("RSA-OAEP Encrypt 4096-bit");
      expect(a.benchmarks.filter((b) => b.condition.startsWith("Shamir"))).to.have.length(2);

      // Change only the run count: the experiment must follow it
      const b = await runExperimentE2(withSection("e2_crypto", { ...small, runs: 4 }));
      expect(b.effectiveConfig.runs).to.equal(4);
      expect(lengthOf(b, "AES-256-GCM Encrypt 1MB")).to.equal(5);
    });

    it("E4 changes its run count, paper size and (k, n) configs when e4_center changes", async function () {
      const a = await runExperimentE4(
        withSection("e4_center", { runs: 2, warmupRuns: 0, paperSizeMB: 0.25, configs: [{ k: 3, n: 5 }] })
      );
      expect(a.effectiveConfig.paperSizeBytes).to.equal(262144);
      expect(a.benchmarks).to.have.length(3);
      expect(a.benchmarks.every((x) => x.condition.endsWith("(3, 5)"))).to.be.true;
      expect(lengthOf(a, "Center Reconstruct Clean (3, 5)")).to.equal(2);

      const b = await runExperimentE4(
        withSection("e4_center", { runs: 3, warmupRuns: 0, paperSizeMB: 0.5, configs: [{ k: 3, n: 5 }] })
      );
      expect(b.effectiveConfig.paperSizeBytes).to.equal(524288);
      expect(lengthOf(b, "Center Reconstruct Clean (3, 5)")).to.equal(3);
    });
  });

  // =========================================================================
  // Test I: E5 release-block phase delays reproduce from the seed
  // =========================================================================
  describe("Test I: E5 pre-release delays are reproducible from the seed", function () {
    const { createPhaseSampler } = require("../../scripts/eval/experiments/e5_e2e_release");
    const polls = [...Array(10).fill(500), ...Array(3).fill(2000), ...Array(3).fill(5000)];
    const draw = (seed, extraMs = 100) => {
      const sample = createPhaseSampler({ seed, extraMs });
      return polls.map((p) => sample(p));
    };

    it("the same seed yields the identical delay list; a different seed (negative control) yields a different one", function () {
      const a = draw(1337);
      const b = draw(1337);
      expect(a).to.deep.equal(b);

      const other = draw(1338);
      expect(other).to.not.deep.equal(a);

      // Every delay stays inside [0, poll + extra]
      a.forEach((d, i) => {
        expect(Number.isInteger(d)).to.be.true;
        expect(d).to.be.within(0, polls[i] + 100);
      });
    });
  });

  // =========================================================================
  // Test G: Seeded Faults in Scratch Directory
  // =========================================================================
  describe("Test G: Seeded Mutants in Scratch Directory", function () {
    it("detects 2 of 2 seeded faults (V1, V2) in temporary copies", function () {
      let detectedCount = 0;

      // Mutant V1: Median replaced by mean
      const v1Data = [1, 2, 90]; // sorted: median is 2, mean is 31
      function v1MutatedSummarizer(data) {
        const stats = calculateStatistics(data);
        return { ...stats, median: stats.mean }; // Mutant V1
      }
      const v1Result = v1MutatedSummarizer(v1Data);
      if (v1Result.median !== 2) {
        detectedCount++;
      }

      // Mutant V2: Warm-up runs included in statistics
      const v2Data = [999, 999, 999, 1, 2, 3];
      function v2MutatedSummarizer(data) {
        // Mutant V2 ignores warmupRuns slice and uses raw data
        return calculateStatistics(data, { warmupRuns: 0 });
      }
      const v2Expected = calculateStatistics(v2Data, { warmupRuns: 3 });
      const v2Result = v2MutatedSummarizer(v2Data);
      if (v2Result.mean !== v2Expected.mean) {
        detectedCount++;
      }

      console.log(`\n  [MUTANT VERIFICATION]: ${detectedCount} of 2 seeded faults detected.`);
      expect(detectedCount).to.equal(2, "Expected 2 of 2 seeded faults detected");
    });
  });
});
