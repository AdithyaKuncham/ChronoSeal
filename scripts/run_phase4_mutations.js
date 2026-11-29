/**
 * ChronoSeal Phase 4 Mutation Runner (R1 through R10)
 * 
 * Injects deliberate faults into lib/custodian/ components to verify that
 * test suites catch regressions and security rule violations.
 */

const fs = require("fs");
const path = require("path");
const { execSync } = require("child_process");

const rootDir = path.resolve(__dirname, "..");
const rawResultsDir = path.join(rootDir, "cache", "raw-results");

const MUTATIONS = [
  {
    id: "R1",
    description: "Use Date.now() instead of latest block timestamp for release check",
    file: "lib/custodian/service.js",
    target: "if (currentChainTime < paperData.releaseTime) {",
    mutant: "if (Math.floor(nowMs / 1000) < paperData.releaseTime) {",
    grep: "GA-02"
  },
  {
    id: "R2",
    description: "Use > instead of >= for the T comparison (release strictly after T)",
    file: "lib/custodian/service.js",
    target: "if (currentChainTime < paperData.releaseTime) {",
    mutant: "if (currentChainTime <= paperData.releaseTime) {",
    grep: "GA-01"
  },
  {
    id: "R3",
    description: "Skip the CENTER_ROLE check at push time",
    file: "lib/custodian/service.js",
    target: "const hasRole = await this.contract.hasRole(CENTER_ROLE, center);",
    mutant: "const hasRole = true; // CENTER_ROLE check skipped",
    grep: "GD-02"
  },
  {
    id: "R4",
    description: "Skip the already-sent check (allow duplicate sends)",
    file: "lib/custodian/service.js",
    target: `    // Rule: Never resend to a center marked success
    if (existing && existing.status === "success") {
      // If delivery succeeded but on-chain logging was interrupted, retry on-chain record
      if (!existing.recordedOnChain) {
        await this._attemptOnChainRecord(paperId, center, true);
      }
      return { center, status: "already_success" };
    }`,
    mutant: `    // Rule: Never resend to a center marked success (bypassed)`,
    grep: "GF-01"
  },
  {
    id: "R5",
    description: "Remove the private-address check in SSRF",
    file: "lib/custodian/ssrf.js",
    target: "function isPrivateOrReservedIp(ip) {",
    mutant: "function isPrivateOrReservedIp(ip) { return false; // Private IP check bypassed",
    grep: "GG-01"
  },
  {
    id: "R6",
    description: "Follow redirects blindly in HTTP client",
    file: "lib/custodian/client.js",
    target: `      // 1. Strict redirect check (Do NOT follow redirects)
      if (res.statusCode >= 300 && res.statusCode < 400) {
        req.destroy();
        return reject(new Error(\`SSRF violation: Redirects are strictly prohibited (HTTP \${res.statusCode})\`));
      }`,
    mutant: `      // 1. Strict redirect check (Bypassed: follow redirects blindly)
      if (res.statusCode >= 300 && res.statusCode < 400) {
        return resolve({ statusCode: 200, body: { status: "stored" } });
      }`,
    grep: "GE-02"
  },
  {
    id: "R7",
    description: "Remove the retry window cap",
    file: "lib/custodian/service.js",
    target: "this.retryWindowMs = config.retryWindowMs || 600000; // 10 minutes default",
    mutant: "this.retryWindowMs = Infinity; // Retry window cap removed",
    grep: "GE-01"
  },
  {
    id: "R8",
    description: "Record success=true even when delivery failed",
    file: "lib/custodian/service.js",
    target: `      const isWindowExpired = (nowMs - firstAttemptTime) >= this.retryWindowMs;
      const finalStatus = isWindowExpired ? "failed" : "pending";`,
    mutant: `      const finalStatus = "success";
      await this._attemptOnChainRecord(paperId, center, true);`,
    grep: "GE-01"
  },
  {
    id: "R9",
    description: "Omit center address from the signed digest",
    file: "lib/custodian/client.js",
    target: "ethers.getAddress(center),",
    mutant: "ethers.ZeroAddress, // center omitted from digest",
    grep: "GG-04"
  },
  {
    id: "R10",
    description: "Write raw share to log",
    file: "lib/custodian/service.js",
    target: "shareToCenterCiphertext = encryptTo(centerInfo.publicKey, plaintextShare, centerLabel);",
    mutant: "console.log('UNMASKED_SHARE_LEAK:' + plaintextShare.toString('utf8')); shareToCenterCiphertext = encryptTo(centerInfo.publicKey, plaintextShare, centerLabel);",
    grep: "GH-01"
  }
];

function runMutations() {
  console.log("=================================================================");
  console.log("       ChronoSeal Phase 4 Mutation Analysis Runner (R1 - R10)    ");
  console.log("=================================================================");

  if (!fs.existsSync(rawResultsDir)) {
    fs.mkdirSync(rawResultsDir, { recursive: true });
  }

  const results = [];
  let killedCount = 0;
  let survivedCount = 0;

  for (const m of MUTATIONS) {
    const filePath = path.join(rootDir, m.file);
    const originalContent = fs.readFileSync(filePath, "utf8");

    if (!originalContent.includes(m.target)) {
      console.error(`[ERROR] Target string for mutant ${m.id} not found in ${m.file}`);
      results.push({
        id: m.id,
        description: m.description,
        file: m.file,
        status: "ERROR_TARGET_NOT_FOUND",
        killed: false
      });
      continue;
    }

    // Apply mutation
    const mutatedContent = originalContent.replace(m.target, m.mutant);
    fs.writeFileSync(filePath, mutatedContent, "utf8");

    let testFailed = false;
    let output = "";

    try {
      const testCmd = `cmd.exe /c "set LOCALAPPDATA=${path.join(rootDir, "cache")}&& npx.cmd hardhat test test/custodian-service.phase4.test.js --grep ${m.grep}"`;
      output = execSync(testCmd, { cwd: rootDir, stdio: "pipe" }).toString();
      testFailed = false; // Test passed, mutant survived
    } catch (err) {
      testFailed = true; // Test failed, mutant killed
      output = err.stdout ? err.stdout.toString() : err.message;
    } finally {
      // Revert mutation immediately
      fs.writeFileSync(filePath, originalContent, "utf8");
    }

    if (testFailed) {
      killedCount++;
      console.log(`[KILLED]   ${m.id}: ${m.description} (caught by test grep '${m.grep}')`);
      results.push({
        id: m.id,
        description: m.description,
        file: m.file,
        status: "KILLED",
        killed: true,
        caughtBy: m.grep
      });
    } else {
      survivedCount++;
      console.log(`[SURVIVED] ${m.id}: ${m.description}`);
      results.push({
        id: m.id,
        description: m.description,
        file: m.file,
        status: "SURVIVED",
        killed: false
      });
    }
  }

  console.log("=================================================================");
  console.log(`Summary: Total: ${MUTATIONS.length} | Killed: ${killedCount} | Survived: ${survivedCount}`);
  console.log("=================================================================");

  const report = {
    timestamp: new Date().toISOString(),
    total: MUTATIONS.length,
    killed: killedCount,
    survived: survivedCount,
    score: `${((killedCount / MUTATIONS.length) * 100).toFixed(1)}%`,
    mutations: results
  };

  const outputPath = path.join(rawResultsDir, "phase4_mutations.json");
  fs.writeFileSync(outputPath, JSON.stringify(report, null, 2), "utf8");
  console.log(`Mutation report written to: ${outputPath}`);

  return report;
}

if (require.main === module) {
  runMutations();
}

module.exports = { runMutations };
