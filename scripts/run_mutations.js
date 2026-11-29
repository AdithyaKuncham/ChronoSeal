const fs = require("fs");
const path = require("path");
const { execSync } = require("child_process");

const rootDir = path.resolve(__dirname, "..");
const baseContractPath = path.join(rootDir, "contracts", "ChronoSeal.sol");
const baseSource = fs.readFileSync(baseContractPath, "utf8");

const mutationsDir = path.join(rootDir, "node_modules", ".tmp_mutations");
if (!fs.existsSync(mutationsDir)) {
  fs.mkdirSync(mutationsDir, { recursive: true });
}

const mutations = [
  {
    id: "M1",
    name: "remove T > block.timestamp check in registerPaper",
    original: 'require(releaseTime > block.timestamp, "ChronoSeal: releaseTime must be in future");',
    replacement: '// M1: check removed',
  },
  {
    id: "M2",
    name: "change >= to > in recordShareDelivery time check",
    original: 'require(block.timestamp >= paper.releaseTime, "ChronoSeal: releaseTime not yet reached");',
    replacement: 'require(block.timestamp > paper.releaseTime, "ChronoSeal: releaseTime not yet reached");',
  },
  {
    id: "M3",
    name: "remove paper-owner check in authorizeCenter",
    // Note: ensure we only replace in authorizeCenter
    transform: (code) => {
      const target = 'require(msg.sender == paper.owner, "ChronoSeal: caller is not paper owner");';
      const firstIdx = code.indexOf(target);
      if (firstIdx === -1) throw new Error("M3 target not found");
      return code.slice(0, firstIdx) + '// M3: removed\n' + code.slice(firstIdx + target.length);
    },
  },
  {
    id: "M4",
    name: "remove CENTER_ROLE check in authorizeCenter",
    original: 'require(hasRole(CENTER_ROLE, center), "ChronoSeal: account lacks CENTER_ROLE");',
    replacement: '// M4: removed',
  },
  {
    id: "M5",
    name: "remove duplicate-custodian check in registerPaper",
    original: 'require(!_isPaperCustodian[paperId][custodian], "ChronoSeal: duplicate custodian in list");',
    replacement: '// M5: removed',
  },
  {
    id: "M6",
    name: "remove before-T restriction in authorizeCenter",
    transform: (code) => {
      const target = 'require(block.timestamp < paper.releaseTime, "ChronoSeal: releaseTime already reached");';
      const firstIdx = code.indexOf(target);
      if (firstIdx === -1) throw new Error("M6 target not found");
      return code.slice(0, firstIdx) + '// M6: removed\n' + code.slice(firstIdx + target.length);
    },
  },
  {
    id: "M7",
    name: "remove duplicate-delivery check in recordShareDelivery",
    original: 'require(!_deliveryRecorded[paperId][msg.sender][center], "ChronoSeal: delivery already recorded");',
    replacement: '// M7: removed',
  },
  {
    id: "M8",
    name: "break swap-and-pop index update in revokeCenter",
    original: '_centerIndex[paperId][lastCenter] = index1Based;',
    replacement: '// M8: index update omitted',
  },
];

console.log("================================================================================");
console.log("GROUP H: MUTATION TESTING RUNNER");
console.log("Testing 8 mutations on temporary copies outside contracts/");
console.log("================================================================================\n");

const results = [];

for (const m of mutations) {
  const mDir = path.join(mutationsDir, m.id);
  if (!fs.existsSync(mDir)) {
    fs.mkdirSync(mDir, { recursive: true });
  }

  let mutatedCode;
  if (m.transform) {
    mutatedCode = m.transform(baseSource);
  } else {
    if (!baseSource.includes(m.original)) {
      throw new Error(`Original target snippet for ${m.id} not found in ChronoSeal.sol`);
    }
    mutatedCode = baseSource.replace(m.original, m.replacement);
  }

  const mutatedContractFile = path.join(mDir, "ChronoSeal.sol");
  fs.writeFileSync(mutatedContractFile, mutatedCode, "utf8");

  const configContent = `
const baseConfig = require("${path.resolve(rootDir, "hardhat.config.js").replace(/\\/g, "/")}");
module.exports = {
  ...baseConfig,
  paths: {
    sources: "${mDir.replace(/\\/g, "/")}",
    artifacts: "${path.join(mDir, "artifacts").replace(/\\/g, "/")}",
    cache: "${path.join(mDir, "cache").replace(/\\/g, "/")}"
  }
};
`;
  const configFile = path.join(mDir, "hardhat.config.js");
  fs.writeFileSync(configFile, configContent, "utf8");

  // Run hardhat compile first for this mutation
  try {
    execSync(`npx.cmd hardhat compile --config "${configFile}"`, {
      cwd: rootDir,
      stdio: "pipe",
    });
  } catch (err) {
    console.error(`Compilation error for ${m.id}:`, err.message);
  }

  // Run contract test suites against mutated contract
  let killed = false;
  let killerTest = "";
  let failureSnippet = "";

  try {
    const testOutput = execSync(
      `npx.cmd hardhat test test/ChronoSeal.phase1.test.js test/ChronoSeal.phase2.test.js --config "${configFile}"`,
      {
        cwd: rootDir,
        encoding: "utf8",
        stdio: "pipe",
      }
    );
    // If command exited 0, mutation SURVIVED
    killed = false;
  } catch (err) {
    // Non-zero exit code means at least one test failed: mutation KILLED
    killed = true;
    const output = (err.stdout || "") + "\n" + (err.stderr || "");
    const failMatches = output.match(/\d+\)\s+([^\n]+)/g);
    if (failMatches && failMatches.length > 0) {
      killerTest = failMatches[0].trim();
    } else {
      killerTest = "Test failure detected (assertion or revert mismatch)";
    }
    // Extract first failing assertion
    const errLines = output.split("\n").filter((l) => l.includes("AssertionError") || l.includes("reverted with"));
    if (errLines.length > 0) {
      failureSnippet = errLines[0].trim();
    }
  }

  const status = killed ? "KILLED" : "SURVIVED";
  results.push({
    id: m.id,
    name: m.name,
    status,
    killerTest,
    failureSnippet,
  });

  console.log(`[${m.id}] ${m.name}: ${status}`);
  if (killed) {
    console.log(`      Killer: ${killerTest}`);
    if (failureSnippet) console.log(`      Details: ${failureSnippet}`);
  }
  console.log();
}

console.log("================================================================================");
console.log("MUTATION TESTING SUMMARY:");
const total = results.length;
const killedCount = results.filter((r) => r.status === "KILLED").length;
const survivedCount = results.filter((r) => r.status === "SURVIVED").length;
console.log(`Total Mutations: ${total}`);
console.log(`Killed: ${killedCount} / ${total} (${((killedCount / total) * 100).toFixed(1)}%)`);
console.log(`Survived: ${survivedCount} / ${total}`);
console.log("================================================================================");

// Save results as JSON for docs
fs.mkdirSync(path.join(rootDir, "cache", "raw-results"), { recursive: true });
fs.writeFileSync(
  path.join(rootDir, "cache", "raw-results", "phase2_mutations.json"),
  JSON.stringify(results, null, 2),
  "utf8"
);
console.log("Saved raw results to cache/raw-results/phase2_mutations.json");