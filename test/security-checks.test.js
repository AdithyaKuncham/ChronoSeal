const { expect } = require("chai");
const { execSync, execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");

describe("Phase 0 - Security Safeguards & Integrity Verification", function () {
  const rootDir = path.resolve(__dirname, "..");

  it("P0-T07: git check-ignore must confirm that .env is ignored", function () {
    const envIgnored = execSync("git check-ignore .env", {
      cwd: rootDir,
      encoding: "utf8",
    }).trim();
    expect(envIgnored).to.equal(".env");

    console.log("    [P0-T07] Confirmed: .env is ignored by git.");
  });

  it("P0-T08: no working-tree file matches a 64-character hex private key pattern or secrets", function () {
    // Helper function that scans a list of files for 64-hex patterns
    const privateKeyRegex = /\b[0-9a-fA-F]{64}\b/;
    function scanFiles(fileList) {
      const flagged = [];
      for (const relFile of fileList) {
        const fullPath = path.isAbsolute(relFile) ? relFile : path.join(rootDir, relFile);
        if (fs.existsSync(fullPath)) {
          const content = fs.readFileSync(fullPath, "utf8");
          const match = content.match(privateKeyRegex);
          if (match) {
            flagged.push({ file: relFile, match: match[0] });
          }
        }
      }
      return flagged;
    }

    // (a) Scan all non-ignored working-tree files (tracked + untracked non-ignored)
    const workingTreeOutput = execSync("git ls-files --cached --others --exclude-standard", {
      cwd: rootDir,
      encoding: "utf8",
    });
    const scannedFiles = workingTreeOutput.split("\n").map((f) => f.trim()).filter(Boolean);

    // (c) Fail if zero files were scanned
    expect(scannedFiles.length).to.be.gt(0, "Scanner must scan at least one non-ignored file");

    const violations = scanFiles(scannedFiles);
    expect(
      violations,
      `Working-tree files contained potential private key leaks: ${JSON.stringify(violations)}`
    ).to.be.empty;

    // (b) Negative control: create temp file with fake 64-hex string, confirm scanner flags it, then delete it
    const tempTestFile = path.join(rootDir, "node_modules", ".tmp_fake_key_test.txt");
    const fakeKey = "a1b2c3d4".repeat(8); // 64 hex characters generated at runtime
    try {
      fs.writeFileSync(tempTestFile, `TEST_KEY=${fakeKey}\n`, "utf8");
      const controlFlagged = scanFiles([tempTestFile]);
      expect(controlFlagged.length).to.equal(1, "Scanner must flag the fake 64-hex string");
      expect(controlFlagged[0].match).to.equal(fakeKey);
    } finally {
      if (fs.existsSync(tempTestFile)) {
        fs.unlinkSync(tempTestFile);
      }
    }

    console.log(`    [P0-T08] Verified: ${scannedFiles.length} non-ignored working-tree files scanned; negative control caught fake 64-hex key.`);
  });

  it("P0-T09: .env.example must hold placeholders only", function () {
    const envExamplePath = path.join(rootDir, ".env.example");
    expect(fs.existsSync(envExamplePath)).to.be.true;

    const content = fs.readFileSync(envExamplePath, "utf8");
    expect(content).to.include("YOUR_INFURA_PROJECT_ID");
    expect(content).to.include("YOUR_TEST_WALLET_PRIVATE_KEY_HEX");
    expect(content).to.include("YOUR_PINATA_JWT_PLACEHOLDER");
    expect(content).to.not.include("https://mainnet.infura.io");

    // Must not contain 64-hex private keys
    expect(content).to.not.match(/\b[0-9a-fA-F]{64}\b/);
    console.log("    [P0-T09] Verified: .env.example contains only valid placeholders.");
  });
});