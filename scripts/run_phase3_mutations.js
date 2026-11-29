const fs = require("fs");
const path = require("path");
const { execSync } = require("child_process");

const rootDir = path.resolve(__dirname, "..");
const containerPath = path.join(rootDir, "lib", "crypto", "container.js");
const keysplitPath = path.join(rootDir, "lib", "crypto", "keysplit.js");
const flowPath = path.join(rootDir, "lib", "owner", "flow.js");

const origContainer = fs.readFileSync(containerPath, "utf8");
const origKeysplit = fs.readFileSync(keysplitPath, "utf8");
const origFlow = fs.readFileSync(flowPath, "utf8");

const mutations = [
  {
    id: "Q1",
    name: "Fixed all-zero IV in container.js",
    file: containerPath,
    originalCode: origContainer,
    target: "const iv = crypto.randomBytes(IV_LENGTH);",
    replacement: "const iv = Buffer.alloc(IV_LENGTH, 0);",
  },
  {
    id: "Q2",
    name: "AAD omitted in container.js",
    file: containerPath,
    originalCode: origContainer,
    target: "cipher.setAAD(aad);",
    replacement: "// Q2: cipher.setAAD(aad) omitted",
  },
  {
    id: "Q3",
    name: "Hash taken over plaintext instead of container in flow.js",
    file: flowPath,
    originalCode: origFlow,
    target: "crypto.createHash(\"sha256\").update(containerBuffer).digest()",
    replacement: "crypto.createHash(\"sha256\").update(paperBuffer).digest()",
  },
  {
    id: "Q4",
    name: "K2 set equal to K (no XOR) in keysplit.js",
    file: keysplitPath,
    originalCode: origKeysplit,
    target: "K2[i] = K[i] ^ K1[i];",
    replacement: "K2[i] = K[i]; // Q4: no XOR",
  },
  {
    id: "Q5",
    name: "Skip already-registered guard in flow.js",
    file: flowPath,
    originalCode: origFlow,
    target: "if (!resume) {\n      throw new Error(\"ChronoSeal: paperId already registered on-chain. Cannot regenerate keys or overwrite without --resume.\");\n    }",
    replacement: "// Q5: guard removed\n    if (false) {}",
  },
  {
    id: "Q6",
    name: "Write canary to stdout log line in flow.js",
    file: flowPath,
    originalCode: origFlow,
    target: "const pBuf = Buffer.isBuffer(paperBuffer)",
    replacement: "console.log(\"DEBUG CANARY LEAK:\", paperBuffer.toString(\"utf8\"));\n  const pBuf = Buffer.isBuffer(paperBuffer)",
    transform: (code) => {
      const idx = code.indexOf("containerBuffer = encryptPaper(paperBuffer, K, paperId);");
      if (idx === -1) throw new Error("Q6 anchor not found");
      return code.slice(0, idx) + "console.log(\"DEBUG LEAK:\", paperBuffer.toString(\"utf8\"));\n    " + code.slice(idx);
    }
  },
];

console.log("================================================================================");
console.log("PHASE 3 MUTATION TESTING RUNNER (Q1 - Q6)");
console.log("================================================================================\n");

const results = [];

try {
  for (const m of mutations) {
    let mutated;
    if (m.transform) {
      mutated = m.transform(m.originalCode);
    } else {
      if (!m.originalCode.includes(m.target)) {
        throw new Error(`Target snippet for ${m.id} not found in ${m.file}`);
      }
      mutated = m.originalCode.replace(m.target, m.replacement);
    }

    // Apply mutation
    fs.writeFileSync(m.file, mutated, "utf8");

    let killed = false;
    let killerTest = "";
    let failureSnippet = "";

    try {
      execSync("npx.cmd hardhat test test/owner-crypto.phase3.test.js", {
        cwd: rootDir,
        encoding: "utf8",
        stdio: "pipe",
        env: { ...process.env, LOCALAPPDATA: path.join(rootDir, "cache") },
      });
      killed = false;
    } catch (err) {
      killed = true;
      const output = (err.stdout || "") + "\n" + (err.stderr || "");
      const failMatches = output.match(/\d+\)\s+([^\n]+)/g);
      if (failMatches && failMatches.length > 0) {
        killerTest = failMatches[0].trim();
      } else {
        killerTest = "Test failure detected";
      }
      const errLines = output.split("\n").filter((l) => l.includes("AssertionError") || l.includes("Error:"));
      if (errLines.length > 0) {
        failureSnippet = errLines[0].trim();
      }
    } finally {
      // ALWAYS restore original file
      fs.writeFileSync(m.file, m.originalCode, "utf8");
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
} finally {
  // Final safeguard restoration
  fs.writeFileSync(containerPath, origContainer, "utf8");
  fs.writeFileSync(keysplitPath, origKeysplit, "utf8");
  fs.writeFileSync(flowPath, origFlow, "utf8");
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

fs.mkdirSync(path.join(rootDir, "cache", "raw-results"), { recursive: true });
fs.writeFileSync(
  path.join(rootDir, "cache", "raw-results", "phase3_mutations.json"),
  JSON.stringify(results, null, 2),
  "utf8"
);
console.log("Saved raw results to cache/raw-results/phase3_mutations.json");

