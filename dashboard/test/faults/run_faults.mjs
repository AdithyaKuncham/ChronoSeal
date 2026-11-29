#!/usr/bin/env node
/**
 * E: seeded faults in TEMPORARY COPIES (dashboard/.fault-scratch/, git-ignored). Real files are never edited.
 * For each fault: copy the app and its tests, apply one source mutation, run the tests that should catch it.
 * "Detected" = the test run fails. A control copy without any mutation must pass first.
 * Usage: node test/faults/run_faults.mjs   (from dashboard/)
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const DASH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const SCRATCH = path.join(DASH, ".fault-scratch");
const VITEST = path.join(DASH, "node_modules", "vitest", "vitest.mjs");
const COPY = ["src", "test", "vite.config.js", "index.html", "package.json"];

const FAULTS = [
  {
    id: "D1",
    description: "enable authorize/revoke after T",
    file: path.join("src", "lib", "rules.js"),
    from: "if (now >= T) {",
    to: "if (now >= T + 1000000) {",
    tests: ["test/unit/rules.test.js", "test/components/owner-view.test.jsx"],
  },
  {
    id: "D2",
    description: "use the browser clock instead of the chain clock",
    file: path.join("src", "lib", "rules.js"),
    from: "const now = chainTimestamp;",
    to: "const now = Math.floor(Date.now() / 1000);",
    tests: ["test/unit/rules.test.js"],
  },
  {
    id: "D3",
    description: "skip the wrong-owner check",
    file: path.join("src", "lib", "rules.js"),
    from: "if (lower(account) !== lower(paper.owner)) {",
    to: "if (false) {",
    tests: ["test/unit/rules.test.js"],
  },
  {
    id: "D4",
    description: "drop the CSV formula-injection guard",
    file: path.join("src", "lib", "csv.js"),
    from: `if (/^[=+\\-@\\t\\r]/.test(s)) s = "'" + s;`,
    to: "",
    tests: ["test/unit/csv.test.js"],
  },
  {
    id: "D5",
    description: "render a chain string (endpoint) as HTML",
    file: path.join("src", "views", "OwnerView.jsx"),
    from: "<td><ChainText value={c.endpoint} /></td>",
    to: "<td><code dangerouslySetInnerHTML={{ __html: c.endpoint }} /></td>",
    tests: ["test/security/render-and-probe.test.jsx"],
  },
  {
    id: "D6",
    description: "use a hard-coded color instead of a token",
    file: path.join("src", "components", "StatusBadge.jsx"),
    from: "<span className={`badge tone-${tone}`} data-tone={tone}>",
    to: '<span className={`badge tone-${tone}`} data-tone={tone} style={{ color: "#ff0000" }}>',
    tests: ["test/unit/tokens-lint.test.js"],
  },
];

function makeCopy(name) {
  const dir = path.join(SCRATCH, name);
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  for (const item of COPY) fs.cpSync(path.join(DASH, item), path.join(dir, item), { recursive: true });
  return dir;
}

function runTests(dir, tests) {
  const r = spawnSync(process.execPath, [VITEST, "run", ...tests], { cwd: dir, encoding: "utf8", timeout: 240000 });
  const out = `${r.stdout || ""}${r.stderr || ""}`;
  const clean = out.replace(/\x1b\[[0-9;]*m/g, "");
  const summary = (clean.match(/Tests\s+[^\n]+/) || ["(no summary)"])[0].trim();
  const failures = clean.split(/\r?\n/).filter((l) => /^\s*(FAIL|AssertionError|Error:)/.test(l)).slice(0, 6);
  return { status: r.status, summary, failures };
}

const allTests = [...new Set(FAULTS.flatMap((f) => f.tests))];
const control = runTests(makeCopy("control"), allTests);
console.log(`control (no fault): exit ${control.status} | ${control.summary}`);
const results = [];
if (control.status !== 0) {
  console.error("Control copy fails without any fault; fault detection would be meaningless. Aborting.");
  for (const l of control.failures) console.error(`  ${l}`);
} else {
  for (const f of FAULTS) {
    const dir = makeCopy(f.id);
    const target = path.join(dir, f.file);
    const src = fs.readFileSync(target, "utf8");
    if (!src.includes(f.from)) {
      results.push({ id: f.id, description: f.description, applied: false, detected: false, note: "mutation anchor not found" });
      console.log(`${f.id} NOT APPLIED: anchor not found in ${f.file}`);
      continue;
    }
    fs.writeFileSync(target, src.replace(f.from, f.to), "utf8");
    const r = runTests(dir, f.tests);
    const detected = r.status !== 0;
    results.push({ id: f.id, description: f.description, file: f.file.replace(/\\/g, "/"), tests: f.tests, applied: true, detected, summary: r.summary });
    console.log(`${f.id} ${detected ? "DETECTED" : "SURVIVED"}: ${f.description} | ${r.summary}`);
  }
}
const detectedCount = results.filter((r) => r.detected).length;
console.log(`\n${detectedCount} of ${FAULTS.length} seeded faults detected`);
const report = { generatedBy: "dashboard/test/faults/run_faults.mjs", control, results, passed: detectedCount, total: FAULTS.length, summary: `${detectedCount} of ${FAULTS.length} seeded faults detected` };
fs.mkdirSync(path.join(DASH, "test-results"), { recursive: true });
fs.writeFileSync(path.join(DASH, "test-results", "faults.json"), JSON.stringify(report, null, 2), "utf8");
fs.rmSync(SCRATCH, { recursive: true, force: true });
process.exit(control.status === 0 && detectedCount === FAULTS.length ? 0 : 1);
