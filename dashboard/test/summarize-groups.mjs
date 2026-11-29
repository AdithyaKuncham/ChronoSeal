#!/usr/bin/env node
/**
 * Tallies the vitest JSON report into the Phase 8 test groups (A unit, B components, C integration, D security)
 * and writes test-results/groups.json. Usage (from dashboard/): node test/summarize-groups.mjs
 */
import fs from "node:fs";
import path from "node:path";

const report = JSON.parse(fs.readFileSync(path.join("test-results", "vitest.json"), "utf8"));
const GROUPS = { A: "/test/unit/", B: "/test/components/", C: "/test/integration/", D: "/test/security/" };
const groups = {};
for (const [g, marker] of Object.entries(GROUPS)) {
  const files = report.testResults.filter((f) => f.name.replace(/\\/g, "/").includes(marker));
  const tests = files.flatMap((f) => f.assertionResults);
  groups[g] = {
    files: files.length,
    total: tests.length,
    passed: tests.filter((t) => t.status === "passed").length,
    pending: tests.filter((t) => t.status === "pending" || t.status === "skipped" || t.status === "todo").length,
    failed: tests.filter((t) => t.status === "failed").length,
  };
}
const out = {
  generatedBy: "dashboard/test/summarize-groups.mjs",
  source: "test-results/vitest.json",
  overall: { total: report.numTotalTests, passed: report.numPassedTests, pending: report.numPendingTests + report.numTodoTests, failed: report.numFailedTests },
  groups,
};
fs.writeFileSync(path.join("test-results", "groups.json"), JSON.stringify(out, null, 2), "utf8");
console.log(JSON.stringify(out, null, 2));
