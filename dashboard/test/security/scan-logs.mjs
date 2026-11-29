#!/usr/bin/env node
/**
 * D: scans the test logs (captured console output and the full vitest output) for private keys, PEM private
 * keys and key/share-like long hex, with a planted-value negative control that must be detected.
 * Usage (from dashboard/, after `npx vitest run ... > test-results/vitest-output.log`):
 *   node test/security/scan-logs.mjs test-results/console.log test-results/vitest-output.log
 */
import fs from "node:fs";
import path from "node:path";
import { findSecrets, hardhatTestKeys } from "../helpers/secrets.js";

const files = process.argv.slice(2);
const results = [];
for (const f of files) {
  if (!fs.existsSync(f)) {
    results.push({ file: f, present: false, hits: [] });
    continue;
  }
  const text = fs.readFileSync(f, "utf8");
  const hits = findSecrets(text);
  // negative control: the same file with a planted test key must be flagged
  const planted = findSecrets(text + "\n" + hardhatTestKeys()[0]).some((h) => h.kind === "hardhat-test-private-key");
  results.push({ file: f.replace(/\\/g, "/"), present: true, bytes: Buffer.byteLength(text), hits, plantedControlDetected: planted });
}
const clean = results.every((r) => r.present && r.hits.length === 0 && r.plantedControlDetected);
for (const r of results) {
  console.log(`${r.file}: ${r.present ? `${r.bytes} bytes, ${r.hits.length} secret-like hits, planted control ${r.plantedControlDetected ? "detected" : "MISSED"}` : "missing"}`);
}
const out = path.join("test-results", "log-scan.json");
fs.writeFileSync(out, JSON.stringify({ generatedBy: "dashboard/test/security/scan-logs.mjs", clean, results }, null, 2), "utf8");
console.log(clean ? "log scan: clean" : "log scan: FAILED");
process.exit(clean ? 0 : 1);
