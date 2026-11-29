import "@testing-library/jest-dom/vitest";
import fs from "node:fs";
import path from "node:path";
import { afterAll, afterEach } from "vitest";
import { cleanup } from "@testing-library/react";
import { findSecrets } from "./helpers/secrets.js";

afterEach(() => cleanup());

/*
 * Every console call made while tests run (by the app or the tests) is captured, appended to
 * test-results/console.log and scanned for secret-like values at the end of each test file.
 */
const captured = [];
for (const level of ["log", "info", "warn", "error", "debug"]) {
  const original = console[level].bind(console);
  console[level] = (...args) => {
    captured.push(`[${level}] ${args.map((a) => (typeof a === "string" ? a : safeString(a))).join(" ")}`);
    original(...args);
  };
}
function safeString(v) {
  try {
    return typeof v === "object" ? JSON.stringify(v, (_, x) => (typeof x === "bigint" ? x.toString() : x)) : String(v);
  } catch {
    return String(v);
  }
}
globalThis.__capturedConsole = captured;

afterAll(() => {
  const text = captured.join("\n");
  const dir = path.join(process.cwd(), "test-results");
  fs.mkdirSync(dir, { recursive: true });
  if (text) fs.appendFileSync(path.join(dir, "console.log"), text + "\n", "utf8");
  const hits = findSecrets(text);
  if (hits.length) throw new Error(`Secret-like values were written to the console: ${hits.map((h) => h.kind).join(", ")}`);
});
