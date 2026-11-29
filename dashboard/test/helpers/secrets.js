import { createRequire } from "node:module";
import path from "node:path";
import fs from "node:fs";
import { fileURLToPath } from "node:url";

/**
 * Secret detector used on console logs, localStorage writes and the built bundle.
 * Flags: the Hardhat test private keys (loaded from the root harness so no key is written in this repo
 * a second time), PEM private-key headers, and long hex runs (64+ hex chars, the shape of private keys,
 * AES keys and Shamir shares).
 */
const require = createRequire(import.meta.url);

/** Walks up from this file to the repository root (the folder holding hardhat.config.js and test/e2e/harness.js). */
function findHarness() {
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 8; i++) {
    const candidate = path.join(dir, "test", "e2e", "harness.js");
    if (fs.existsSync(candidate) && fs.existsSync(path.join(dir, "hardhat.config.js"))) return candidate;
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return path.resolve(process.cwd(), "..", "test", "e2e", "harness.js");
}
const harnessPath = findHarness();

export function hardhatTestKeys() {
  if (!fs.existsSync(harnessPath)) return [];
  try {
    return require(harnessPath).HARDHAT_PREFUNDED_KEYS || [];
  } catch {
    return [];
  }
}

const PEM_PRIVATE = new RegExp("-----BEGIN (?:RSA |EC |ENCRYPTED )?" + "PRIVATE" + " KEY-----");
const LONG_HEX = /(?:0x)?[0-9a-fA-F]{64,}/;

export function findSecrets(text, { planted = [], allowLongHex = false, keys = hardhatTestKeys() } = {}) {
  const hits = [];
  const s = String(text || "");
  for (const k of keys) {
    const bare = k.replace(/^0x/, "").toLowerCase();
    if (s.toLowerCase().includes(bare)) hits.push({ kind: "hardhat-test-private-key" });
  }
  if (PEM_PRIVATE.test(s)) hits.push({ kind: "pem-private-key" });
  if (!allowLongHex && LONG_HEX.test(s)) hits.push({ kind: "long-hex (key/share-like)" });
  for (const p of planted) if (s.includes(p)) hits.push({ kind: "planted-canary" });
  return hits;
}
