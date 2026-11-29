// @vitest-environment node
import fs from "node:fs";
import path from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { build } from "vite";
import { findSecrets, hardhatTestKeys } from "../helpers/secrets.js";

const ROOT = process.cwd();
const OUT = path.join(ROOT, "test-results", "bundle-under-test");

function filesIn(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? filesIn(path.join(dir, e.name)) : [path.join(dir, e.name)]));
}

describe("D4 built bundle: CSP present, no secrets, no external scripts", () => {
  let html;
  let bundleText;

  beforeAll(async () => {
    fs.rmSync(OUT, { recursive: true, force: true });
    await build({ root: ROOT, logLevel: "silent", build: { outDir: OUT, emptyOutDir: true } });
    html = fs.readFileSync(path.join(OUT, "index.html"), "utf8");
    bundleText = filesIn(OUT)
      .filter((f) => /\.(js|css|html)$/.test(f))
      .map((f) => fs.readFileSync(f, "utf8"))
      .join("\n");
  });

  it("index.html carries a strict Content-Security-Policy", () => {
    const m = /<meta http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html);
    expect(m, "CSP meta tag missing").not.toBeNull();
    const csp = m[1];
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(csp).not.toMatch(/unsafe-inline|unsafe-eval/);
    // no bare "*" source anywhere (port wildcards such as localhost:* are allowed), no remote script origin
    expect(csp).not.toMatch(/(?:^|\s)\*(?:\s|;|$)/);
    expect(csp).not.toMatch(/script-src[^;]*https?:/);
  });

  it("loads no external script or stylesheet (no CDN)", () => {
    const srcs = [...html.matchAll(/<(?:script|link)[^>]+(?:src|href)="([^"]+)"/g)].map((m) => m[1]);
    expect(srcs.length).toBeGreaterThan(0);
    for (const s of srcs) expect(s.startsWith("/") && !s.startsWith("//"), s).toBe(true);
  });

  it("the bundle contains no Hardhat test private key and no PEM private key", () => {
    expect(hardhatTestKeys().length).toBeGreaterThan(0);
    // ethers itself contains long hex constants (curve parameters), so long-hex detection is not applied to the bundle
    expect(findSecrets(bundleText, { allowLongHex: true })).toEqual([]);
  });

  it("negative control: a key planted into a copy of the bundle is detected", () => {
    const [key] = hardhatTestKeys();
    const planted = bundleText + `\nconst leaked = "${key}";`;
    expect(findSecrets(planted, { allowLongHex: true }).map((h) => h.kind)).toContain("hardhat-test-private-key");
  });

  it("the bundle never writes anything to localStorage except the two settings keys", () => {
    const writes = [...bundleText.matchAll(/localStorage\.setItem\(([^,)]+)/g)].map((m) => m[1]);
    expect(writes.length).toBeGreaterThan(0);
    for (const w of writes) expect(w).not.toMatch(/key|secret|token|share|private/i);
    expect(bundleText).toContain("chronoseal.dashboard.contractAddress");
    expect(bundleText).toContain("chronoseal.dashboard.startBlock");
  });
});
