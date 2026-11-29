import { describe, expect, it } from "vitest";
import { classifyHost, validateAddress, validateEndpointUrl, validatePublicKeyPem } from "../../src/lib/validators.js";
import { addr, publicKeyPem } from "../helpers/fixtures.js";

describe("A3 public key PEM validator", () => {
  it("accepts a real 2048-bit SPKI public key", () => {
    expect(validatePublicKeyPem(publicKeyPem()).ok).toBe(true);
  });
  it("refuses anything containing PRIVATE KEY", () => {
    const fake = "-----BEGIN " + "PRIVATE KEY-----\nAAAA\n-----END " + "PRIVATE KEY-----";
    const r = validatePublicKeyPem(fake);
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/PRIVATE key/);
  });
  it("refuses empty, malformed, truncated and oversized input", () => {
    expect(validatePublicKeyPem("").ok).toBe(false);
    expect(validatePublicKeyPem("hello").ok).toBe(false);
    expect(validatePublicKeyPem("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----").ok).toBe(false);
    expect(validatePublicKeyPem(publicKeyPem() + "\n<script>").ok).toBe(false);
    expect(validatePublicKeyPem("x".repeat(5000)).ok).toBe(false);
  });
});

describe("A3 endpoint URL validator", () => {
  it.each([
    ["https://center-a.example.org/receive-share", true],
    ["http://localhost:18080/receive-share", true],
    ["http://127.0.0.1:18080/receive-share", true],
    ["http://[::1]:18080/receive-share", true],
    ["http://center.example.org/receive-share", false],
    ["ftp://center.example.org/x", false],
    ["javascript:alert(1)", false],
    ["https://user:pass@center.example.org/", false],
    ["https://center.example.org/a b", false],
    ["not a url", false],
    ["", false],
  ])("%s -> %s", (url, ok) => {
    expect(validateEndpointUrl(url).ok).toBe(ok);
  });
});

describe("A3 address checksum validator", () => {
  const good = addr(0xabcdef);
  it("accepts a correctly checksummed address", () => {
    expect(validateAddress(good)).toEqual({ ok: true, value: good });
  });
  it("accepts all-lowercase input and returns the checksummed form", () => {
    expect(validateAddress(good.toLowerCase())).toEqual({ ok: true, value: good });
  });
  it("refuses a mixed-case address with a wrong checksum", () => {
    // flip the case of one letter in the checksummed address
    const i = [...good].findIndex((c, idx) => idx > 1 && /[a-fA-F]/.test(c));
    const flipped = good.slice(0, i) + (good[i] === good[i].toUpperCase() ? good[i].toLowerCase() : good[i].toUpperCase()) + good.slice(i + 1);
    const r = validateAddress(flipped);
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/Checksum/);
  });
  it("refuses wrong length and non-hex", () => {
    expect(validateAddress("0x1234").ok).toBe(false);
    expect(validateAddress("0x" + "g".repeat(40)).ok).toBe(false);
  });
});

describe("A3 host classification for the probe", () => {
  it.each([
    ["localhost", "loopback"],
    ["127.0.0.1", "loopback"],
    ["[::1]", "loopback"],
    ["10.0.0.5", "private"],
    ["192.168.1.10", "private"],
    ["172.16.0.1", "private"],
    ["172.31.255.255", "private"],
    ["169.254.169.254", "link-local"],
    ["fd12:3456::1", "private"],
    ["printer.local", "private"],
    ["center-a.example.org", "public"],
    ["172.32.0.1", "public"],
  ])("%s -> %s", (h, cls) => {
    expect(classifyHost(h)).toBe(cls);
  });
});
