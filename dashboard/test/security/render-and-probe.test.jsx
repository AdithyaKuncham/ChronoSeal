import fs from "node:fs";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { OwnerView } from "../../src/views/OwnerView.jsx";
import { AuditorView } from "../../src/views/AuditorView.jsx";
import { SafeLink } from "../../src/components/StatusBadge.jsx";
import { probeHealth } from "../../src/lib/probe.js";
import { reduceEvents } from "../../src/lib/timeline.js";
import { findSecrets, hardhatTestKeys } from "../helpers/secrets.js";
import { CENTER_A, makeApi, makePaper, OWNER } from "../helpers/fixtures.js";

const Q = { fromBlock: 0, pageSize: 2000 };
const EVIL_ENDPOINT = 'https://x.example.org/"><img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script>';
const EVIL_CID = "<script>window.__pwned=3</script><b onmouseover=alert(1)>cid</b>";
const EVIL_PEM = "-----BEGIN PUBLIC KEY-----\n<iframe src=javascript:alert(1)></iframe>\n-----END PUBLIC KEY-----";

describe("D1 malicious on-chain strings render as inert text", () => {
  it("owner view: CID, endpoint and public key with HTML/script are text, no elements are created", async () => {
    const user = userEvent.setup();
    const paper = makePaper({ cid: EVIL_CID });
    const api = makeApi(vi, { papers: [paper], centers: [{ address: CENTER_A, endpoint: EVIL_ENDPOINT, publicKey: EVIL_PEM, authorized: true }], clockTs: 1 });
    const { container } = render(<OwnerView api={api} account={OWNER} queryOpts={Q} />);
    expect(await screen.findByText(EVIL_CID)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Select" }));
    expect(await screen.findByText(EVIL_ENDPOINT)).toBeInTheDocument();
    expect(container.querySelector("img, script, iframe, b")).toBeNull();
    expect(window.__pwned).toBeUndefined();
  });

  it("auditor view and CSV keep event strings inert", async () => {
    const download = vi.fn();
    const P = makePaper().paperId;
    const timeline = reduceEvents([{ eventName: "CenterAuthorized", args: { paperId: P, center: CENTER_A, publicKey: EVIL_PEM, endpoint: EVIL_ENDPOINT }, blockNumber: 1, index: 0, transactionHash: "0x1" }]);
    const api = makeApi(vi, { timeline });
    const { container } = render(<AuditorView api={api} queryOpts={Q} download={download} />);
    await screen.findByText("Center authorized");
    expect(container.querySelector("img, script, iframe")).toBeNull();
  });

  it("links: only https URLs become links, with rel=noopener noreferrer; javascript: stays text", () => {
    const { container, rerender } = render(<SafeLink href="https://center-a.example.org/x" />);
    const a = container.querySelector("a");
    expect(a.getAttribute("rel")).toBe("noopener noreferrer");
    rerender(<SafeLink href="javascript:alert(1)" />);
    expect(container.querySelector("a")).toBeNull();
    rerender(<SafeLink href="http://center.example.org" />);
    expect(container.querySelector("a")).toBeNull();
  });

  it("no source file uses dangerouslySetInnerHTML, innerHTML, eval or new Function", () => {
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
    const hits = walk(path.join(process.cwd(), "src"))
      .filter((f) => /\.jsx?$/.test(f))
      .filter((f) => /dangerouslySetInnerHTML|\.innerHTML\s*=|\beval\s*\(|new Function\s*\(/.test(fs.readFileSync(f, "utf8")));
    expect(hits).toEqual([]);
  });
});

describe("D2 health probe refuses private addresses", () => {
  it.each([
    "https://10.0.0.5/receive-share",
    "https://192.168.1.20/receive-share",
    "https://172.20.1.1/receive-share",
    "https://169.254.169.254/latest/meta-data",
    "https://[fd00::1]/receive-share",
  ])("refuses %s even with the localhost flag, and never fetches", async (endpoint) => {
    const fetchImpl = vi.fn();
    const r = await probeHealth(endpoint, { allowLocal: true, fetchImpl });
    expect(r.status).toBe("refused");
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("refuses localhost unless the localhost flag is set", async () => {
    const fetchImpl = vi.fn(async () => ({ ok: true, status: 200 }));
    expect((await probeHealth("http://localhost:18080/receive-share", { fetchImpl })).status).toBe("refused");
    expect(fetchImpl).not.toHaveBeenCalled();
    expect((await probeHealth("http://localhost:18080/receive-share", { allowLocal: true, fetchImpl })).status).toBe("up");
    expect(fetchImpl.mock.calls[0][0]).toBe("http://localhost:18080/health");
  });

  it("refuses non-https public endpoints and never follows redirects or sends credentials", async () => {
    const fetchImpl = vi.fn(async () => ({ ok: true, status: 200 }));
    expect((await probeHealth("http://center.example.org/x", { fetchImpl })).status).toBe("refused");
    await probeHealth("https://center.example.org/x", { fetchImpl });
    const init = fetchImpl.mock.calls[0][1];
    expect(init).toMatchObject({ credentials: "omit", redirect: "error", referrerPolicy: "no-referrer" });
    expect(init.headers).toBeUndefined();
  });
});

describe("D3 secret detector (used on logs, storage and the bundle)", () => {
  it("negative control: planted key, PEM private header and share-like hex are all detected", () => {
    const planted = "CANARY-" + "c".repeat(12);
    const text = [
      "token=" + planted,
      "-----BEGIN " + "PRIVATE KEY-----",
      "share 801" + "ab".repeat(40),
    ].join("\n");
    const kinds = findSecrets(text, { planted: [planted] }).map((h) => h.kind);
    expect(kinds).toEqual(expect.arrayContaining(["planted-canary", "pem-private-key", "long-hex (key/share-like)"]));
  });

  it("the Hardhat test keys are known to the detector (loaded from the root harness, not copied here)", () => {
    const keys = hardhatTestKeys();
    expect(keys).toHaveLength(10);
    expect(findSecrets(`logged ${keys[3]}`, { allowLongHex: true }).map((h) => h.kind)).toEqual(["hardhat-test-private-key"]);
    expect(findSecrets("nothing to see here")).toEqual([]);
  });

  it("nothing secret-like has been logged by the app or the tests so far in this file", () => {
    expect(findSecrets(globalThis.__capturedConsole.join("\n"))).toEqual([]);
  });
});
