import { generateKeyPairSync } from "node:crypto";
import { getAddress, keccak256, toUtf8Bytes } from "ethers";

/** bytes32 ids computed at runtime (no 64-hex literal is stored in the repository; see root test P0-T08). */
export const bytes32 = (label) => keccak256(toUtf8Bytes(label));
export const addr = (n) => getAddress("0x" + n.toString(16).padStart(40, "0"));

export const OWNER = addr(0x1001);
export const OTHER = addr(0x1002);
export const CUST_A = addr(0x2001);
export const CUST_B = addr(0x2002);
export const CENTER_A = addr(0x3001);
export const CENTER_B = addr(0x3002);

let cachedPem = null;
export function publicKeyPem() {
  if (!cachedPem) {
    cachedPem = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    }).publicKey.trim();
  }
  return cachedPem;
}

export function makePaper(overrides = {}) {
  return {
    paperId: bytes32("paper-1"),
    owner: OWNER,
    cid: "QmTestCidForDashboard",
    fileHash: bytes32("container-1"),
    releaseTime: 2_000_000_000,
    threshold: 2,
    custodians: [CUST_A, CUST_B],
    active: true,
    ...overrides,
  };
}

/** Mock data-layer facade with vi.fn-style call recording supplied by the caller. */
export function makeApi(vi, { papers = [makePaper()], centers = [], clockTs = 1_900_000_000, roles = {}, timeline = [], centerPapers = [] } = {}) {
  return {
    contractAddress: addr(0x9999),
    detectRoles: vi.fn(async () => ({ admin: false, owner: false, custodian: false, center: false, auditor: false, ...roles })),
    clock: vi.fn(async () => ({ blockNumber: 42, timestamp: clockTs })),
    listPapers: vi.fn(async () => papers),
    paperDetail: vi.fn(async (id) => ({ paper: papers.find((p) => p.paperId === id) || papers[0], centers, releaseTimeReachedView: false })),
    timeline: vi.fn(async () => ({ entries: timeline, fromBlock: 0, toBlock: 42, pages: 1, pageSize: 2000 })),
    centerPapers: vi.fn(async () => centerPapers),
    prepare: vi.fn(async (fn, args) => ({ fn, args, gasEstimate: 123456n })),
    send: vi.fn(async () => ({ ok: true, receipt: { hash: "0xreceipt", blockNumber: 43, gasUsed: 100000n, status: 1 } })),
  };
}
