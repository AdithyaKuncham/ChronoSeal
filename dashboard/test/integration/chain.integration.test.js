// @vitest-environment node
/**
 * C: dashboard DATA LAYER (not the UI) against a REAL local Hardhat node, using ethers directly (no MetaMask).
 * Setup reuses the root Phase 6 harness: it starts a standalone node, deploys the contract, grants roles with
 * scripts/setup_roles.js and registers a paper with the owner flow (scripts/owner.js, mock IPFS).
 * The test is marked PENDING (skipped with the reason) if a local node cannot be started.
 */
import path from "node:path";
import { createRequire } from "node:module";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Contract, JsonRpcProvider, NonceManager, Wallet, getAddress, id } from "ethers";
import {
  getCenters,
  getChainClock,
  getPaperDetail,
  listPapers,
  loadEvents,
  makeContract,
  prepareTx,
  sendTx,
} from "../../src/lib/chain.js";
import { detectRoles } from "../../src/lib/roles.js";
import { evaluateCenterManagement } from "../../src/lib/rules.js";
import { publicKeyPem } from "../helpers/fixtures.js";

const require = createRequire(import.meta.url);
const harness = require(path.resolve(process.cwd(), "..", "test", "e2e", "harness.js"));
const ROOT_ABI = require(path.resolve(process.cwd(), "..", "artifacts", "contracts", "ChronoSeal.sol", "ChronoSeal.json")).abi;

let node = null;
let top = null;
let pendingReason = null;
let provider;
let owner;
let contract;
let raw; // contract with the ROOT ABI, used as the independent reference

beforeAll(async () => {
  const net = await harness.checkSandboxNetwork();
  if (net.blocked) {
    pendingReason = `PENDING: local sockets blocked (${net.reason})`;
    return;
  }
  // The root hardhat.config.js pins the "localhost" network to 127.0.0.1:8545, and the harness's child
  // scripts (setup_roles.js, owner.js) resolve that config from the working directory, so run from the root.
  const dashboardDir = process.cwd();
  const rootDir = path.resolve(dashboardDir, "..");
  try {
    process.chdir(rootDir);
    node = await harness.startStandaloneNode({ port: 8545, scratchDir: path.join(rootDir, "cache", "dashboard-it", "node") });
    top = await harness.setupE2ETopology(node, { n: 3, k: 2, C: 1, releaseLeadSeconds: 3600 });
  } catch (err) {
    pendingReason = `PENDING: local Hardhat node could not be started or set up on 127.0.0.1:8545 (${err.message})`;
    return;
  } finally {
    process.chdir(dashboardDir);
  }
  provider = new JsonRpcProvider(node.rpcUrl, undefined, { staticNetwork: true, cacheTimeout: -1 });
  owner = new NonceManager(new Wallet(harness.HARDHAT_PREFUNDED_KEYS[0], provider));
  contract = makeContract(top.contractAddress, owner);
  raw = new Contract(top.contractAddress, ROOT_ABI, provider);
});

afterAll(async () => {
  if (provider) provider.destroy();
  if (node) await node.stop();
});

const skipIfPending = (ctx) => {
  if (pendingReason) ctx.skip(pendingReason);
};

describe("C real-node integration of the dashboard data layer", () => {
  it("C1 detects the deployer's roles with hasRole", async (ctx) => {
    skipIfPending(ctx);
    const roles = await detectRoles(contract, await owner.getAddress());
    expect(roles).toMatchObject({ admin: true, owner: true, custodian: false, center: false });
    const custodianRoles = await detectRoles(contract, top.custodians[0].address);
    expect(custodianRoles.custodian).toBe(true);
    expect(custodianRoles.owner).toBe(false);
  });

  it("C2 lists the registered paper exactly as getPaper reports it", async (ctx) => {
    skipIfPending(ctx);
    const papers = await listPapers(contract, provider, { fromBlock: 0, pageSize: 5 });
    const p = papers.find((x) => x.paperId === top.paperIdBytes32);
    expect(p).toBeDefined();
    const ref = await raw.getPaper(top.paperIdBytes32);
    expect(p).toEqual({
      paperId: ref.paperId,
      owner: ref.owner,
      cid: ref.cid,
      fileHash: ref.fileHash,
      releaseTime: Number(ref.releaseTime),
      threshold: Number(ref.threshold),
      custodians: [...ref.custodians],
      active: ref.active,
    });
    expect(p.cid).toBe(top.manifest.cid);
    const detail = await getPaperDetail(contract, top.paperIdBytes32);
    expect(detail.centers.map((c) => c.address)).toEqual([...(await raw.getAuthorizedCenters(top.paperIdBytes32))]);
  });

  let newCenter;
  it("C3 admin grants CENTER_ROLE, owner authorizes a new center before T (chain time), state and events agree", async (ctx) => {
    skipIfPending(ctx);
    newCenter = getAddress(Wallet.createRandom().address);
    const grant = await sendTx(contract, "grantRole", [id("CENTER_ROLE"), newCenter]);
    expect(grant.ok, grant.error).toBe(true);
    expect(await raw.hasRole(id("CENTER_ROLE"), newCenter)).toBe(true);

    const clock = await getChainClock(provider);
    const paper = (await getPaperDetail(contract, top.paperIdBytes32)).paper;
    expect(evaluateCenterManagement({ paper, account: await owner.getAddress(), chainTimestamp: clock.timestamp }).enabled).toBe(true);

    const args = [top.paperIdBytes32, newCenter, publicKeyPem(), "https://center-new.example.org/receive-share"];
    const prep = await prepareTx(contract, "authorizeCenter", args);
    expect(prep.estimateError).toBeUndefined();
    expect(prep.gasEstimate > 0n).toBe(true);
    const sent = await sendTx(contract, "authorizeCenter", args);
    expect(sent.ok, sent.error).toBe(true);

    const centers = await getCenters(contract, top.paperIdBytes32);
    const added = centers.find((c) => c.address === newCenter);
    expect(added).toMatchObject({ endpoint: args[3], authorized: true });
    const info = await raw.getCenterInfo(top.paperIdBytes32, newCenter);
    expect(info[1]).toBe(args[3]);
  });

  it("C4 a non-owner's authorize is caught by gas estimation with the contract's revert reason", async (ctx) => {
    skipIfPending(ctx);
    const stranger = makeContract(top.contractAddress, new Wallet(harness.HARDHAT_PREFUNDED_KEYS[1], provider));
    const prep = await prepareTx(stranger, "revokeCenter", [top.paperIdBytes32, newCenter]);
    expect(prep.gasEstimate).toBeNull();
    expect(prep.estimateError).toMatch(/caller is not paper owner/);
  });

  it("C5 owner revokes it; the center list and the timeline match the contract and its raw events", async (ctx) => {
    skipIfPending(ctx);
    const sent = await sendTx(contract, "revokeCenter", [top.paperIdBytes32, newCenter]);
    expect(sent.ok, sent.error).toBe(true);
    expect((await getCenters(contract, top.paperIdBytes32)).some((c) => c.address === newCenter)).toBe(false);
    expect((await raw.getCenterInfo(top.paperIdBytes32, newCenter))[2]).toBe(false);

    // small pages force several paged queries
    const tl = await loadEvents(contract, provider, { fromBlock: 0, pageSize: 3 });
    expect(tl.pages).toBeGreaterThan(6);
    for (const name of ["PaperRegistered", "CenterAuthorized", "CenterRevoked", "ShareDeliveryRecorded", "RoleGranted", "RoleRevoked"]) {
      const refCount = (await raw.queryFilter(raw.filters[name](), 0, tl.toBlock)).length;
      expect(tl.entries.filter((e) => e.kind === name).length, name).toBe(refCount);
    }
    const mine = tl.entries.filter((e) => e.subject === newCenter && e.paperId === top.paperIdBytes32).map((e) => e.kind);
    expect(mine).toEqual(["CenterAuthorized", "CenterRevoked"]);
    const reg = tl.entries.find((e) => e.kind === "PaperRegistered" && e.paperId === top.paperIdBytes32);
    expect(reg.actor).toBe(await owner.getAddress());
  });

  it("C6 once chain time reaches T, the rule disables management and the contract would revert", async (ctx) => {
    skipIfPending(ctx);
    const paper = (await getPaperDetail(contract, top.paperIdBytes32)).paper;
    await node.increaseTimeTo(paper.releaseTime);
    const clock = await getChainClock(provider);
    expect(clock.timestamp).toBeGreaterThanOrEqual(paper.releaseTime);
    const rule = evaluateCenterManagement({ paper, account: await owner.getAddress(), chainTimestamp: clock.timestamp });
    expect(rule.enabled).toBe(false);
    const prep = await prepareTx(contract, "authorizeCenter", [top.paperIdBytes32, newCenter, publicKeyPem(), "https://late.example.org/x"]);
    expect(prep.estimateError).toMatch(/releaseTime already reached/);
    expect((await getPaperDetail(contract, top.paperIdBytes32)).releaseTimeReachedView).toBe(true);
  });
});
