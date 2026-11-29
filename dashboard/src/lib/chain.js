/**
 * Dashboard data layer. Framework-free; takes an ethers v6 contract (runner = provider or signer) and provider.
 * Reads: papers, custodians, authorized centers, center info, releaseTimeReached, latest block, events (paged).
 * Writes: only authorizeCenter, revokeCenter, grantRole, revokeRole, and only through prepareTx/sendTx
 * (estimate first; send only when the UI calls sendTx after explicit confirmation).
 */
import { Contract } from "ethers";
import abi from "../abi/ChronoSeal.abi.json";
import { detectRoles } from "./roles.js";
import { reduceEvents } from "./timeline.js";

export const LOCAL_CHAIN_ID = 31337;
export const DEFAULT_PAGE_SIZE = 2000;
export const ALLOWED_WRITES = ["authorizeCenter", "revokeCenter", "grantRole", "revokeRole"];
const EVENT_NAMES = ["PaperRegistered", "CenterAuthorized", "CenterRevoked", "ShareDeliveryRecorded", "RoleGranted", "RoleRevoked"];

const lower = (s) => String(s || "").toLowerCase();

export function makeContract(address, runner) {
  return new Contract(address, abi, runner);
}

export async function getChainClock(provider) {
  const block = await provider.getBlock("latest");
  return { blockNumber: Number(block.number), timestamp: Number(block.timestamp) };
}

/** Splits [fromBlock, toBlock] into pages of pageSize blocks and queries each. */
export async function queryPaged(contract, filter, { fromBlock = 0, toBlock, pageSize = DEFAULT_PAGE_SIZE }) {
  if (!(pageSize > 0)) throw new Error("pageSize must be positive");
  const out = [];
  let pages = 0;
  for (let start = fromBlock; start <= toBlock; start += pageSize) {
    const end = Math.min(start + pageSize - 1, toBlock);
    const logs = await contract.queryFilter(filter, start, end);
    out.push(...logs);
    pages++;
  }
  return { logs: out, pages };
}

function eventArgs(log) {
  const fragment = log.fragment;
  const args = {};
  if (fragment && log.args) {
    fragment.inputs.forEach((input, i) => {
      const v = log.args[i];
      args[input.name] = typeof v === "bigint" ? v : Array.isArray(v) || (v && typeof v.toArray === "function") ? [...v] : v;
    });
  }
  return args;
}

/** All dashboard-relevant events between fromBlock and the latest block, paged. */
export async function loadEvents(contract, provider, { fromBlock = 0, pageSize = DEFAULT_PAGE_SIZE } = {}) {
  const { blockNumber: toBlock } = await getChainClock(provider);
  const raw = [];
  let pages = 0;
  for (const name of EVENT_NAMES) {
    const res = await queryPaged(contract, contract.filters[name](), { fromBlock, toBlock, pageSize });
    pages += res.pages;
    for (const log of res.logs) {
      raw.push({
        eventName: name,
        args: eventArgs(log),
        blockNumber: Number(log.blockNumber),
        transactionHash: log.transactionHash,
        index: Number(log.index),
      });
    }
  }
  return { raw, entries: reduceEvents(raw), fromBlock, toBlock, pages, pageSize };
}

export function normalizePaper(p) {
  return {
    paperId: p.paperId,
    owner: p.owner,
    cid: p.cid,
    fileHash: p.fileHash,
    releaseTime: Number(p.releaseTime),
    threshold: Number(p.threshold),
    custodians: [...p.custodians],
    active: Boolean(p.active),
  };
}

/** Papers discovered from PaperRegistered events, each confirmed with getPaper. */
export async function listPapers(contract, provider, opts = {}) {
  const { raw } = await loadEventsOfType(contract, provider, "PaperRegistered", opts);
  const ids = [...new Set(raw.map((e) => e.args.paperId))];
  const papers = [];
  for (const paperId of ids) {
    papers.push(normalizePaper(await contract.getPaper(paperId)));
  }
  return papers;
}

async function loadEventsOfType(contract, provider, name, { fromBlock = 0, pageSize = DEFAULT_PAGE_SIZE } = {}) {
  const { blockNumber: toBlock } = await getChainClock(provider);
  const res = await queryPaged(contract, contract.filters[name](), { fromBlock, toBlock, pageSize });
  return {
    raw: res.logs.map((log) => ({ eventName: name, args: eventArgs(log), blockNumber: Number(log.blockNumber), transactionHash: log.transactionHash, index: Number(log.index) })),
    pages: res.pages,
  };
}

export async function getCenters(contract, paperId) {
  const addrs = await contract.getAuthorizedCenters(paperId);
  const centers = [];
  for (const address of addrs) {
    const info = await contract.getCenterInfo(paperId, address);
    centers.push({ address, publicKey: info[0], endpoint: info[1], authorized: Boolean(info[2]) });
  }
  return centers;
}

export async function getPaperDetail(contract, paperId) {
  const paper = normalizePaper(await contract.getPaper(paperId));
  const centers = await getCenters(contract, paperId);
  const releaseTimeReachedView = Boolean(await contract.releaseTimeReached(paperId));
  return { paper, centers, releaseTimeReachedView };
}

export const papersForOwner = (papers, account) => papers.filter((p) => lower(p.owner) === lower(account));
export const papersForCustodian = (papers, account) => papers.filter((p) => p.custodians.some((c) => lower(c) === lower(account)));

export async function papersForCenter(contract, papers, account) {
  const out = [];
  for (const p of papers) {
    const info = await contract.getCenterInfo(p.paperId, account);
    if (info[2]) out.push({ ...p, center: { address: account, publicKey: info[0], endpoint: info[1], authorized: true } });
  }
  return out;
}

export const deliveriesForCustodian = (entries, account) =>
  entries.filter((e) => e.kind === "ShareDeliveryRecorded" && lower(e.actor) === lower(account));

/** Decodes a revert / RPC error into one readable line. */
export function decodeError(err) {
  if (!err) return "Unknown error";
  return (
    err.reason ||
    (err.revert && err.revert.args && err.revert.args[0]) ||
    err.shortMessage ||
    (err.info && err.info.error && err.info.error.message) ||
    err.message ||
    String(err)
  );
}

function assertAllowed(fn) {
  if (!ALLOWED_WRITES.includes(fn)) throw new Error(`The dashboard does not send ${fn}.`);
}

/** Estimates gas for a call without sending it. */
export async function prepareTx(contract, fn, args) {
  assertAllowed(fn);
  try {
    const gasEstimate = await contract[fn].estimateGas(...args);
    return { fn, args, gasEstimate };
  } catch (err) {
    return { fn, args, gasEstimate: null, estimateError: decodeError(err) };
  }
}

/** Sends the transaction and waits for its receipt. Call only after explicit user confirmation. */
export async function sendTx(contract, fn, args) {
  assertAllowed(fn);
  try {
    const tx = await contract[fn](...args);
    const receipt = await tx.wait();
    return {
      ok: receipt.status === 1,
      receipt: { hash: receipt.hash, blockNumber: Number(receipt.blockNumber), gasUsed: receipt.gasUsed, status: receipt.status },
    };
  } catch (err) {
    return { ok: false, error: decodeError(err) };
  }
}

/** Facade used by the React views; tests replace it with a mock. */
export function createApi({ contract, provider }) {
  let papersCache = null;
  const papers = async (opts) => (papersCache = await listPapers(contract, provider, opts));
  return {
    contractAddress: contract.target,
    detectRoles: (account) => detectRoles(contract, account),
    clock: () => getChainClock(provider),
    listPapers: (opts) => papers(opts),
    paperDetail: (paperId) => getPaperDetail(contract, paperId),
    timeline: (opts) => loadEvents(contract, provider, opts),
    centerPapers: async (account, opts) => papersForCenter(contract, papersCache || (await papers(opts)), account),
    prepare: (fn, args) => prepareTx(contract, fn, args),
    send: (fn, args) => sendTx(contract, fn, args),
  };
}
