import { roleName } from "./roles.js";

const lower = (s) => String(s || "").toLowerCase();

/**
 * Normalizes raw contract events into timeline entries, de-duplicates (paged queries can overlap),
 * orders by (blockNumber, logIndex), and fills the paper owner for center events.
 * Raw event shape: { eventName, args: {...}, blockNumber, transactionHash, index }
 */
export function reduceEvents(rawEvents) {
  const seen = new Set();
  const unique = [];
  for (const e of rawEvents) {
    const key = `${e.transactionHash}:${e.index}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(e);
  }
  unique.sort((a, b) => a.blockNumber - b.blockNumber || a.index - b.index);

  const ownerOf = new Map();
  const entries = [];
  for (const e of unique) {
    const a = e.args || {};
    const base = { blockNumber: e.blockNumber, logIndex: e.index, txHash: e.transactionHash, kind: e.eventName };
    switch (e.eventName) {
      case "PaperRegistered":
        ownerOf.set(lower(a.paperId), a.owner);
        entries.push({
          ...base,
          paperId: a.paperId,
          actor: a.owner,
          subject: null,
          summary: `Paper registered: release time ${Number(a.releaseTime)}, threshold ${Number(a.threshold)} of ${(a.custodians || []).length} custodians`,
          details: { cid: a.cid, fileHash: a.fileHash, releaseTime: Number(a.releaseTime), threshold: Number(a.threshold), custodians: [...(a.custodians || [])] },
        });
        break;
      case "CenterAuthorized":
        entries.push({
          ...base,
          paperId: a.paperId,
          actor: ownerOf.get(lower(a.paperId)) || null,
          subject: a.center,
          summary: "Center authorized",
          details: { endpoint: a.endpoint, publicKey: a.publicKey },
        });
        break;
      case "CenterRevoked":
        entries.push({ ...base, paperId: a.paperId, actor: ownerOf.get(lower(a.paperId)) || null, subject: a.center, summary: "Center revoked", details: {} });
        break;
      case "ShareDeliveryRecorded":
        entries.push({
          ...base,
          paperId: a.paperId,
          actor: a.custodian,
          subject: a.center,
          summary: a.success ? "Delivery recorded as success (custodian self-report)" : "Delivery recorded as FAILED (custodian self-report)",
          details: { success: Boolean(a.success), timestamp: Number(a.timestamp) },
        });
        break;
      case "RoleGranted":
      case "RoleRevoked":
        entries.push({
          ...base,
          paperId: null,
          actor: a.sender,
          subject: a.account,
          summary: `${e.eventName === "RoleGranted" ? "Role granted" : "Role revoked"}: ${roleName(a.role)}`,
          details: { role: roleName(a.role) },
        });
        break;
      default:
        break;
    }
  }
  return entries;
}

/** Filters by paperId and/or actor (matches actor or subject), case-insensitive. */
export function filterTimeline(entries, { paperId, actor } = {}) {
  const p = lower(paperId).trim();
  const who = lower(actor).trim();
  return entries.filter(
    (e) => (!p || lower(e.paperId) === p) && (!who || lower(e.actor) === who || lower(e.subject) === who)
  );
}
