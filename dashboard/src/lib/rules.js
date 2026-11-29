/**
 * Enable/disable rules for authorizeCenter / revokeCenter (OWNER view).
 * Mirrors contracts/ChronoSeal.sol: msg.sender must equal paper.owner and block.timestamp < releaseTime.
 * Decisions use the LATEST BLOCK TIMESTAMP passed in by the caller, never the browser clock.
 */
export const CLOSE_TO_T_MARGIN_SECONDS = 30;

const lower = (s) => String(s || "").toLowerCase();

export function evaluateCenterManagement({ paper, account, chainTimestamp, marginSeconds = CLOSE_TO_T_MARGIN_SECONDS }) {
  if (!paper) return { enabled: false, reason: "Choose a paper first." };
  if (!account) return { enabled: false, reason: "Connect a wallet to manage centers." };
  if (lower(account) !== lower(paper.owner)) {
    return {
      enabled: false,
      reason: `Only this paper's owner (${paper.owner}) can authorize or revoke centers. The contract checks that the sender is the paper's owner.`,
    };
  }
  if (chainTimestamp === null || chainTimestamp === undefined) {
    return { enabled: false, reason: "The latest block timestamp is not known yet." };
  }
  const now = chainTimestamp;
  const T = Number(paper.releaseTime);
  if (now >= T) {
    return {
      enabled: false,
      reason: "Release time T has been reached on the chain (latest block timestamp ≥ T). The contract locks the center list at T, so centers can no longer be authorized or revoked.",
    };
  }
  const secondsLeft = T - now;
  return {
    enabled: true,
    reason: null,
    warning:
      secondsLeft <= marginSeconds
        ? `Only ${secondsLeft} s of chain time before T. A transaction is mined in a later block, so it may land at or after T and revert.`
        : null,
  };
}

/** Release status from chain time only. */
export function releaseStatus(releaseTime, chainTimestamp) {
  if (chainTimestamp === null || chainTimestamp === undefined) return { reached: null, secondsLeft: null };
  const T = Number(releaseTime);
  return { reached: chainTimestamp >= T, secondsLeft: Math.max(0, T - chainTimestamp) };
}

export function formatDuration(totalSeconds) {
  if (totalSeconds === null || totalSeconds === undefined) return "unknown";
  const s = Math.max(0, Math.floor(totalSeconds));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  const hms = `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(r).padStart(2, "0")}`;
  return d > 0 ? `${d}d ${hms}` : hms;
}
