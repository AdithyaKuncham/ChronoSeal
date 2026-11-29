import { useEffect, useState } from "react";
import { formatDuration, releaseStatus } from "../lib/rules.js";
import { StatusBadge } from "./StatusBadge.jsx";

const iso = (secs) => (secs === null || secs === undefined ? "unknown" : new Date(secs * 1000).toISOString().replace(".000Z", "Z"));

/**
 * Shows chain time (used for every decision) next to the browser clock (reference only) and the
 * contract's releaseTimeReached() view (eth_call; may simulate a pending block, so not used for decisions).
 */
export function ClockPanel({ chainClock, releaseTime, releaseTimeReachedView }) {
  const [browserNow, setBrowserNow] = useState(() => Math.floor(Date.now() / 1000));
  useEffect(() => {
    const t = setInterval(() => setBrowserNow(Math.floor(Date.now() / 1000)), 1000);
    return () => clearInterval(t);
  }, []);
  const chainTs = chainClock ? chainClock.timestamp : null;
  const status = releaseStatus(releaseTime, chainTs);
  return (
    <dl className="kv" aria-label="Release time and clocks">
      <dt>Release time T</dt>
      <dd>
        {releaseTime} <span className="muted">({iso(releaseTime)})</span>
      </dd>
      <dt>Latest block timestamp (chain time, used for decisions)</dt>
      <dd data-testid="chain-time">
        {chainTs === null ? "unknown" : `${chainTs} (${iso(chainTs)}), block ${chainClock.blockNumber}`}
      </dd>
      <dt>Browser clock (reference only, never used for decisions)</dt>
      <dd data-testid="browser-time">
        {browserNow} <span className="muted">({iso(browserNow)})</span>
      </dd>
      <dt>Release status by chain time</dt>
      <dd>
        {status.reached === null ? (
          <StatusBadge tone="neutral" label="Unknown" />
        ) : status.reached ? (
          <StatusBadge tone="success" label="Released (latest block ≥ T)" />
        ) : (
          <StatusBadge tone="info" label={`Sealed: ${formatDuration(status.secondsLeft)} of chain time to T`} />
        )}
      </dd>
      {releaseTimeReachedView !== undefined ? (
        <>
          <dt>Contract view releaseTimeReached()</dt>
          <dd>
            {String(releaseTimeReachedView)} <span className="muted">(eth_call; may use a simulated pending block)</span>
          </dd>
        </>
      ) : null}
    </dl>
  );
}
