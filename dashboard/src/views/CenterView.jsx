import { useCallback, useEffect, useState } from "react";
import { probeHealth } from "../lib/probe.js";
import { formatDuration, releaseStatus } from "../lib/rules.js";
import { ChainText, Notice, StatusBadge } from "../components/StatusBadge.jsx";

const PROBE_TONE = { up: "success", down: "error", blocked: "warning", refused: "error" };
const PROBE_LABEL = { up: "Reachable", down: "Answered with an error", blocked: "Probe blocked", refused: "Refused" };

export function CenterView({ api, account, queryOpts, fetchImpl }) {
  const [papers, setPapers] = useState(null);
  const [clock, setClock] = useState(null);
  const [error, setError] = useState(null);
  const [allowLocal, setAllowLocal] = useState(false);
  const [probe, setProbe] = useState({});

  const refresh = useCallback(async () => {
    try {
      setError(null);
      setPapers(await api.centerPapers(account, queryOpts));
      setClock(await api.clock());
    } catch (e) {
      setError(e.message || String(e));
    }
  }, [api, account, queryOpts]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  async function runProbe(paperId, endpoint) {
    setProbe((p) => ({ ...p, [paperId]: { status: "running" } }));
    const r = await probeHealth(endpoint, { allowLocal, fetchImpl });
    setProbe((p) => ({ ...p, [paperId]: r }));
  }

  return (
    <section aria-labelledby="center-title">
      <h2 id="center-title">Exam center: authorized papers</h2>
      <Notice tone="info" title="The admin /status token is never used here">
        This dashboard never asks for, stores or sends the center's admin /status token. The optional probe below only calls
        your own endpoint's public /health route.
      </Notice>
      {error ? <Notice tone="error" title="Could not load data">{error}</Notice> : null}
      <div className="btn-row">
        <button className="btn btn-secondary" type="button" onClick={refresh}>Refresh</button>
        <label className="inline">
          <input type="checkbox" checked={allowLocal} onChange={(e) => setAllowLocal(e.target.checked)} />
          Allow localhost probe (for a center running on this machine)
        </label>
      </div>
      {papers === null ? (
        <p className="muted">Loading…</p>
      ) : papers.length === 0 ? (
        <p className="muted">This account is not authorized for any paper in the scanned range.</p>
      ) : (
        papers.map((p) => {
          const s = releaseStatus(p.releaseTime, clock ? clock.timestamp : null);
          const pr = probe[p.paperId];
          return (
            <div className="card" key={p.paperId}>
              <h3>Paper <ChainText value={p.paperId} /></h3>
              <dl className="kv">
                <dt>Release time T</dt>
                <dd>{p.releaseTime}</dd>
                <dt>Chain-time status</dt>
                <dd>
                  {s.reached === null ? (
                    <StatusBadge tone="neutral" label="Unknown" />
                  ) : s.reached ? (
                    <StatusBadge tone="success" label="Released (latest block ≥ T)" />
                  ) : (
                    <StatusBadge tone="info" label={`Sealed: ${formatDuration(s.secondsLeft)} to T`} />
                  )}
                </dd>
                <dt>Your endpoint (from chain)</dt>
                <dd><ChainText value={p.center.endpoint} /></dd>
              </dl>
              <div className="btn-row">
                <button className="btn btn-secondary" type="button" onClick={() => runProbe(p.paperId, p.center.endpoint)}>
                  Probe /health (opt-in)
                </button>
                {pr && pr.status !== "running" ? <StatusBadge tone={PROBE_TONE[pr.status]} label={PROBE_LABEL[pr.status]} /> : null}
              </div>
              {pr && pr.detail ? <p className="muted" data-testid="probe-detail">{pr.detail}</p> : null}
            </div>
          );
        })
      )}
      <p className="muted">
        Browsers often block this probe: the center must send CORS headers, and an http endpoint cannot be called from an
        https page (mixed content). "Probe blocked" therefore does not mean the center is down.
      </p>
    </section>
  );
}
