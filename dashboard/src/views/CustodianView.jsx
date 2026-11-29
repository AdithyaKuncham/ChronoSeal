import { useCallback, useEffect, useState } from "react";
import { deliveriesForCustodian, papersForCustodian } from "../lib/chain.js";
import { formatDuration, releaseStatus } from "../lib/rules.js";
import { ChainText, Notice, StatusBadge } from "../components/StatusBadge.jsx";

export function CustodianView({ api, account, queryOpts }) {
  const [papers, setPapers] = useState(null);
  const [deliveries, setDeliveries] = useState([]);
  const [clock, setClock] = useState(null);
  const [error, setError] = useState(null);

  const refresh = useCallback(async () => {
    try {
      setError(null);
      const all = await api.listPapers(queryOpts);
      setPapers(papersForCustodian(all, account));
      const tl = await api.timeline(queryOpts);
      setDeliveries(deliveriesForCustodian(tl.entries, account));
      setClock(await api.clock());
    } catch (e) {
      setError(e.message || String(e));
    }
  }, [api, account, queryOpts]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  return (
    <section aria-labelledby="custodian-title">
      <h2 id="custodian-title">Custodian: papers and delivery records</h2>
      <Notice tone="info" title="Local push state is not visible here">
        The custodian service's local delivery state (retries, pending pushes) lives on the custodian machine and is not
        visible to this dashboard. Only on-chain delivery records, which the custodian reports itself, are shown.
      </Notice>
      {error ? <Notice tone="error" title="Could not load data">{error}</Notice> : null}
      <div className="btn-row">
        <button className="btn btn-secondary" type="button" onClick={refresh}>Refresh</button>
      </div>
      <div className="card">
        <h3>Papers you are listed on</h3>
        <p className="muted" data-testid="custodian-chain-time">
          Countdowns use the latest block timestamp: {clock ? clock.timestamp : "unknown"}.
        </p>
        {papers === null ? (
          <p className="muted">Loading…</p>
        ) : papers.length === 0 ? (
          <p className="muted">This account is not a custodian on any paper in the scanned range.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">paperId</th>
                  <th scope="col">Release time T</th>
                  <th scope="col">Chain-time status</th>
                </tr>
              </thead>
              <tbody>
                {papers.map((p) => {
                  const s = releaseStatus(p.releaseTime, clock ? clock.timestamp : null);
                  return (
                    <tr key={p.paperId}>
                      <td><ChainText value={p.paperId} /></td>
                      <td>{p.releaseTime}</td>
                      <td>
                        {s.reached === null ? (
                          <StatusBadge tone="neutral" label="Unknown" />
                        ) : s.reached ? (
                          <StatusBadge tone="success" label="Released: push allowed" />
                        ) : (
                          <StatusBadge tone="info" label={`Sealed: ${formatDuration(s.secondsLeft)} to T`} />
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <div className="card">
        <h3>Your on-chain delivery records</h3>
        {deliveries.length === 0 ? (
          <p className="muted">No ShareDeliveryRecorded event from this account.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Block</th>
                  <th scope="col">paperId</th>
                  <th scope="col">Center</th>
                  <th scope="col">Recorded outcome</th>
                </tr>
              </thead>
              <tbody>
                {deliveries.map((d) => (
                  <tr key={`${d.txHash}:${d.logIndex}`}>
                    <td>{d.blockNumber}</td>
                    <td><ChainText value={d.paperId} /></td>
                    <td><ChainText value={d.subject} /></td>
                    <td>
                      {d.details.success ? <StatusBadge tone="success" label="Delivered (self-reported)" /> : <StatusBadge tone="error" label="Failed (self-reported)" />}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
