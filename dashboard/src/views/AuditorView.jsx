import { useCallback, useEffect, useMemo, useState } from "react";
import { filterTimeline } from "../lib/timeline.js";
import { timelineToCsv } from "../lib/csv.js";
import { ChainText, Notice } from "../components/StatusBadge.jsx";

export function AuditorView({ api, queryOpts, download = defaultDownload }) {
  const [tl, setTl] = useState(null);
  const [error, setError] = useState(null);
  const [paperId, setPaperId] = useState("");
  const [actor, setActor] = useState("");

  const refresh = useCallback(async () => {
    try {
      setError(null);
      setTl(await api.timeline(queryOpts));
    } catch (e) {
      setError(e.message || String(e));
    }
  }, [api, queryOpts]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const rows = useMemo(() => (tl ? filterTimeline(tl.entries, { paperId, actor }) : []), [tl, paperId, actor]);

  return (
    <section aria-labelledby="auditor-title">
      <h2 id="auditor-title">Auditor: event timeline</h2>
      <Notice tone="warning" title="How to read this timeline">
        Delivery records are self-reports by custodians; the contract cannot check that a share actually reached the center
       . A transaction that reverted leaves no event, so failed attempts do not appear here.
      </Notice>
      {error ? <Notice tone="error" title="Could not load events">{error}</Notice> : null}
      <div className="card">
        <div className="grid">
          <label>
            Filter by paperId
            <input type="text" value={paperId} onChange={(e) => setPaperId(e.target.value)} />
          </label>
          <label>
            Filter by actor or subject address
            <input type="text" value={actor} onChange={(e) => setActor(e.target.value)} />
          </label>
        </div>
        <div className="btn-row">
          <button className="btn btn-secondary" type="button" onClick={refresh}>Refresh</button>
          <button className="btn btn-primary" type="button" disabled={!rows.length} onClick={() => download(timelineToCsv(rows))}>
            Export {rows.length} events as CSV
          </button>
        </div>
        {tl ? (
          <p className="muted" data-testid="paging-info">
            Scanned blocks {tl.fromBlock} to {tl.toBlock} in {tl.pages} paged queries of up to {tl.pageSize} blocks.
          </p>
        ) : null}
      </div>
      <div className="table-wrap card">
        <table>
          <thead>
            <tr>
              <th scope="col">Block</th>
              <th scope="col">Event</th>
              <th scope="col">paperId</th>
              <th scope="col">Actor</th>
              <th scope="col">Subject</th>
              <th scope="col">Summary</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={`${e.txHash}:${e.logIndex}`}>
                <td>{e.blockNumber}</td>
                <td>{e.kind}</td>
                <td><ChainText value={e.paperId || ""} /></td>
                <td><ChainText value={e.actor || ""} /></td>
                <td><ChainText value={e.subject || ""} /></td>
                <td>{e.summary}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function defaultDownload(csv) {
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "chronoseal-events.csv";
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
