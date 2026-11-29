import { useCallback, useEffect, useMemo, useState } from "react";
import { evaluateCenterManagement } from "../lib/rules.js";
import { validateAddress, validateEndpointUrl, validatePublicKeyPem } from "../lib/validators.js";
import { ChainText, Notice, StatusBadge } from "../components/StatusBadge.jsx";
import { ClockPanel } from "../components/ClockPanel.jsx";
import { TxDialog } from "../components/TxDialog.jsx";

const lower = (s) => String(s || "").toLowerCase();

export function OwnerView({ api, account, queryOpts }) {
  const [papers, setPapers] = useState(null);
  const [error, setError] = useState(null);
  const [selected, setSelected] = useState(null);
  const [detail, setDetail] = useState(null);
  const [clock, setClock] = useState(null);
  const [tx, setTx] = useState(null);

  const refresh = useCallback(async () => {
    try {
      setError(null);
      const all = await api.listPapers(queryOpts);
      setPapers(all.filter((p) => lower(p.owner) === lower(account)));
      setClock(await api.clock());
    } catch (e) {
      setError(e.message || String(e));
    }
  }, [api, account, queryOpts]);

  const refreshDetail = useCallback(async () => {
    if (!selected) return;
    try {
      setDetail(await api.paperDetail(selected));
      setClock(await api.clock());
    } catch (e) {
      setError(e.message || String(e));
    }
  }, [api, selected]);

  useEffect(() => {
    refresh();
  }, [refresh]);
  useEffect(() => {
    refreshDetail();
  }, [refreshDetail]);

  return (
    <section aria-labelledby="owner-title">
      <h2 id="owner-title">Owner: papers and center selection</h2>
      <Notice tone="info" title="Papers are created only by the owner script, never by this dashboard">
        <p>
          This dashboard never creates papers and never handles the paper's plaintext, K, K1, K2 or shares. Register a
          paper from a terminal in the repository root:
        </p>
        <pre className="block">node scripts/owner.js --config owner.config.json --kubo</pre>
      </Notice>
      {error ? <Notice tone="error" title="Could not load data">{error}</Notice> : null}

      <div className="card">
        <h3>Your papers (read-only)</h3>
        {papers === null ? (
          <p className="muted">Loading…</p>
        ) : papers.length === 0 ? (
          <p className="muted">No paper registered by this account was found in the scanned block range.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">paperId</th>
                  <th scope="col">Release time T</th>
                  <th scope="col">Threshold</th>
                  <th scope="col">CID</th>
                  <th scope="col"></th>
                </tr>
              </thead>
              <tbody>
                {papers.map((p) => (
                  <tr key={p.paperId}>
                    <td><ChainText value={p.paperId} /></td>
                    <td>{p.releaseTime}</td>
                    <td>{p.threshold} of {p.custodians.length}</td>
                    <td><ChainText value={p.cid} /></td>
                    <td>
                      <button className="btn btn-secondary" type="button" onClick={() => setSelected(p.paperId)} aria-pressed={selected === p.paperId}>
                        {selected === p.paperId ? "Selected" : "Select"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {detail ? (
        <CenterSelection
          detail={detail}
          clock={clock}
          account={account}
          onRefresh={refreshDetail}
          onTx={setTx}
        />
      ) : null}

      {tx ? (
        <TxDialog
          tx={tx}
          api={api}
          heading={tx.heading}
          summary={tx.summary}
          onClose={() => setTx(null)}
          onDone={() => refreshDetail()}
        />
      ) : null}
    </section>
  );
}

function CenterSelection({ detail, clock, account, onRefresh, onTx }) {
  const { paper, centers, releaseTimeReachedView } = detail;
  const rule = useMemo(
    () => evaluateCenterManagement({ paper, account, chainTimestamp: clock ? clock.timestamp : null }),
    [paper, account, clock]
  );
  const [form, setForm] = useState({ center: "", publicKey: "", endpoint: "" });
  const [errors, setErrors] = useState({});

  function review() {
    const a = validateAddress(form.center);
    const k = validatePublicKeyPem(form.publicKey);
    const u = validateEndpointUrl(form.endpoint);
    const errs = { center: a.ok ? null : a.error, publicKey: k.ok ? null : k.error, endpoint: u.ok ? null : u.error };
    setErrors(errs);
    if (!a.ok || !k.ok || !u.ok) return;
    onTx({
      fn: "authorizeCenter",
      args: [paper.paperId, a.value, k.value, form.endpoint.trim()],
      display: [
        { label: "paperId", value: paper.paperId },
        { label: "center", value: a.value },
        { label: "publicKey", value: k.value },
        { label: "endpoint", value: form.endpoint.trim() },
      ],
      heading: "Authorize center",
      summary: `Authorize ${a.value} to receive shares for this paper.`,
    });
  }

  return (
    <div className="card">
      <h3>Center selection for the selected paper</h3>
      <ClockPanel chainClock={clock} releaseTime={paper.releaseTime} releaseTimeReachedView={releaseTimeReachedView} />
      <div className="btn-row">
        <button className="btn btn-secondary" type="button" onClick={onRefresh}>Refresh chain time and centers</button>
      </div>

      {!rule.enabled ? (
        <Notice tone="warning" title="Authorizing and revoking centers is disabled">
          <span data-testid="manage-disabled-reason">{rule.reason}</span>
        </Notice>
      ) : rule.warning ? (
        <Notice tone="warning" title="Close to the release time">{rule.warning}</Notice>
      ) : null}

      <h3>Authorized centers</h3>
      {centers.length === 0 ? (
        <p className="muted">No center is authorized for this paper.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Center</th>
                <th scope="col">Endpoint (from chain, shown as text)</th>
                <th scope="col">Public key</th>
                <th scope="col"></th>
              </tr>
            </thead>
            <tbody>
              {centers.map((c) => (
                <tr key={c.address}>
                  <td><ChainText value={c.address} /><br /><StatusBadge tone="success" label="Authorized" /></td>
                  <td><ChainText value={c.endpoint} /></td>
                  <td>
                    <details>
                      <summary>Show PEM</summary>
                      <pre className="block">{c.publicKey}</pre>
                    </details>
                  </td>
                  <td>
                    <button
                      className="btn btn-secondary"
                      type="button"
                      disabled={!rule.enabled}
                      onClick={() =>
                        onTx({
                          fn: "revokeCenter",
                          args: [paper.paperId, c.address],
                          display: [
                            { label: "paperId", value: paper.paperId },
                            { label: "center", value: c.address },
                          ],
                          heading: "Revoke center",
                          summary: `Revoke ${c.address} for this paper. It will receive no shares at T.`,
                        })
                      }
                    >
                      Revoke…
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <h3>Authorize a center</h3>
      <p className="muted">
        The center account must already hold CENTER_ROLE (granted in the Admin view). Storing the full public-key PEM on-chain
        dominates the gas of authorizeCenter; measured costs are in the project's evaluation (06_EXPERIMENTS, Table 7) and a
        a compact encoding is left as future work. The confirmation dialog shows this chain's own gas estimate.
      </p>
      <fieldset disabled={!rule.enabled} className="plain-fieldset">
        <label>
          Center address
          <input type="text" value={form.center} onChange={(e) => setForm({ ...form, center: e.target.value })} />
          {errors.center ? <span className="field-error" role="alert">✕ {errors.center}</span> : null}
        </label>
        <label>
          Center public key (PEM, PUBLIC KEY block)
          <textarea value={form.publicKey} onChange={(e) => setForm({ ...form, publicKey: e.target.value })} />
          {errors.publicKey ? <span className="field-error" role="alert">✕ {errors.publicKey}</span> : null}
        </label>
        <label>
          Endpoint URL (https, or http://localhost)
          <input type="text" value={form.endpoint} onChange={(e) => setForm({ ...form, endpoint: e.target.value })} />
          {errors.endpoint ? <span className="field-error" role="alert">✕ {errors.endpoint}</span> : null}
        </label>
        <div className="btn-row">
          <button className="btn btn-primary" type="button" onClick={review} disabled={!rule.enabled}>
            Review authorizeCenter…
          </button>
        </div>
      </fieldset>
    </div>
  );
}
