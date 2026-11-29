import { useEffect, useState } from "react";
import { Notice, StatusBadge } from "./StatusBadge.jsx";

/**
 * Single confirmation path for every transaction. Shows the exact function, arguments and gas estimate,
 * requires an explicit confirmation, then shows the receipt or the revert reason. Never sends on its own.
 * Props: tx = { fn, args: [...raw], display: [{ label, value }] }, api with prepare/send, onClose, heading, summary
 */
export function TxDialog({ tx, api, onClose, onDone, heading, summary }) {
  const [estimate, setEstimate] = useState({ loading: true });
  const [confirmed, setConfirmed] = useState(false);
  const [sending, setSending] = useState(false);
  const [result, setResult] = useState(null);

  useEffect(() => {
    let alive = true;
    api.prepare(tx.fn, tx.args).then((r) => alive && setEstimate({ loading: false, ...r }));
    return () => {
      alive = false;
    };
  }, [api, tx]);

  async function send() {
    setSending(true);
    const r = await api.send(tx.fn, tx.args);
    setSending(false);
    setResult(r);
    if (r.ok && onDone) onDone(r);
  }

  const canSend = confirmed && !estimate.loading && !estimate.estimateError && !sending && !result;

  return (
    <div className="dialog-backdrop">
      <div className="dialog" role="dialog" aria-modal="true" aria-labelledby="tx-dialog-title">
        <h2 id="tx-dialog-title">{heading || "Confirm transaction"}</h2>
        {summary ? <p data-testid="tx-summary">{summary}</p> : null}
        <dl className="kv">
          <dt>Function</dt>
          <dd>
            <code data-testid="tx-fn">{tx.fn}</code>
          </dd>
          {tx.display.map((d) => (
            <FragmentRow key={d.label} label={d.label} value={d.value} />
          ))}
          <dt>Gas estimate</dt>
          <dd data-testid="tx-gas">
            {estimate.loading
              ? "estimating…"
              : estimate.estimateError
                ? "not available"
                : `${estimate.gasEstimate.toString()} gas (eth_estimateGas on this chain)`}
          </dd>
        </dl>
        {estimate.estimateError ? (
          <Notice tone="error" title="This call would revert">
            {estimate.estimateError}
          </Notice>
        ) : null}
        {!result ? (
          <>
            <label className="inline">
              <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
              I have checked the function and every argument above.
            </label>
            <div className="btn-row">
              <button className="btn btn-primary" type="button" disabled={!canSend} onClick={send}>
                {sending ? "Waiting for wallet and receipt…" : "Send transaction"}
              </button>
              <button className="btn btn-secondary" type="button" onClick={onClose} disabled={sending}>
                Cancel
              </button>
            </div>
          </>
        ) : result.ok ? (
          <>
            <StatusBadge tone="success" label="Confirmed" />
            <dl className="kv" data-testid="tx-receipt">
              <dt>Transaction</dt>
              <dd className="mono">{result.receipt.hash}</dd>
              <dt>Block</dt>
              <dd>{result.receipt.blockNumber}</dd>
              <dt>Gas used</dt>
              <dd>{result.receipt.gasUsed.toString()}</dd>
            </dl>
            <div className="btn-row">
              <button className="btn btn-secondary" type="button" onClick={onClose}>
                Close
              </button>
            </div>
          </>
        ) : (
          <>
            <Notice tone="error" title="Transaction failed">
              <span data-testid="tx-error">{result.error}</span>
            </Notice>
            <div className="btn-row">
              <button className="btn btn-secondary" type="button" onClick={onClose}>
                Close
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function FragmentRow({ label, value }) {
  return (
    <>
      <dt>{label}</dt>
      <dd className="mono">{String(value)}</dd>
    </>
  );
}
