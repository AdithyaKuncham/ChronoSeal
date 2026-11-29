import { useState } from "react";
import { ROLES } from "../lib/roles.js";
import { validateAddress } from "../lib/validators.js";
import { Notice } from "../components/StatusBadge.jsx";
import { TxDialog } from "../components/TxDialog.jsx";

export function AdminView({ api }) {
  const [roleName, setRoleName] = useState("CENTER_ROLE");
  const [address, setAddress] = useState("");
  const [action, setAction] = useState("grantRole");
  const [error, setError] = useState(null);
  const [tx, setTx] = useState(null);

  function review() {
    const v = validateAddress(address);
    if (!v.ok) {
      setError(v.error);
      return;
    }
    setError(null);
    const role = ROLES.find((r) => r.name === roleName);
    const verb = action === "grantRole" ? "Grant" : "Revoke";
    setTx({
      fn: action,
      args: [role.id, v.value],
      display: [
        { label: "role", value: `${role.name} (${role.id})` },
        { label: "account", value: v.value },
      ],
      heading: `${verb} ${role.name}`,
      summary: `${verb} ${role.name} ${action === "grantRole" ? "to" : "from"} ${v.value}.`,
    });
  }

  return (
    <section aria-labelledby="admin-title">
      <h2 id="admin-title">Admin: roles and onboarding</h2>
      <Notice tone="info" title="Onboarding a center">
        Grant CENTER_ROLE to the center's account here. The paper owner then authorizes that center for a specific paper
        in the Owner view. Granting OWNER_ROLE lets an account register papers with the owner script.
      </Notice>
      <div className="card">
        <label>
          Role
          <select value={roleName} onChange={(e) => setRoleName(e.target.value)}>
            {ROLES.map((r) => (
              <option key={r.name} value={r.name}>
                {r.name}
              </option>
            ))}
          </select>
        </label>
        <label>
          Account address (checksum checked)
          <input type="text" value={address} onChange={(e) => setAddress(e.target.value)} />
          {error ? <span className="field-error" role="alert">✕ {error}</span> : null}
        </label>
        <fieldset className="plain-fieldset">
          <legend className="muted">Action</legend>
          <label className="inline">
            <input type="radio" name="admin-action" checked={action === "grantRole"} onChange={() => setAction("grantRole")} />
            Grant
          </label>
          <label className="inline">
            <input type="radio" name="admin-action" checked={action === "revokeRole"} onChange={() => setAction("revokeRole")} />
            Revoke
          </label>
        </fieldset>
        <div className="btn-row">
          <button className="btn btn-primary" type="button" onClick={review}>
            Review {action}…
          </button>
        </div>
      </div>
      {tx ? <TxDialog tx={tx} api={api} heading={tx.heading} summary={tx.summary} onClose={() => setTx(null)} /> : null}
    </section>
  );
}
