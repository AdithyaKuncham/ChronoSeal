import { useCallback, useEffect, useMemo, useState } from "react";
import { BrowserProvider, isAddress } from "ethers";
import { createApi, makeContract, LOCAL_CHAIN_ID, DEFAULT_PAGE_SIZE } from "./lib/chain.js";
import { rolesToTabs } from "./lib/roles.js";
import { Notice, StatusBadge } from "./components/StatusBadge.jsx";
import { OwnerView } from "./views/OwnerView.jsx";
import { AdminView } from "./views/AdminView.jsx";
import { CustodianView } from "./views/CustodianView.jsx";
import { CenterView } from "./views/CenterView.jsx";
import { AuditorView } from "./views/AuditorView.jsx";

/* Only these two non-secret settings are ever stored in the browser. */
export const STORAGE_KEYS = { contract: "chronoseal.dashboard.contractAddress", startBlock: "chronoseal.dashboard.startBlock" };

function readSetting(key, fallback) {
  try {
    return window.localStorage.getItem(key) ?? fallback;
  } catch {
    return fallback;
  }
}
function writeSetting(key, value) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    /* storage unavailable: settings simply are not remembered */
  }
}

/** Default wallet services: injected provider (MetaMask) only. */
export const injectedServices = {
  hasWallet: () => typeof window !== "undefined" && Boolean(window.ethereum),
  async connect() {
    if (!window.ethereum) throw new Error("No injected wallet (such as MetaMask) was found in this browser.");
    const provider = new BrowserProvider(window.ethereum);
    await provider.send("eth_requestAccounts", []);
    const signer = await provider.getSigner();
    const account = await signer.getAddress();
    const chainId = Number((await provider.getNetwork()).chainId);
    return { provider, signer, account, chainId };
  },
  createApi({ address, signer, provider }) {
    return createApi({ contract: makeContract(address, signer), provider });
  },
  subscribe(onChange) {
    if (!window.ethereum || !window.ethereum.on) return () => {};
    window.ethereum.on("accountsChanged", onChange);
    window.ethereum.on("chainChanged", onChange);
    return () => {
      window.ethereum.removeListener?.("accountsChanged", onChange);
      window.ethereum.removeListener?.("chainChanged", onChange);
    };
  },
};

const VIEWS = { owner: OwnerView, admin: AdminView, custodian: CustodianView, center: CenterView, auditor: AuditorView };

export default function App({ services = injectedServices, fetchImpl, download }) {
  const [contractAddress, setContractAddress] = useState(() => readSetting(STORAGE_KEYS.contract, ""));
  const [startBlock, setStartBlock] = useState(() => readSetting(STORAGE_KEYS.startBlock, "0"));
  const [unsafe, setUnsafe] = useState(false);
  const [wallet, setWallet] = useState(null);
  const [roles, setRoles] = useState(null);
  const [active, setActive] = useState(null);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  const addressOk = isAddress(contractAddress.trim());
  const chainOk = wallet ? wallet.chainId === LOCAL_CHAIN_ID || unsafe : false;
  const queryOpts = useMemo(
    () => ({ fromBlock: Math.max(0, Number.parseInt(startBlock, 10) || 0), pageSize: DEFAULT_PAGE_SIZE }),
    [startBlock]
  );
  const api = useMemo(
    () => (wallet && chainOk && addressOk ? services.createApi({ address: contractAddress.trim(), signer: wallet.signer, provider: wallet.provider }) : null),
    [wallet, chainOk, addressOk, contractAddress, services]
  );

  const reset = useCallback(() => {
    setWallet(null);
    setRoles(null);
    setActive(null);
  }, []);

  useEffect(() => (services.subscribe ? services.subscribe(reset) : undefined), [services, reset]);

  useEffect(() => {
    let alive = true;
    if (!api || !wallet) return undefined;
    api
      .detectRoles(wallet.account)
      .then((r) => {
        if (!alive) return;
        setRoles(r);
        const tabs = rolesToTabs(r);
        setActive(tabs.length ? tabs[0].key : null);
      })
      .catch((e) => alive && setError(`Role detection failed: ${e.message || e}`));
    return () => {
      alive = false;
    };
  }, [api, wallet]);

  async function connect() {
    setError(null);
    setBusy(true);
    try {
      writeSetting(STORAGE_KEYS.contract, contractAddress.trim());
      writeSetting(STORAGE_KEYS.startBlock, String(queryOpts.fromBlock));
      reset();
      setWallet(await services.connect());
    } catch (e) {
      setError(e.message || String(e));
    } finally {
      setBusy(false);
    }
  }

  const tabs = roles ? rolesToTabs(roles) : [];
  const View = active ? VIEWS[active] : null;

  return (
    <div className="app">
      <header className="app-header">
        <div>
          <h1>ChronoSeal dashboard</h1>
          <p className="subtitle">Read-mostly view of papers, centers and audit events. A usability prototype, not part of the evaluated system.</p>
        </div>
        {wallet ? (
          <dl className="kv" aria-label="Connection">
            <dt>Account</dt>
            <dd className="mono" data-testid="account">{wallet.account}</dd>
            <dt>Chain id</dt>
            <dd data-testid="chain-id">{wallet.chainId}</dd>
            <dt>Contract</dt>
            <dd className="mono" data-testid="contract-address">{contractAddress.trim()}</dd>
          </dl>
        ) : null}
      </header>

      <div className="card">
        <div className="grid">
          <label>
            ChronoSeal contract address
            <input type="text" value={contractAddress} onChange={(e) => setContractAddress(e.target.value)} />
            {contractAddress && !addressOk ? <span className="field-error" role="alert">✕ Not a valid address.</span> : null}
          </label>
          <label>
            Scan events from block
            <input type="number" min="0" value={startBlock} onChange={(e) => setStartBlock(e.target.value)} />
          </label>
        </div>
        <label className="inline">
          <input type="checkbox" checked={unsafe} onChange={(e) => setUnsafe(e.target.checked)} />
          <span>
            <strong>Unsafe network:</strong> allow chains other than the local Hardhat chain ({LOCAL_CHAIN_ID}). Leave off unless you
            know why you need it.
          </span>
        </label>
        <div className="btn-row">
          <button className="btn btn-primary" type="button" onClick={connect} disabled={busy || !addressOk}>
            {wallet ? "Reconnect wallet" : "Connect wallet"}
          </button>
          {services.hasWallet && !services.hasWallet() ? <StatusBadge tone="warning" label="No injected wallet detected" /> : null}
        </div>
      </div>

      {error ? <Notice tone="error" title="Something went wrong">{error}</Notice> : null}

      {wallet && !chainOk ? (
        <Notice tone="error" title="Wrong network: refused">
          <span data-testid="wrong-chain">
            The wallet is on chain id {wallet.chainId}. This dashboard only talks to the local Hardhat chain ({LOCAL_CHAIN_ID}).
            Switch the wallet to the local chain, or turn on the unsafe network switch if you really mean it.
          </span>
        </Notice>
      ) : null}

      {wallet && chainOk && unsafe && wallet.chainId !== LOCAL_CHAIN_ID ? (
        <Notice tone="warning" title="Unsafe network switch is on">
          You are connected to chain id {wallet.chainId}, which is not the local Hardhat chain.
        </Notice>
      ) : null}

      {api && roles && tabs.length === 0 ? (
        <Notice tone="info" title="No ChronoSeal role">
          This account holds none of DEFAULT_ADMIN_ROLE, OWNER_ROLE, CUSTODIAN_ROLE, CENTER_ROLE or AUDITOR_ROLE, so there is
          nothing to show.
        </Notice>
      ) : null}

      {api && tabs.length ? (
        <>
          <div className="tabs" role="tablist" aria-label="Role views">
            {tabs.map((t) => (
              <button key={t.key} role="tab" className="tab" aria-selected={active === t.key} onClick={() => setActive(t.key)} type="button">
                {t.label}
              </button>
            ))}
          </div>
          {View ? (
            <div role="tabpanel">
              <View api={api} account={wallet.account} queryOpts={queryOpts} fetchImpl={fetchImpl} download={download} />
            </div>
          ) : null}
        </>
      ) : null}
    </div>
  );
}
