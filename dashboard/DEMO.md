# ChronoSeal dashboard: local demo

The dashboard is a read-mostly usability prototype. It is **not** part of the evaluated contribution and no
performance or security result is claimed for it. Everything below runs on a local Hardhat chain (chain id 31337)
with Hardhat's well-known **test** accounts only. Never use these accounts or this setup with real funds.

> **Status of this walkthrough**: the commands were assembled from the repository's scripts and the dashboard's
> tested data layer. The data layer was exercised against a real local node by `test/integration/chain.integration.test.js`
> (grant role, authorize, revoke, timeline, chain-time rule). The agent could not run this walkthrough (no browser with
> the extension was available to it). The author performed it by hand: manual walkthrough of dashboard/DEMO.md through
> MetaMask on the local Hardhat chain (31337), performed by the author on 2026-11-08, browser Brave 1.99.55 (Official
> Build, 64-bit), MetaMask 13.55.0 [MANUAL RUN]. The steps run and the items NOT RUN (T-1 send attempt, opt-in /health
> probe, "unsafe network" switch turned on) are listed in the project's private test documentation. That was a single
> manual pass; automated browser-level tests are NOT RUN.

All commands are for Windows PowerShell and are run from the repository root unless a step says otherwise.

## 1. Start the standalone node (terminal 1)

```powershell
npx hardhat node --hostname 127.0.0.1 --port 8545
```

The node prints 20 test accounts with their private keys. They are test-only keys; you will import a few of them into
MetaMask in step 6.

Optional, in another terminal: also mine a block every 5 s so chain time advances without transactions
(automine stays on):

```powershell
curl.exe -s -X POST http://127.0.0.1:8545 -H "Content-Type: application/json" -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"evm_setIntervalMining\",\"params\":[5000]}'
```

## 2. Create test keys for two custodians and one center (terminal 2)

```powershell
New-Item -ItemType Directory -Force cache\demo-run\keys | Out-Null
foreach ($n in "custodian_0","custodian_1","center_0") { node -e "const c=require('crypto');const k=c.generateKeyPairSync('rsa',{modulusLength:2048,publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}});require('fs').writeFileSync('cache/demo-run/keys/$n`_pub.pem',k.publicKey);require('fs').writeFileSync('cache/demo-run/keys/$n`_priv.pem',k.privateKey)" }
```

`cache/demo-run/` holds test keys only and is git-ignored (the root `.gitignore` ignores `cache/`); delete it after the demo.

## 3. Deploy and grant roles with scripts/setup_roles.js

Hardhat test account addresses (public, printed by step 1): `#0` deployer/owner, `#1` and `#2` custodians,
`#7` center, `#8` auditor. Create `cache/demo-run/setup.config.json` with those addresses:

```json
{
  "contractAddress": null,
  "deployIfMissing": true,
  "roles": {
    "owners": ["<address of account #0>"],
    "custodians": ["<address of account #1>", "<address of account #2>"],
    "centers": ["<address of account #7>"],
    "auditors": ["<address of account #8>"]
  }
}
```

```powershell
$env:HARDHAT_NETWORK = "localhost"; node scripts/setup_roles.js --config cache/demo-run/setup.config.json
```

Copy the printed `Contract:` address.

## 4. Register a paper with the owner flow (scripts/owner.js)

Create a test paper and `cache/demo-run/owner.config.json` (`releaseTime: "+600"` = 10 minutes of chain time from now):

```powershell
"Demo question paper (test content only)" | Out-File -Encoding utf8 cache\demo-run\paper.txt
```

```json
{
  "paperPath": "cache/demo-run/paper.txt",
  "paperIdString": "DEMO-PAPER-1",
  "releaseTime": "+600",
  "minLeadSeconds": 10,
  "maxPaperSizeBytes": 10485760,
  "threshold": 2,
  "contractAddress": "<contract address from step 3>",
  "outDir": "cache/demo-run/out",
  "custodians": [
    { "address": "<address of account #1>", "publicKeyPemPath": "cache/demo-run/keys/custodian_0_pub.pem" },
    { "address": "<address of account #2>", "publicKeyPemPath": "cache/demo-run/keys/custodian_1_pub.pem" }
  ],
  "centers": [
    { "address": "<address of account #7>", "publicKeyPemPath": "cache/demo-run/keys/center_0_pub.pem", "endpoint": "http://localhost:18080/receive-share" }
  ]
}
```

```powershell
$env:HARDHAT_NETWORK = "localhost"; node scripts/owner.js --config cache/demo-run/owner.config.json --mock
```

`--mock` keeps the ciphertext in the local mock IPFS store; use `--kubo` instead if a Kubo daemon is running.
The paper is registered by account #0, which therefore is the paper's owner.

## 5. Start the dashboard (terminal 3)

```powershell
cd dashboard
npm install
npm run dev
```

Open the printed local URL (default `http://localhost:5173`). The production build (`npm run build`, then
`npm run preview`) carries the Content-Security-Policy; the dev server does not.

## 6. MetaMask

1. Add a network: RPC URL `http://127.0.0.1:8545`, chain id `31337`, currency symbol `ETH`.
2. Import test accounts #0, #7 and #8 using the private keys printed by `npx hardhat node` (test-only).
3. In the dashboard, paste the contract address from step 3, leave "Scan events from block" at 0, keep
   "Unsafe network" off, and click **Connect wallet**.

## 7. Walkthrough

1. **Account #0** (tabs Admin and Owner):
   - Owner tab: the paper from step 4 is listed. Select it: chain time, the browser clock (reference only) and T are
     shown, with the authorized center from step 4.
   - Admin tab: onboard another center by granting `CENTER_ROLE` to account #9's address. The confirmation dialog names
     the role and the checksummed address; confirm in the dialog, then in MetaMask.
   - Owner tab: authorize account #9 for the paper. Paste a public key (for example the content of
     `cache/demo-run/keys/center_0_pub.pem`) and the endpoint `http://localhost:18081/receive-share`. Review the function,
     arguments and gas estimate, tick the confirmation box, send, and check the receipt. Revoke works the same way.
2. **Account #7** (Exam center tab): the paper appears with its release status by chain time. "Probe /health" only
   works if a center service is running on that endpoint and you tick "Allow localhost probe"; a blocked probe (CORS)
   is reported as blocked, not as down.
3. **Wait for T**: wait 10 minutes, or fast-forward chain time:

   ```powershell
   curl.exe -s -X POST http://127.0.0.1:8545 -H "Content-Type: application/json" -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"evm_increaseTime\",\"params\":[700]}'
   curl.exe -s -X POST http://127.0.0.1:8545 -H "Content-Type: application/json" -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"evm_mine\",\"params\":[]}'
   ```

   Back as account #0, the Owner tab now disables authorize and revoke and explains that T was reached on chain.
4. **Account #8** (Auditor tab): the timeline shows the role grants, `PaperRegistered`, `CenterAuthorized` and
   `CenterRevoked`; filter by paperId or address and export CSV. If custodian services (`scripts/custodian.js`) ran
   after T, their self-reported `ShareDeliveryRecorded` records appear too.

## 8. Re-verify the tests

```powershell
cd dashboard
npx vitest run
node test/faults/run_faults.mjs
npm run build
```

`npx vitest run` includes the real-node integration test, which starts its own node on 127.0.0.1:8545, so stop the
node from step 1 first.
