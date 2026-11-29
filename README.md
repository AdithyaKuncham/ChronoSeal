# ChronoSeal

**A blockchain-based framework for time-controlled question paper distribution.**

ChronoSeal keeps an exam paper locked until a release time `T` chosen by the exam authority. Nobody, not even an exam center that already holds part of the key, can open the paper early. This repository is the research prototype behind the conference paper of the same name.

> **Public release.** This repository is the public version of ChronoSeal. It contains the contract, the libraries, the scripts, the dashboard, the evaluation harness and a subset of the test suite (247 tests). The results reported in the paper, including its test count (266 tests), come from the full internal implementation, so the counts here are lower.

> This is a research prototype. It runs on a local Hardhat chain and, for gas measurements, on the Sepolia testnet with throwaway wallets. Do not use it with real funds or real exam papers.

---

## What problem it solves

A question paper has to stay secret for only a short time, but a leak is very costly. Sending the paper as an encrypted file removes the courier, but then the decryption key becomes the weak point: whoever gets it early can leak the paper.

The obvious fix, a smart contract that releases the key at time `T`, does not work on its own. Everything stored in a contract is publicly readable, so a check like `require(block.timestamp >= T)` only decides who may call a function. A key stored in the contract can be read straight from its storage.

**ChronoSeal's claim:** a question paper cannot be decrypted before the owner-set release time `T`, even if part of the key is already known, as long as fewer than `k` of the `n` custodians collude.

It is not a new cryptosystem. It combines known building blocks (AES-GCM, Shamir secret sharing, RSA-OAEP and a blockchain clock) in a way that fits exam-paper distribution.

---

## How it works, in plain words

1. The owner encrypts the paper with a random key `K` (AES-256-GCM). The encrypted paper `C` goes to IPFS.
2. The owner splits the key into two halves: a random `K1`, and `K2 = K XOR K1`.
   - `K1` goes to each exam center in advance. On its own it reveals nothing about `K`.
   - `K2` is split into `n` pieces with Shamir secret sharing, and each piece goes to a different custodian service. Any `k` pieces rebuild `K2`, and fewer than `k` reveal nothing.
3. A smart contract records the paper's IPFS content ID, the SHA-256 fingerprint `H` of the encrypted paper, the release time `T`, the roles and the authorized centers. **It stores no keys, no shares and no plaintext.**
4. Each custodian watches the timestamp of the latest block (not its own clock). When that timestamp reaches `T`, the custodian encrypts its piece to each center's public key, signs it and pushes it to the center.
5. The exam center checks the sender, the time and the signature. Once it has `k` pieces it rebuilds `K2`, computes `K = K1 XOR K2`, downloads `C`, checks that `SHA-256(C) = H`, and only then decrypts the paper.

Every outcome is a blockchain event, so the whole release can be audited afterwards.

---

## Architecture

```mermaid
flowchart LR
    Owner["Owner<br/>(exam authority)<br/>encrypts, splits key,<br/>registers paper"]
    IPFS[("IPFS<br/>encrypted paper C")]
    Contract["Smart contract<br/>CID, hash H, time T, k<br/>roles, centers, audit events<br/>holds NO secrets"]
    Cust["Custodians (n up to 20)<br/>one Shamir share of K2 each<br/>watch block time, push at T"]
    Center["Exam center<br/>holds K1<br/>checks, rebuilds key, decrypts"]

    Owner -- "1. upload C" --> IPFS
    Owner -- "2. register paper, authorize centers" --> Contract
    Owner -- "3. encrypted shares of K2" --> Cust
    Owner -. "4. K1, out of band" .-> Center
    Cust -- "poll block time, record delivery" --> Contract
    Cust -- "5. at T: re-encrypted, signed share" --> Center
    Center -- "read H, T" --> Contract
    Center -- "fetch C, check SHA-256(C) = H" --> IPFS
```

### The parties

| Party | What it is | What it holds |
| --- | --- | --- |
| Owner | The exam authority that sets the paper | The plaintext paper and the key, before they are split |
| Custodians | Independent services (up to 20) | One encrypted Shamir share of `K2` each |
| Exam centers | The places that need the paper | `K1`, plus the shares that arrive at `T` |
| Auditor | A read-only observer | Access to the contract's events |
| Smart contract | The clock and notice board | Identifier, CID, hash `H`, time `T`, threshold `k`, custodian list, authorized centers, delivery records |

### What the contract enforces

- There is no function to change `T` after a paper is registered.
- Centers can be added or revoked only before `T`.
- Delivery records can be written only at or after `T`, only by a listed custodian, and only once per custodian and center.
- Four roles are enforced with OpenZeppelin AccessControl: owner, custodian, center, auditor.

### The encrypted container

`[version byte][12-byte IV][ciphertext][16-byte GCM tag]`, which adds 29 bytes. The paper identifier is bound in as additional authenticated data, so a container cannot be reused for a different paper.

---

## Features

1. Two-factor time-locked decryption (`K = K1 XOR K2`)
2. Owner-defined release time `T`, fixed in the contract
3. AES-256-GCM encryption of the paper (any file type, for example text or PDF)
4. IPFS storage of the encrypted paper
5. No secrets on the blockchain
6. `k`-of-`n` Shamir custodians (`2 <= k <= n <= 20`)
7. Time-gated push release, judged by the latest block timestamp
8. Shares encrypted to the center's RSA public key and signed (EIP-191)
9. Integrity check of the ciphertext against the on-chain hash before decrypting
10. On-chain audit log of every outcome
11. Role-based access control
12. Per-paper authorized centers (public key and endpoint stored on-chain)

Also included: bounded retries at a fixed interval (every 10 s for up to 600 s by default), SSRF defenses on custodian outbound requests, a fixed request-check order at the center (HTTP 425 before `T`, 403 for an unlisted sender), and a bounded search over share subsets (at most 200) to tolerate a corrupt share.

Out of scope (future work): release window, multisig, staking and slashing, drand/tlock, commit-reveal CID, watermarking, bulk release, Layer 2, zero-knowledge proofs.

---

## Technologies and what each one is used for

| Technology | Used for |
| --- | --- |
| Solidity 0.8.28 | The `ChronoSeal` smart contract (`contracts/ChronoSeal.sol`) |
| OpenZeppelin Contracts 5.x (AccessControl) | The four roles and permission checks in the contract |
| Hardhat 2.x | Compiling, testing and deploying the contract; the local test chain (chain id 31337); the optional Sepolia network configuration |
| Ethereum Sepolia testnet | Gas measurements on a public chain (chain id 11155111), reached through an RPC provider |
| Node.js 22 | The owner script, the custodian daemons and the center service |
| ethers v6 | Talking to the contract from Node.js and signing transactions |
| Node `crypto` module | AES-256-GCM, SHA-256 and RSA-OAEP |
| `secrets.js-grempe` | Shamir secret sharing of `K2` |
| IPFS (Kubo, `kubo-rpc-client`) | Storing and fetching the encrypted paper. A disk-backed mock store is used in tests and demos (`--mock`) |
| Express 5 | The HTTP service of each exam center that receives shares |
| Mocha, Chai, c8 | Unit, integration and end-to-end tests, and code coverage |
| React and Vite (`dashboard/`) | A read-mostly dashboard with owner, admin, custodian, center and auditor views (a usability prototype) |
| MetaMask | Signing transactions from the dashboard |

---

## Project structure

```text
contracts/
  ChronoSeal.sol          The smart contract (no secrets, roles, time rules, audit events)
lib/
  owner/flow.js           Owner flow: encrypt, split key, upload, register, authorize
  crypto/                 AES-GCM container, K1/K2 key split, Shamir sharing, RSA-OAEP
  custodian/              Custodian daemon: poll chain time, push shares, SSRF guard, state
  center/                 Center service: receive shares, check, reconstruct, decrypt
  ipfs/                   IPFS adapters: Kubo client and disk-backed mock
scripts/
  owner.js                Command-line entry for the owner flow
  custodian.js            Custodian daemon
  center.js               Center service, and the --reconstruct command
  setup_roles.js          Deploy the contract and grant roles
  eval/                   Evaluation harness and experiments (gas, crypto, IPFS, reconstruction,
                          end-to-end release, rejection trials, availability, overheads)
  audit/gas_audit.js      Gas and storage profiler
  measure_phase*.js       Measurement scripts for the owner, custodian and center
  run_*mutations.js       Mutation (seeded-fault) test runners
test/                     Contract, crypto, service, security, evaluation and end-to-end tests
dashboard/                React dashboard and its tests (see dashboard/DEMO.md)
hardhat.config.js         Compiler (Solidity 0.8.28, optimizer, EVM paris) and network settings
eval.config.json          Parameters of the evaluation harness
.env.example              Template for the environment file
```

---

## Getting started

### Prerequisites

- Node.js 22.x
- npm 10.x
- Git 2.40 or later

### Install and configure

```bash
npm install
cp .env.example .env
```

Never put production keys or real funds in `.env`. Use throwaway test wallets only. `.env` is git-ignored. The local run below does not need `RPC_URL` or `PRIVATE_KEY`. After copying, delete the `CONTRACT_ADDRESS=0x000...` line from `.env` before running the tests, because that placeholder value breaks the end-to-end tests.

### Commands

| Command | What it does |
| --- | --- |
| `npm run compile` | Compile the contract |
| `npm test` | Run the full test suite on a local chain |
| `npm run node` | Start a local Hardhat node on port 8545 |
| `npm run eval` | Run the evaluation harness |

### Run the whole system locally

This runs a local chain, the owner script, two exam centers and three custodians. It uses Hardhat's public test accounts only. You need **7 terminals** open in the repository root. In every terminal except Terminal 1, first set:

```bash
# macOS / Linux / Git Bash
export HARDHAT_NETWORK=localhost
# Windows PowerShell
$env:HARDHAT_NETWORK = "localhost"
```

**Overview: which terminal runs what**

| Step | Terminal | What happens | You must provide |
| --- | --- | --- | --- |
| 1 | 1 (and 2) | Start the local chain; turn on interval mining if you will wait for the real `T` | Nothing; port 8545 must be free |
| 2 | 2 | Generate RSA keys and a test paper | Optional: your own paper (any file, 10 MB at most) |
| 3 | 2 | Deploy the contract and grant roles | Nothing; note the contract address it prints |
| 4 | 2 | Owner encrypts the paper and registers it | Optional: your own `paperPath`; a new `paperIdString` if you register again on the same chain. Note the `<PAPER_ID>` it prints |
| 5 | 3 and 4 | Start exam center A and exam center B | `<PAPER_HEX>` in each center config |
| 6 | 5, 6 and 7 | Start custodians 1, 2 and 3 | `<PAPER_HEX>` in each custodian config |
| 7 | 2 | Try to decrypt before `T` (must fail) | `<PAPER_ID>` |
| 8 | 2 | Wait for `T` (needs interval mining) or move the chain clock past `T`; custodians push their shares | Nothing |
| 9 | 2 | Decrypt at both centers; compare hashes | `<PAPER_ID>`, and the paper's file extension (`.txt` or `.pdf`) |
| 10 | 2 | Count the contract's events | Nothing |
| 11 | all | Stop everything with Ctrl+C | Nothing |

Hardhat test accounts used (public addresses): #0 owner and deployer `0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`, #1 to #3 custodians `0x70997970C51812dc3A010C7d01b50e0d17dc79C8`, `0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC`, `0x90F79bf6EB2c4f870365E785982E1f101E93b906`, #4 center A `0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65`, #5 center B `0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc`, #6 auditor `0x976EA74026E726554dB657fA54763abd0C3a0aa9`.

**Step 1 — Terminal 1: start the chain** (leave it running).

```bash
npx hardhat node --hostname 127.0.0.1 --port 8545
```

A plain Hardhat node mines a block only when a transaction arrives, so chain time (the latest block's timestamp) stands still while nothing happens. If you want to wait for the real release time in Step 8 instead of moving the clock, turn on interval mining now from Terminal 2, so a block is mined every 5 seconds and chain time follows the wall clock:

```bash
node -e "fetch('http://127.0.0.1:8545',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'evm_setIntervalMining',params:[5000]})}).then(x=>x.json()).then(console.log)"
```

It prints `{ jsonrpc: '2.0', id: 1, result: true }`. Without it, waiting in Step 8 never reaches `T`.

**Step 2 — Terminal 2: create RSA test keys and a test paper.** Any file works as the paper. The second command creates a small `paper.txt`; to use a PDF instead, copy it to `cache/run-local/paper.pdf` and set `paperPath` to that file below (then use `.pdf` for the recovered files).

```bash
node -e "const c=require('crypto'),fs=require('fs');fs.mkdirSync('cache/run-local/keys',{recursive:true});for(const n of ['custodian_1','custodian_2','custodian_3','center_a','center_b']){const k=c.generateKeyPairSync('rsa',{modulusLength:2048,publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}});fs.writeFileSync('cache/run-local/keys/'+n+'_pub.pem',k.publicKey);fs.writeFileSync('cache/run-local/keys/'+n+'_priv.pem',k.privateKey)}"
node -e "require('fs').writeFileSync('cache/run-local/paper.txt','Demo question paper (test content only).')"
```

**Step 3 — Terminal 2: deploy the contract and grant roles.** Create `cache/run-local/setup.config.json`:

```json
{
  "contractAddress": null,
  "deployIfMissing": true,
  "roles": {
    "owners": ["0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"],
    "custodians": [
      "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
      "0x90F79bf6EB2c4f870365E785982E1f101E93b906"
    ],
    "centers": [
      "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
      "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc"
    ],
    "auditors": ["0x976EA74026E726554dB657fA54763abd0C3a0aa9"]
  }
}
```

```bash
node scripts/setup_roles.js --config cache/run-local/setup.config.json
```

It prints the contract address. On a freshly started chain it is `0x5FbDB2315678afecb367f032d93F642f64180aa3`, which the configs below use. If yours differs, use yours.

**Step 4 — Terminal 2: the owner encrypts and registers the paper.** Create `cache/run-local/owner.config.json`. `"releaseTime": "+600"` means T is 10 minutes of chain time from now, and `"threshold": 2` means any 2 of the 3 custodians can rebuild `K2`. Change `paperPath` to your own file if you like (a PDF works; the limit is 10 MB). To register another paper on the same chain, change `paperIdString` (and then use the id the owner script prints instead of the one below), because the contract rejects a paper id that is already registered.

```json
{
  "paperPath": "cache/run-local/paper.txt",
  "paperIdString": "LOCAL-RUN-PAPER-1",
  "releaseTime": "+600",
  "minLeadSeconds": 10,
  "maxPaperSizeBytes": 10485760,
  "threshold": 2,
  "contractAddress": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
  "custodians": [
    { "address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8", "publicKeyPemPath": "cache/run-local/keys/custodian_1_pub.pem" },
    { "address": "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC", "publicKeyPemPath": "cache/run-local/keys/custodian_2_pub.pem" },
    { "address": "0x90F79bf6EB2c4f870365E785982E1f101E93b906", "publicKeyPemPath": "cache/run-local/keys/custodian_3_pub.pem" }
  ],
  "centers": [
    { "address": "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65", "publicKeyPemPath": "cache/run-local/keys/center_a_pub.pem", "endpoint": "http://127.0.0.1:18080/receive-share" },
    { "address": "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc", "publicKeyPemPath": "cache/run-local/keys/center_b_pub.pem", "endpoint": "http://127.0.0.1:18081/receive-share" }
  ]
}
```

```bash
node scripts/owner.js --config cache/run-local/owner.config.json --mock
```

`--mock` keeps the ciphertext in a local mock IPFS store (`out/mock-ipfs`). To use real IPFS instead, start a Kubo daemon (`ipfs daemon`, API on `127.0.0.1:5001`) and run the owner script with `--kubo` (set `KUBO_RPC_URL` for another address). Check that its output says `IPFS Adapter: KuboIpfsAdapter` and that the CID starts with `Qm` or `bafy`: if Kubo cannot be reached, the script prints a `[Warning] Kubo daemon ... is unreachable. Falling back to MockIpfsAdapter` line and silently uses the mock store. With `--kubo`, both center configs in Step 5 need `"ipfs": { "type": "kubo", "url": "http://127.0.0.1:5001" }` instead of the mock setting. The output ends with `Paper Registered on-chain: 0x...`. Copy that value: `<PAPER_ID>` below means the full value including `0x`, and `<PAPER_HEX>` means the same value without `0x`. The id is the Keccak-256 hash of `paperIdString`, so the same `paperIdString` always gives the same id. The owner's files are written to `out/<PAPER_HEX>/`: a `manifest.json`, a `run-state.json`, one package per custodian in `custodian-packages/` (named `custodian-<address in lower case>.json`) and one `K1` package per center in `center-packages/` (named `center-<address in lower case>.json`).

**Step 5 — Terminals 3 and 4: start the two exam centers.** Create `cache/run-local/center_a.config.json` (replace `<PAPER_HEX>`; the address in the file name is in lower case):

```json
{
  "centerAddress": "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
  "rsaPrivateKeyPath": "cache/run-local/keys/center_a_priv.pem",
  "contractAddress": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
  "k1PackagePath": "out/<PAPER_HEX>/center-packages/center-0x15d34aaf54267db7d7c367839aaf71a00a2c6a65.json",
  "stateFilePath": "cache/run-local/state/center_a_state.json",
  "port": 18080,
  "adminToken": "local-test-token-a",
  "ipfs": { "type": "mock", "storageDir": "out/mock-ipfs" }
}
```

If you registered the paper with `--kubo`, use `"ipfs": { "type": "kubo", "url": "http://127.0.0.1:5001" }` here instead; the mock store does not hold a paper that was stored in Kubo.

Make `center_b.config.json` the same way with address `0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc`, key `center_b_priv.pem`, the matching `center-0x9965507d...json` package, state file `center_b_state.json`, port `18081` and token `local-test-token-b`. Then run one per terminal:

```bash
node scripts/center.js --config cache/run-local/center_a.config.json   # Terminal 3
node scripts/center.js --config cache/run-local/center_b.config.json   # Terminal 4
```

Each prints `Exam Center Service listening on http://127.0.0.1:18080` (or `18081`). To check a center from Terminal 2:

```bash
# macOS / Linux / Git Bash
curl -s -H "Authorization: Bearer local-test-token-a" http://127.0.0.1:18080/status
# Windows PowerShell
Invoke-RestMethod -Uri http://127.0.0.1:18080/status -Headers @{ Authorization = "Bearer local-test-token-a" } | ConvertTo-Json -Depth 5
```

It returns `"status": "ok"`. `trackedPapers` stays empty until the center receives its first share.

**Step 6 — Terminals 5, 6 and 7: start the three custodians.** Create `cache/run-local/custodian_1.config.json` (replace `<PAPER_HEX>`):

```json
{
  "signerIndex": 1,
  "rsaPrivateKeyPath": "cache/run-local/keys/custodian_1_priv.pem",
  "contractAddress": "0x5FbDB2315678afecb367f032d93F642f64180aa3",
  "packageDir": "out/<PAPER_HEX>/custodian-packages",
  "stateFilePath": "cache/run-local/state/custodian_1_state.json",
  "pollIntervalMs": 2000,
  "minConfirmations": 0,
  "retryIntervalMs": 2000,
  "retryWindowMs": 120000,
  "perCenterTimeoutMs": 5000,
  "allowPrivateNetworks": true,
  "allowHttp": true
}
```

Make `custodian_2.config.json` and `custodian_3.config.json` the same way, changing `signerIndex`, the key file name and the state file name to `2` and `3`. `allowHttp` and `allowPrivateNetworks` are needed only because the local centers use plain `http://127.0.0.1`; they are off by default.

```bash
node scripts/custodian.js --config cache/run-local/custodian_1.config.json   # Terminal 5
node scripts/custodian.js --config cache/run-local/custodian_2.config.json   # Terminal 6
node scripts/custodian.js --config cache/run-local/custodian_3.config.json   # Terminal 7
```

Each prints `Tracked Papers: 1` and `Starting continuous polling loop (interval: 2000 ms)...`. After that a custodian prints nothing while it works, including when it pushes its share successfully (it prints only errors).

**Step 7 — Terminal 2: show the time lock.** Before `T`, try to decrypt:

```bash
node scripts/center.js --config cache/run-local/center_a.config.json --reconstruct <PAPER_ID> --out cache/run-local/recovered_a.txt
```

It fails with `Exam Center Service fatal error: Error: ChronoSeal: insufficient shares received (0 < threshold k=2)` and writes no file, because the center holds `K1` but `K1` alone is useless. (In Windows PowerShell the message may appear wrapped in a red `NativeCommandError` block; that is how PowerShell shows a program's error output.)

**Step 8 — Terminal 2: reach `T`.** Either wait for the real `T` (about 10 minutes after Step 4; this works only if you turned on interval mining in Step 1, otherwise chain time never moves), or move the local chain's clock forward 700 seconds and mine a block (this works only on the local test chain):

```bash
node -e "const r=(m,p)=>fetch('http://127.0.0.1:8545',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:m,params:p})}).then(x=>x.json());(async()=>{await r('evm_increaseTime',[700]);console.log(await r('evm_mine',[]))})()"
```

Within a few seconds the custodians see chain time at or after `T`, push their shares, and record the deliveries. Wait about 10 seconds. The custodian terminals stay silent on success; check the centers instead: the `/status` command above now shows `"sharesReceived": 3` with `"threshold": 2` for the paper (use port `18081` and `local-test-token-b` for center B).

**Step 9 — Terminal 2: decrypt at both centers.** Give `--out` the same extension as your paper (`.txt` for `paper.txt`, `.pdf` for a PDF), because the recovered file is a byte-for-byte copy of the original:

```bash
node scripts/center.js --config cache/run-local/center_a.config.json --reconstruct <PAPER_ID> --out cache/run-local/recovered_a.txt
node scripts/center.js --config cache/run-local/center_b.config.json --reconstruct <PAPER_ID> --out cache/run-local/recovered_b.txt
```

Each prints `Reconstruction successful!` and `Output written to: ...`. Check that the recovered files are identical to the original paper; all three hashes must be the same:

```bash
# macOS / Linux / Git Bash
sha256sum cache/run-local/paper.txt cache/run-local/recovered_a.txt cache/run-local/recovered_b.txt
# Windows PowerShell
Get-FileHash -Algorithm SHA256 cache/run-local/paper.txt, cache/run-local/recovered_a.txt, cache/run-local/recovered_b.txt
```

**Step 10 — Terminal 2: count the contract's events.**

```bash
node -e "const{ethers}=require('ethers');const a=require('./artifacts/contracts/ChronoSeal.sol/ChronoSeal.json').abi;const c=new ethers.Contract('0x5FbDB2315678afecb367f032d93F642f64180aa3',a,new ethers.JsonRpcProvider('http://127.0.0.1:8545'));c.queryFilter('*',0).then(es=>{const n={};for(const e of es)n[e.eventName]=(n[e.eventName]||0)+1;console.log(n);process.exit(0)})"
```

It prints `RoleGranted: 8` (the admin grant at deployment plus the 7 from setup), `PaperRegistered: 1`, `CenterAuthorized: 2` and `ShareDeliveryRecorded: 6` (3 custodians times 2 centers). Use your contract address if it differs.

**Step 11 — stop, and run again.** To run the whole flow again, stop every terminal (Ctrl+C, Terminal 1 last), then delete `cache/run-local/state/` and `out/<PAPER_HEX>/` before starting a fresh chain, so that no saved state from the previous chain is reused.

### Troubleshooting the local run

| What you see | What it means |
| --- | --- |
| `paperId already registered on-chain` when running the owner script | You reused a `paperIdString` on the same chain. Use a new one, or restart the chain and delete `cache/run-local/state/`. |
| End-to-end tests fail right after `cp .env.example .env` | The `CONTRACT_ADDRESS=0x000...` placeholder line is still in `.env`. Delete that line. |
| Red `NativeCommandError` block in PowerShell at Step 7 | This is how PowerShell displays the expected "insufficient shares" error. The time lock is working. |
| Custodian terminals print nothing after the polling message | They print only errors. Check a center's `/status` for `"sharesReceived": 3` instead. |
| `trackedPapers` is empty in `/status` | A center tracks a paper only after it receives its first share. It is normal before `T`. |
| Decrypt says `insufficient shares received` after Step 8 | Wait about 10 more seconds, and check that all custodian terminals are still running and that the clock skip mined a block. |
| You waited past `T` but `/status` never shows shares | The chain mines only on transactions, so chain time did not move. Turn on interval mining (Step 1) or use the clock skip (Step 8). |
| Old state is reused after restarting the chain | Delete `cache/run-local/state/` and `out/<PAPER_HEX>/`, then start again from Step 1. |
| Owner output says `Falling back to MockIpfsAdapter` after `--kubo` | No Kubo daemon answered on `127.0.0.1:5001`, so the paper went to the mock store. Start `ipfs daemon` and register again with a new `paperIdString`, or keep the centers on the mock setting. |
| In Git Bash, port 8545 is still busy after stopping Terminal 1 | `npx` started Hardhat as a child process that can outlive the terminal's job. Close that terminal window, or end the remaining `node ... hardhat ... node` process. |

### The dashboard

`dashboard/` holds a read-mostly React dashboard. Papers are created only by the owner script, never by the dashboard. See `dashboard/DEMO.md` for how to run it against the local chain with MetaMask.

---

## Evaluation and tests

**`npm test`** runs the contract, cryptography, custodian, center, security, evaluation-harness and end-to-end tests (247 tests, about 4 to 5 minutes).

This is the public release. The paper's test counts (266 tests) come from the full internal implementation; this release contains a subset of that suite (247 tests), so the numbers here are lower.

- Make sure port 8545 is free: the end-to-end tests start their own local chain.
- On Windows, run it from PowerShell or cmd rather than Git Bash.
- One test (`EK-01`, real IPFS) stays pending unless a Kubo daemon is running (`ipfs daemon`, API on `127.0.0.1:5001`).

**Dashboard tests:** `cd dashboard && npx vitest run` runs 122 tests in 14 files in about 15 seconds. Its integration test starts a local chain, so port 8545 must be free.

**`npm run eval`** runs the nine evaluation experiments in `scripts/eval/experiments/` (`E1` to `E9`): gas, cryptography, IPFS, center reconstruction, end-to-end release, rejection trials, availability, overheads, and an end-to-end release over real IPFS.

```bash
npm run eval -- --config eval.config.json --outDir cache/eval-out            # all experiments
npm run eval -- --config eval.config.json --only E2 --outDir cache/eval-out  # one experiment
npm run eval -- --config eval.config.json --quick --outDir cache/eval-out    # reduced run
```

- `E1`, `E5`, `E7` and `E9` need a local node on port 8545 (Step 1 of the local run). `E3` and `E9` need a Kubo daemon, otherwise they report `NOT RUN`.
- Single experiments take from under a minute up to about 7 minutes (`E7`).

**Mutation tests:** `node scripts/run_mutations.js` and `node scripts/run_phase3_mutations.js`, `run_phase4_mutations.js` and `run_phase5_mutations.js` inject seeded faults into the components and check that the tests catch them.

---

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): parties, key structure, components and the end-to-end flow.
- [docs/PROTOCOL.md](docs/PROTOCOL.md): container format, package files, share push message, center checks, contract interface and limits.
- [docs/EVALUATION.md](docs/EVALUATION.md): the experiments, how to run them and the headline results.
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md): security and operational limits, and what is out of scope.

---

## Limitations

- `k` colluding custodians plus a center can decrypt early, and fewer than `k` online custodians at `T` means nobody can decrypt.
- Delivery records are self-reported, Shamir shares are not verifiable, and there is no formal proof.
- Release depends on block timestamps and polling, and the evaluation ran on one machine.

See [docs/LIMITATIONS.md](docs/LIMITATIONS.md) for the full list.

---

## Safety notes

- `.env` and any wallet files must stay out of version control. This repository's `.gitignore` already excludes `.env`, `cache/`, `out/`, `artifacts/` and `coverage/`.
- All keys used in the local run are generated test keys or Hardhat's public test accounts. Never use them with real funds.

---

## License

ChronoSeal: A Blockchain-Based Framework for Time-Controlled Question Paper Distribution. Copyright (c) 2026 Adithya Kuncham. Released under the MIT License; see [LICENSE](LICENSE).
