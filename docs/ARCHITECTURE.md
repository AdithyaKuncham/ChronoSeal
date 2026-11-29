# ChronoSeal architecture

ChronoSeal distributes an encrypted question paper to exam centers ahead of time and makes it readable only once a
release time `T`, fixed on a blockchain, has passed.

**Security claim.** Before `T`, nobody can decrypt the paper, not even an exam center that already holds part of the
key, unless at least `k` custodians break the protocol together.

The contribution is the combination of known building blocks (authenticated encryption, a two-part key, threshold
secret sharing and a smart contract as a public clock and audit log) for exam paper distribution. It is not a new
timed-release cryptosystem.

## Parties and what each one holds

| Party | Holds | Does |
| --- | --- | --- |
| Owner (exam board) | The plaintext paper, briefly the keys `K`, `K1`, `K2` | Encrypts the paper, splits the key, writes one package per custodian and per center, registers the paper on-chain and authorizes centers |
| Custodian (`n` of them) | An Ethereum account, an RSA private key, one encrypted Shamir share of `K2` | Watches chain time; at `T` re-encrypts its share for each authorized center, pushes it and records the delivery on-chain |
| Exam center | An Ethereum account (for its role), an RSA private key, a package with `K1` encrypted to it | Accepts and checks shares after `T`, rebuilds the key, checks the ciphertext hash and decrypts |
| Auditor | Nothing secret | Reads the contract's state and events (all of it is public) |
| Smart contract | Public metadata only (see below) | Fixes `T`, enforces roles, records the center list and delivery events |
| IPFS | The encrypted container | Stores and serves the ciphertext by its content identifier (CID) |

## Key structure

```text
K   random 32-byte AES-256-GCM key that encrypts the paper
K1  random 32 bytes, encrypted to each authorized center and handed over in advance
K2  K XOR K1, split with Shamir secret sharing into n shares, any k of which rebuild K2
K   = K1 XOR K2, rebuilt by a center only after it holds k shares
```

- `K1` alone tells a center nothing about `K`, and fewer than `k` shares of `K2` tell it nothing either.
- `n` is at most 20 (the contract's `MAX_CUSTODIANS`). The owner script and the sharing library require `k >= 2`; the
  contract on its own accepts `k >= 1`.
- The owner zeroes `K`, `K1` and `K2` in memory after packaging (best effort; JavaScript cannot guarantee it).

## Components

```mermaid
flowchart LR
    Owner["Owner script<br/>scripts/owner.js"]
    Contract["ChronoSeal contract<br/>contracts/ChronoSeal.sol"]
    IPFS[("IPFS<br/>encrypted container")]
    Cust["Custodian services x n<br/>scripts/custodian.js"]
    Center["Exam center services<br/>scripts/center.js"]
    Auditor["Auditor or dashboard<br/>dashboard/"]

    Owner -- "container C" --> IPFS
    Owner -- "registerPaper, authorizeCenter" --> Contract
    Owner -. "custodian packages (encrypted shares)" .-> Cust
    Owner -. "center packages (encrypted K1)" .-> Center
    Cust -- "read latest block time, centers" --> Contract
    Cust -- "signed share push over HTTPS" --> Center
    Cust -- "recordShareDelivery" --> Contract
    Center -- "check paper, roles, T" --> Contract
    Center -- "fetch C by CID" --> IPFS
    Auditor -- "read state and events" --> Contract
```

Dotted arrows are files the owner hands over outside the system (the scripts write them to `out/<paperId>/`).

## End-to-end flow

```mermaid
sequenceDiagram
    autonumber
    participant O as Owner
    participant IP as IPFS
    participant SC as Contract
    participant CU as Custodian (each of n)
    participant CE as Exam center

    O->>O: generate K, K1, K2 = K XOR K1
    O->>O: encrypt paper -> container C, H = SHA-256(C)
    O->>O: split K2 into n shares, encrypt each to its custodian
    O->>O: encrypt K1 to each center, self-check decryption
    O-->>CU: custodian package (encrypted share)
    O-->>CE: center package (encrypted K1)
    O->>IP: add C, read it back, compare SHA-256 with H
    IP-->>O: CID
    O->>SC: registerPaper(paperId, CID, H, T, k, custodians)
    O->>SC: authorizeCenter(paperId, center, public key, endpoint)
    loop every poll interval
        CU->>SC: latest block timestamp
    end
    Note over CU,SC: latest block timestamp >= T
    CU->>SC: authorized centers, their keys and endpoints
    CU->>CU: decrypt own share, re-encrypt it to the center
    CU->>CE: POST /receive-share (signed)
    CE->>SC: paper, center authorization, custodian role and list, latest block
    CE-->>CU: 200 stored
    CU->>SC: recordShareDelivery(paperId, center, true)
    Note over CE: once k shares are stored
    CE->>CE: decrypt K1, decrypt shares
    CE->>IP: get C by CID
    CE->>CE: check SHA-256(C) == H from the contract
    CE->>CE: K2 from k shares, K = K1 XOR K2, decrypt C
```

## What the contract stores, and what it does not

All contract storage is publicly readable, so a check such as "only after `T`" can protect when something happens,
but it cannot hide a value. The contract therefore stores no secret at all.

| Stored on-chain | Not stored on-chain |
| --- | --- |
| Paper id, owner address, CID, SHA-256 hash `H` of the container | The paper, plaintext or encrypted |
| Release time `T` (cannot be changed after registration) and threshold `k` | `K`, `K1`, `K2` or any share |
| Custodian list | Any private key |
| Per authorized center: RSA public key (PEM), endpoint URL, authorized flag | Who received which share, beyond the custodians' own records |
| Per custodian and center: whether a successful delivery was recorded | |
| Roles (owner, custodian, center, auditor, admin) and events | |

## Where each part lives

| Path | Content |
| --- | --- |
| `contracts/ChronoSeal.sol` | The smart contract: roles, paper registry, center list, delivery records |
| `lib/crypto/` | AES-256-GCM container, `K1`/`K2` split, Shamir wrapper, RSA-OAEP helpers |
| `lib/owner/flow.js` | The owner's encrypt, split, package, upload, register and authorize sequence |
| `lib/custodian/` | Polling service, signed push client, SSRF guard, delivery state |
| `lib/center/` | HTTP service, reconstruction engine, share state |
| `lib/ipfs/` | IPFS adapter interface, Kubo adapter, disk-backed mock adapter |
| `scripts/` | Command-line entry points (`setup_roles.js`, `owner.js`, `custodian.js`, `center.js`), evaluation harness (`scripts/eval/`), mutation tests |
| `dashboard/` | Read-mostly React dashboard (roles, papers, centers, audit timeline); it never creates papers or handles keys |
| `test/` | Contract, crypto, service, security, evaluation-harness and end-to-end tests |

## Design choices

- **Push at `T` by block timestamp.** Custodians decide using the latest block's timestamp, never their own clock,
  so every party uses the same clock; the contract's `releaseTimeReached` view is not relied on because a simulated
  call may run in a different block context.
- **Push rather than pull.** Custodians send shares only to centers listed on-chain at `T`; a center cannot ask for a
  share early, and the center list is frozen at `T`.
- **Hash `H` checked before decrypting.** The center compares the fetched container's SHA-256 with the hash recorded
  on-chain before any key is used, so a swapped or corrupted IPFS object is rejected outright.
- **Authenticated data in the container.** The AES-GCM tag covers a protocol label and the paper id, so a ciphertext
  cannot be passed off as another paper's.
- **RSA-OAEP labels.** Every RSA encryption carries a label naming its purpose and the paper id (custodian share,
  center `K1`, share sent to a center), so a ciphertext made for one purpose or paper fails to decrypt in another.
- **Signed pushes bound to one deployment.** The custodian signs a digest that includes the chain id and the
  contract address, so a signed push cannot be replayed to another chain or contract.
- **SSRF guard.** Endpoints come from the chain, so custodians accept only HTTPS (plain HTTP only for localhost when
  explicitly allowed), refuse private and reserved addresses after DNS lookup, refuse redirects, and cap time and
  response size.
- **Bounded subset search.** If a share is wrong, the center tries `k`-subsets of the shares it holds (at most 200)
  until the AES-GCM tag verifies.
