# ChronoSeal evaluation

This page lists what the evaluation measures, how to run it, and the headline results. Every number below is
labelled **local chain** (a Hardhat node on one Windows machine) or **public testnet** (Ethereum Sepolia). Numbers are
medians unless stated otherwise.

## The experiments

The harness is `scripts/eval/run_eval.js`; each experiment is one file in `scripts/eval/experiments/`, and its
parameters (run counts, sizes, configurations) are in `eval.config.json`.

| Id | What it measures | Needs |
| --- | --- | --- |
| E1 | Gas of every contract operation (deployment, role grants, `registerPaper` for several `n` and CID lengths, `authorizeCenter` per RSA key size, `revokeCenter`, `recordShareDelivery`), repeated on a fresh contract per run | Local node on port 8545 |
| E2 | Speed of the building blocks: AES-256-GCM, SHA-256, RSA-OAEP and Shamir split and combine, plus correctness sweeps over all `k`-subsets | Nothing (in-process) |
| E3 | Storing and fetching containers on a real IPFS (Kubo) daemon, with a separate disk-only mock section | Kubo daemon |
| E4 | Center reconstruction time for a 1 MB paper at (2,3), (3,5), (5,9): clean, with one corrupt share at the worst position, and a clean failure | Nothing (in-process) |
| E5 | End-to-end release with real owner, custodian and center processes: time from the first block at `T` to the first stored share, the first decrypted paper and the last center done, across block modes, poll intervals, `n` and number of centers | Local node on port 8545 |
| E6 | Rejection trials: early contract calls, unauthorized callers, early and unlisted pushes, 100 single-bit flips of the container, a corrupt share at every position | Nothing (in-process) |
| E7 | Availability with real processes: `n` = 5, `k` = 3, one center, 0 to 5 custodians stopped before `T`; and centers that start after `T`, inside and outside the custodians' retry window | Local node on port 8545 |
| E8 | Sizes: container overhead, package sizes, RSA ciphertext sizes, on-chain storage per paper and per center | Nothing (in-process) |
| E9 | End-to-end release over a real Kubo daemon, with an independent hash check of the stored ciphertext | Local node and Kubo daemon |

## Running it

```bash
npx hardhat node --hostname 127.0.0.1 --port 8545                           # for E1, E5, E7, E9
ipfs daemon                                                                  # for E3, E9
npm run eval -- --config eval.config.json --only E4 --outDir cache/eval-out  # one experiment
npm run eval -- --config eval.config.json --outDir cache/eval-out            # all experiments
```

- Always pass `--outDir`; without it the harness writes into a timestamped folder of its own choosing.
- `--quick` runs a reduced configuration. Results are JSON per experiment plus `summary.json` and CSV files.
- If the node or the Kubo daemon is not reachable, the affected experiment reports `NOT RUN` instead of numbers.
- The harness refuses any RPC or IPFS address that is not localhost, so it cannot send anything to a public network.

## Results

### Gas per operation

`registerPaper` uses `k` = 3 and a 46-character CID; `authorizeCenter` uses a 2048-bit RSA public key.

| Operation | Local chain | Public testnet | Testnet / local |
| --- | --- | --- | --- |
| Contract deployment | 2,055,983 | 14,457,849 | 7.03 |
| First `grantRole` of a role | 51,537 (auditor role 51,525) | 133,557 (auditor role 133,545) | 2.59 |
| `registerPaper`, `n` = 3 | 377,208 | 1,691,108 | 4.48 |
| `registerPaper`, `n` = 5 | 473,657 | 2,139,637 | 4.52 |
| `registerPaper`, `n` = 10 | 714,766 | 3,260,958 | 4.56 |
| `registerPaper`, `n` = 20 | 1,197,011 | 5,503,603 | 4.60 |
| `authorizeCenter`, first center | 559,882 | 2,576,542 | 4.60 |
| `authorizeCenter`, second center | 542,782 | 2,478,622 | 4.57 |
| `revokeCenter`, middle / last entry | 127,194 / 118,496 | not measured | |
| `recordShareDelivery`, success | 56,613 | 138,633 | 2.45 |
| `recordShareDelivery`, failure | 36,259 | 30,259 | 0.83 |

- Local values were identical in all runs and in a later re-run. Public-testnet values are single deployments and
  grants, and 3 identical repetitions for the other rows.
- The testnet charges much more for creating state. A probe with identical bytecode on both networks measured a new
  storage slot at about 5.3 times and each deployed code byte at about 8.4 times the local cost, while a call that
  changes no storage was cheaper. Local gas figures therefore must not be read as public-network costs.

### Whole-exam gas (local chain)

Computed from the measured values: `registerPaper(n)` + first `authorizeCenter` + (C - 1) further
`authorizeCenter` + `n` × C successful `recordShareDelivery`.

| Custodians `n` | Centers C | Total gas | Share of the local node's 60,000,000 block gas limit |
| --- | --- | --- | --- |
| 5 | 3 | 2,968,298 | 4.95 % |
| 5 | 50 | 41,783,107 | 69.64 % |
| 5 | 100 | 83,075,457 | 138.46 % (spread over several blocks) |
| 10 | 100 | 111,623,066 | 186.04 % (spread over several blocks) |

Every single transaction fits in one block; only the exam total grows with the number of centers.

### Center reconstruction time (local chain)

1 MB paper, 30 timed runs per case, median in milliseconds. "One corrupt share" places it at the worst position
for the subset search. Two runs on the same machine at different times:

| (k, n) | Clean, run 1 | Clean, run 2 | One corrupt share, run 1 | One corrupt share, run 2 |
| --- | --- | --- | --- | --- |
| (2, 3) | 10.3 | 6.9 | 10.6 | 7.0 |
| (3, 5) | 13.6 | 9.5 | 14.5 | 10.0 |
| (5, 9) | 21.1 | 14.9 | 38.9 | 26.7 |

The second run was faster in every case by roughly a third, with the same pattern; the cause was not determined, so
treat these times as machine-dependent. A corrupt share costs little at small `n` but nearly doubles the time at (5, 9).

### End-to-end release latency

**Local chain** (`n` = 5, `k` = 3, three centers, custodian poll interval 500 ms, 10 runs per mode): time from the
first block at `T` to the first decrypted paper was 379 ms with manually mined blocks, 485.5 ms with one block per
second and 411 ms with one block every 12 seconds. The first share reached a center after 265.5, 389.5 and 291.5 ms.
The poll interval dominates: with 500, 2000 and 5000 ms polling (3 runs each) the release latency was 536, 940 and
3155 ms.

**Public testnet** (`n` = 3, `k` = 2, one center, custodian poll interval 3000 ms, 5 runs): release latency median
5193 ms (range 4975 to 7686 ms); first share stored after 2567 ms (range 2305 to 5107 ms). These mix the chain's block
timestamp with the local machine's clock, whose offset was not measured. Every measured testnet transaction was
confirmed in the next block; send to receipt took 8.9 to 25.4 seconds.

### Integrity and rejection (local chain)

- 100 of 100 single-bit flips of the encrypted container were rejected.
- Early pushes (HTTP 425), pushes from an unlisted signer (403), early or unauthorized contract calls at 1 s to
  24 h before `T`, and a corrupt share at every position for (2,3), (3,5) and (5,9) were all rejected or isolated.

### Availability (local chain)

`n` = 5, `k` = 3, one center, 3 runs per case, custodians stopped before `T`:

| Custodians offline | 0 | 1 | 2 | 3 | 4 | 5 |
| --- | --- | --- | --- | --- | --- | --- |
| Recovered, run 1 | 3 of 3 | 3 of 3 | 3 of 3 | 0 of 3 | 0 of 3 | 0 of 3 |
| Recovered, run 2 | 3 of 3 | 3 of 3 | 2 of 3 | 0 of 3 | 0 of 3 | 0 of 3 |

The paper was never recovered with fewer than `k` custodians online. The one failure with 2 offline was not caused by
too few custodians: a share the center had acknowledged was missing from its saved state (see
[LIMITATIONS.md](LIMITATIONS.md)). A center that started after the custodians' retry window received nothing, and
each custodian recorded a failed delivery; a center that started inside the window recovered the paper.

### Sizes (local chain)

- Container overhead: 29 bytes at every paper size.
- Center package (`K1`): 495 bytes of JSON; custodian package: 703 bytes of JSON.
- RSA-OAEP ciphertext: 256, 384 and 512 bytes for 2048, 3072 and 4096-bit keys.

### Real IPFS (local chain, local Kubo daemon)

5 of 5 end-to-end runs over Kubo recovered the paper byte for byte, and the stored ciphertext's hash matched the
on-chain hash when re-fetched independently.

## Tests

- `npm test`: 247 tests. All 247 pass with a Kubo daemon running; without one, the real-IPFS test is reported
  pending. On Windows run it from PowerShell or cmd: under Git Bash one test of the git pre-push hook cannot find
  the shell it needs and fails, although the hook itself works.
- Dashboard: `cd dashboard && npx vitest run`, 122 tests in 14 files.

This is the public release. The paper's test counts (266 tests) come from the full internal implementation; this release contains a subset of that suite (247 tests), so the numbers here are lower.

## What these numbers do and do not show

- They come from one machine. The local-chain numbers use loopback networking, emulated block times and a same-node
  IPFS; there is no wide-area network, no network partition and no large number of centers.
- The public-testnet numbers cover gas, confirmation and release latency for small runs only, with one RPC
  connection and no load; they say nothing about fee spikes, mempool competition or reorganizations.
- Sample sizes are small (3 to 30 runs per case); small differences between cases are not trends.
- Correctness is shown by tests and trials, not by a formal proof.
