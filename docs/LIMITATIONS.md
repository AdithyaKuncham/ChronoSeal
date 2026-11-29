# ChronoSeal limitations

Each item says what the limit is and what a user can do about it, if anything.

## Security limits

- **Collusion before `T`.** `k` custodians together with a center that holds `K1` can rebuild `K` early. Choose
  custodians run by independent organisations and set `k` as high as availability allows.
- **Too few custodians at `T`.** If fewer than `k` custodians are online at `T`, no center can decrypt. Keep `n - k`
  as a margin for outages and monitor custodians before `T`.
- **Delivery records are self-reported.** `ShareDeliveryRecorded` shows what a custodian claims, not what a center
  received. Cross-check with the center's own share count (`GET /status`).
- **Shamir shares are not verifiable.** A wrong share is found only by trying subsets until decryption succeeds.
  Keep `n` small; the search stops after 200 subsets.
- **No formal security proof.** The design is backed by tests and trials only.
- **Insiders.** Whoever writes the paper, or runs the owner script, sees the plaintext. This is out of scope.

## Operational limits

- **Block timestamps.** Release follows the chain's block time, which validators set within a small tolerance and
  which only moves when blocks are mined. On a local chain, turn on interval mining if you wait for the real `T`.
- **Polling interval.** Custodians notice `T` only on their next poll, so release latency grows with the interval.
  Use a short interval (the default is 2 s).
- **Bounded retries.** A center that is unreachable for the whole retry window (10 minutes by default) receives
  nothing and is not retried later. Keep center endpoints up at `T`, or lengthen the window.
- **Center list frozen at `T`.** Centers cannot be added or revoked at or after `T`. Authorize every center in time.
- **Shared rate limit.** A center limits requests per client IP address across all routes, so a busy monitoring
  client on the custodians' address can delay their pushes. Monitor from another address or poll slowly.
- **Center state saved by two processes.** The center's reconstruction command and the running service save the same
  state file without coordination, and an acknowledged share was once observed missing from the saved state. Run the
  reconstruction while the service is stopped, or reconstruct before restarting the service.
- **Subset search.** Only practical for small `n`; with many corrupt shares the 200-subset cap can be reached first.
- **Mock IPFS in tests.** Most tests and demos use a disk-backed mock store; real IPFS was exercised only against one
  local Kubo daemon.
- **Single-machine evaluation.** Results come from one machine and, apart from the public-testnet measurements, a
  local chain with no wide-area network.

## Out of scope (future work)

- Release window (an end time as well as `T`).
- Multisignature control of the owner or admin role.
- Staking and slashing of custodians.
- drand or tlock timelock encryption.
- Commit-reveal of the CID.
- Watermarking of decrypted papers.
- Bulk release of many papers in one transaction.
- Layer 2 deployment.
- Zero-knowledge proofs.
