# ChronoSeal protocol reference

This page describes the data formats and messages exactly as the code implements them. File names in parentheses
point to where each rule is defined.

## Paper id

`paperId` is a 32-byte value. The owner script derives it as `keccak256(UTF-8 bytes of paperIdString)`, unless the
configured value is already a `0x`-prefixed 64-character hex string, which is used as is (`lib/owner/flow.js`).
Below, `paperId` always means these 32 raw bytes.

## Encrypted container

The paper is encrypted once with AES-256-GCM under a fresh 32-byte key `K` (`lib/crypto/container.js`).

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 1 byte | Version, `0x01` |
| 1 | 12 bytes | Random IV |
| 13 | plaintext length | Ciphertext |
| end - 16 | 16 bytes | GCM authentication tag |

- Additional authenticated data: the ASCII bytes `ChronoSeal/v1` followed by `paperId`. Decrypting under another
  paper id fails the tag check.
- Fixed overhead: 29 bytes (1 + 12 + 16), whatever the paper size.
- `H = SHA-256(container)` is what the contract stores as `fileHash`.

## RSA-OAEP encryption and labels

All key transport uses RSA-OAEP with SHA-256 and a label (`lib/crypto/rsa.js`). Public keys must be RSA, at least
2048 bits, in PEM; input that contains private-key material is refused.

| Label (ASCII prefix followed by the 32 `paperId` bytes) | Encrypts | Encrypted to |
| --- | --- | --- |
| `ChronoSeal/v1/custodian-share/` | One Shamir share of `K2` | That custodian |
| `ChronoSeal/v1/center-k1/` | `K1` | Each authorized center |
| `ChronoSeal/v1/share-to-center/` | A custodian's share, re-encrypted at `T` | The receiving center |

## Files written by the owner script

`scripts/owner.js` writes into `out/<paperId as 64 hex characters, no 0x>/` (`lib/owner/flow.js`). Every file is
written atomically (temporary file, then rename) with owner-only permissions where the OS supports them. The packages
are written before anything goes on-chain.

**`custodian-packages/custodian-<custodian address, lower case>.json`** (one per custodian; read by
`lib/custodian/service.js`)

| Field | Content |
| --- | --- |
| `paperId` | `0x`-prefixed paper id |
| `custodian` | Custodian address |
| `encryptedShare` | Base64 RSA-OAEP ciphertext of the share (custodian-share label) |
| `oaepLabel` | The label as text, for information; readers rebuild the label from `paperId` |
| `createdAt` | ISO timestamp |

**`center-packages/center-<center address, lower case>.json`** (one per center; read by `scripts/center.js` and
`lib/center/reconstruct.js`)

| Field | Content |
| --- | --- |
| `paperId` | `0x`-prefixed paper id |
| `center` | Center address |
| `encryptedK1` | Base64 RSA-OAEP ciphertext of `K1` (center-k1 label) |
| `endpoint` | The center endpoint given to the owner |
| `oaepLabel` | The label as text, for information |
| `createdAt` | ISO timestamp |

**`run-state.json`** lets an interrupted run continue with `--resume`. Fields: `paperId`, `fileHash`, `cid`,
`releaseTime`, `threshold`, `custodianCount`, `custodians`, `centers`, `step`, `authorizedCenters`, `txHashes`,
`registerBlockNumber`. `step` moves through `PACKAGES_PERSISTED`, `UPLOADED`, `REGISTERED` and `COMPLETED`.

**`manifest.json`** is public metadata, written last. Fields: `paperId`, `paperIdString`, `cid`, `fileHash`,
`releaseTime`, `threshold`, `custodianCount`, `custodians`, `authorizedCenters`, `skippedCenters` (centers not
authorized because `T` arrived first), `txHashes`, `registerBlockNumber`, `completedAt`.

None of these files holds `K`, `K1`, `K2` or a share in plaintext.

## Share push: custodian to center

At `T` each custodian sends, for each authorized center (`lib/custodian/client.js`):

```text
POST <endpoint from the contract>          (the center serves it at /receive-share)
Content-Type: application/json
User-Agent: ChronoSeal-Custodian/1.0
Accept: application/json
```

```json
{
  "version": "1.0",
  "paperId": "0x<32-byte paper id>",
  "custodian": "0x<custodian address>",
  "center": "0x<center address>",
  "shareCiphertext": "<base64 RSA-OAEP ciphertext, share-to-center label>",
  "sentAtBlockTimestamp": 0,
  "signature": "0x<65-byte signature>"
}
```

**Signature.** The custodian computes

```text
digest = keccak256(abi.encodePacked(
    uint256 chainId, address contractAddress, bytes32 paperId,
    address custodian, address center, bytes32 sha256(shareCiphertext bytes)))
```

and signs it with EIP-191 (`personal_sign` over the 32-byte digest). Including the chain id and contract address
separates deployments: a push signed for one chain or contract does not verify on another. `sentAtBlockTimestamp`
(the block time the custodian acted on) is not covered by the signature.

**Success.** The custodian counts a push as delivered only on HTTP 200 with body `{"status": "stored"}`. Redirects are
refused. On failure it retries until its retry window ends, then records `success=false` on-chain.

## Center checks and HTTP status codes

`lib/center/service.js` handles `POST /receive-share` in this order:

| Step | Check | On failure |
| --- | --- | --- |
| 0 | Requests per client IP within the rate limit (all routes) | 429 |
| 0 | `Content-Type: application/json`; body at most 64 KiB; valid JSON | 400 / 413 / 400 |
| 1 | Payload schema: `version` "1.0", valid `custodian` and `center` addresses, `paperId`, `shareCiphertext` and `signature` strings, numeric `sentAtBlockTimestamp` | 400 |
| 2 | `center` in the payload is this center | 403 |
| 3 | Paper exists and is active on-chain | 404 |
| 4 | This center is authorized for the paper | 403 |
| 5 | Signature recovers to the claimed custodian | 401 |
| 6 | Signer holds `CUSTODIAN_ROLE` and is listed on the paper | 403 |
| 7 | Fewer stored shares than listed custodians | 400 |
| 8 | Latest block timestamp ≥ `T` | 425 (Too Early) |
| 9 | The share decrypts with the center's key and the share-to-center label | 422 |
| 10 | Same custodian sent a different share before | 409 |
| - | Otherwise, or an identical resend | 200 `{"status": "stored"}` |

Other routes: `GET /health` (public, returns status, center address and server time) and `GET /status` (needs
`Authorization: Bearer <admin token>`; 403 if no token is configured, 401 if it is missing or wrong; returns incident
counters and per-paper share counts).

**Reconstruction** (`lib/center/reconstruct.js`): at least `k` shares received; latest block timestamp ≥ `T`;
decrypt `K1`; fetch the container by CID (50 MB cap); check `SHA-256(container) == H` from the contract **before**
any decryption; decrypt the shares; try `k`-subsets in lexicographic order (at most 200) until AES-GCM verifies.

## Contract interface

Defined in `contracts/ChronoSeal.sol` (Solidity 0.8.28, OpenZeppelin `AccessControl`).

**Roles.** `DEFAULT_ADMIN_ROLE` (given to the deployer; grants and revokes all roles), `OWNER_ROLE` (registers
papers), `CUSTODIAN_ROLE` (may be listed on papers), `CENTER_ROLE` (may be authorized for papers), `AUDITOR_ROLE`
(no write rights; for off-chain recognition only).

**Write functions**

| Function | Who | Reverts with |
| --- | --- | --- |
| `registerPaper(bytes32 paperId, string cid, bytes32 fileHash, uint64 releaseTime, uint8 threshold, address[] custodians)` | `OWNER_ROLE` | `paperId cannot be zero`, `paperId already registered`, `cid cannot be empty`, `fileHash cannot be zero`, `releaseTime must be in future`, `threshold must be at least 1`, `threshold cannot exceed custodian count`, `custodian count exceeds MAX_CUSTODIANS`, `custodian cannot be zero address`, `account lacks CUSTODIAN_ROLE`, `duplicate custodian in list` |
| `authorizeCenter(bytes32 paperId, address center, string publicKey, string endpoint)` | The paper's owner, before `T` | `paper does not exist`, `caller is not paper owner`, `releaseTime already reached`, `center cannot be zero address`, `account lacks CENTER_ROLE`, `publicKey cannot be empty`, `endpoint cannot be empty` |
| `revokeCenter(bytes32 paperId, address center)` | The paper's owner, before `T` | `paper does not exist`, `caller is not paper owner`, `releaseTime already reached`, `center not authorized` |
| `recordShareDelivery(bytes32 paperId, address center, bool success)` | A custodian listed on the paper, at or after `T` | `paper does not exist`, `caller not listed custodian`, `releaseTime not yet reached`, `target center not authorized`, `delivery already recorded` |

Every revert string starts with `ChronoSeal: `. Calling `authorizeCenter` again for an authorized center updates its
key and endpoint. Only a successful delivery blocks a second record for the same custodian and center.

**Read functions:** `getPaper(paperId)`, `getCustodians(paperId)`, `getAuthorizedCenters(paperId)`,
`getCenterInfo(paperId, center)` (public key, endpoint, authorized), `releaseTimeReached(paperId)` (all revert with
`paper does not exist` for an unknown id), the role constants and `MAX_CUSTODIANS`.

**Inherited from `AccessControl`:** `hasRole`, `getRoleAdmin`, `grantRole`, `revokeRole`,
`renounceRole(role, callerConfirmation)`, `supportsInterface`; custom errors
`AccessControlUnauthorizedAccount(account, neededRole)` and `AccessControlBadConfirmation()`.

**Events:** `PaperRegistered(paperId, owner, cid, fileHash, releaseTime, threshold, custodians)`,
`CenterAuthorized(paperId, center, publicKey, endpoint)`, `CenterRevoked(paperId, center)`,
`ShareDeliveryRecorded(paperId, custodian, center, success, timestamp)`, plus `RoleGranted`, `RoleRevoked` and
`RoleAdminChanged`.

## Limits and defaults

| Limit or default | Value | Defined in |
| --- | --- | --- |
| Custodians per paper `n` | at most 20 | `contracts/ChronoSeal.sol`, `lib/crypto/shamir.js`, `lib/owner/flow.js` |
| Threshold `k` | at least 2 in the scripts (library requirement); the contract alone accepts 1 | `lib/crypto/shamir.js`, `lib/owner/flow.js` |
| Key, IV and tag sizes | 32, 12 and 16 bytes | `lib/crypto/container.js` |
| RSA modulus | at least 2048 bits | `lib/crypto/rsa.js` |
| Paper size | 50 MB default, set by `maxPaperSizeBytes` | `lib/owner/flow.js` |
| Minimum lead time before `T` | 60 s default, set by `minLeadSeconds` | `lib/owner/flow.js` |
| Custodian poll interval | 2000 ms default | `lib/custodian/service.js` |
| Retry interval and retry window | 10 s and 600 s by default | `lib/custodian/service.js` |
| Push timeout and response cap | 5000 ms and 64 KiB | `lib/custodian/service.js`, `lib/custodian/client.js` |
| Parallel pushes per custodian | 10 | `lib/custodian/service.js` |
| Center request body | at most 64 KiB | `lib/center/service.js` |
| Center rate limit | 100 requests per 60 s per client IP | `lib/center/service.js` |
| Cached custodian list at the center | 60 s | `lib/center/service.js` |
| Subset-search attempts | at most 200 | `lib/center/reconstruct.js` |
| Container size accepted by the center | at most 50 MB | `lib/center/reconstruct.js` |
