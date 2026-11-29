/**
 * ChronoSeal Custodian Daemon Service
 *
 * Implements the core time-controlled push delivery loop:
 * 1. Watches consensus chain time (provider.getBlock("latest").timestamp).
 * 2. When chain time >= releaseTime T, retrieves authorized centers from ChronoSeal.sol.
 * 3. Skips any center currently lacking CENTER_ROLE.
 * 4. Decrypts held share package in-memory, re-encrypts to center's RSA public key
 *    with domain separation label "ChronoSeal/v1/share-to-center/" + paperId.
 * 5. POSTs EIP-191 signed payload to center endpoint with bounded retries & SSRF protection.
 * 6. Records delivery outcome on-chain via recordShareDelivery after final outcome.
 */

const fs = require("fs");
const path = require("path");
const { ethers } = require("ethers");
const { decryptWith, encryptTo } = require("../crypto/rsa");
const { zeroBuffer } = require("../crypto/keysplit");
const { CustodianState } = require("./state");
const { createSignedSharePayload, postShareToCenter } = require("./client");

class CustodianService {
  constructor(config) {
    this.signer = config.signer;
    this.rsaPrivateKeyPem = config.rsaPrivateKeyPem;
    this.contract = config.contract;
    this.packageDir = config.packageDir;
    this.stateFilePath = config.stateFilePath || path.join(config.packageDir, "custodian-state.json");

    this.pollIntervalMs = config.pollIntervalMs || 2000;
    this.minConfirmations = config.minConfirmations || 0;
    this.retryIntervalMs = config.retryIntervalMs || 10000;
    this.retryWindowMs = config.retryWindowMs || 600000; // 10 minutes default
    this.perCenterTimeoutMs = config.perCenterTimeoutMs || 5000;
    this.maxResponseBytes = config.maxResponseBytes || 65536;
    this.concurrency = config.concurrency || 10;
    this.allowPrivateNetworks = Boolean(config.allowPrivateNetworks);
    this.allowHttp = Boolean(config.allowHttp);

    this.custodianAddress = null;
    this.contractAddress = null;
    this.chainId = null;
    this.state = null;
    this.packages = new Map(); // paperId -> packageData

    this.isRunning = false;
    this.pollTimer = null;
    this.activePushes = 0;
  }

  async init() {
    this.custodianAddress = await this.signer.getAddress();
    this.contractAddress = await this.contract.getAddress();
    const network = await this.signer.provider.getNetwork();
    this.chainId = network.chainId;

    this.state = new CustodianState(this.stateFilePath, this.custodianAddress, this.contractAddress);

    // Verify packages in packageDir
    if (!fs.existsSync(this.packageDir)) {
      throw new Error(`Package directory '${this.packageDir}' does not exist`);
    }

    const getAllJsonFiles = (dir) => {
      let results = [];
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (entry.name !== "node_modules" && entry.name !== ".git") {
            results = results.concat(getAllJsonFiles(fullPath));
          }
        } else if (entry.isFile() && entry.name.endsWith(".json") && !entry.name.includes("state")) {
          results.push(fullPath);
        }
      }
      return results;
    };

    const files = getAllJsonFiles(this.packageDir);

    for (const fullPath of files) {
      let raw;
      try {
        raw = fs.readFileSync(fullPath, "utf8");
      } catch (err) {
        continue;
      }
      let pkg;
      try {
        pkg = JSON.parse(raw);
      } catch (err) {
        continue; // skip non-package json
      }

      // Check if package belongs to this custodian
      const custAddr = pkg.custodian || pkg.custodianAddress;
      if (
        custAddr &&
        custAddr.toLowerCase() === this.custodianAddress.toLowerCase() &&
        pkg.encryptedShare &&
        pkg.paperId
      ) {
        await this._verifyAndRegisterPackage(pkg, fullPath);
      }
    }

    return {
      custodianAddress: this.custodianAddress,
      trackedPapers: Array.from(this.packages.keys()),
    };
  }

  async _verifyAndRegisterPackage(pkg, filePath) {
    const { paperId, encryptedShare } = pkg;
    if (!paperId || !encryptedShare) {
      throw new Error(`Invalid custodian package at '${filePath}': missing paperId or encryptedShare`);
    }

    // 1. Verify on-chain existence and custodianship
    let paper;
    try {
      paper = await this.contract.getPaper(paperId);
    } catch (err) {
      throw new Error(`Package verification failed: Paper ${paperId} does not exist on-chain (${err.message})`);
    }

    if (!paper.active) {
      throw new Error(`Package verification failed: Paper ${paperId} is inactive on-chain`);
    }

    const listedCustodians = await this.contract.getCustodians(paperId);
    const isListed = listedCustodians.some((c) => c.toLowerCase() === this.custodianAddress.toLowerCase());
    if (!isListed) {
      throw new Error(`Package verification failed: Custodian ${this.custodianAddress} is not listed on paper ${paperId}`);
    }

    // 2. Dry-run decryption test to verify RSA key matches
    const label = Buffer.concat([
      Buffer.from("ChronoSeal/v1/custodian-share/", "utf8"),
      Buffer.from(paperId.replace(/^0x/, ""), "hex")
    ]);
    const ciphertextBuf = Buffer.from(encryptedShare, "base64");

    let decryptedShare;
    try {
      decryptedShare = decryptWith(this.rsaPrivateKeyPem, ciphertextBuf, label);
    } catch (err) {
      throw new Error(`Package verification failed: Cannot decrypt share package for paper ${paperId} with custodian RSA key (${err.message})`);
    }

    // Immediate zeroization of test plaintext buffer
    zeroBuffer(decryptedShare);

    this.packages.set(paperId.toLowerCase(), {
      paperId,
      pkg,
      releaseTime: Number(paper.releaseTime),
      filePath,
      label,
      ciphertextBuf
    });
  }

  async tick(nowMs = Date.now()) {
    // 1. Read provider.getBlock("latest") - the SERVICE clock is never used for release decision
    let latestBlock;
    try {
      latestBlock = await this.signer.provider.getBlock("latest");
    } catch (err) {
      // RPC error / network glitch: log and safely back off without crashing
      return { status: "rpc_error", error: err.message };
    }

    if (!latestBlock) {
      return { status: "no_block" };
    }

    const currentChainTime = Number(latestBlock.timestamp);
    const results = [];

    // 2. Process each tracked paper
    for (const [pIdLower, paperData] of this.packages.entries()) {
      if (currentChainTime < paperData.releaseTime) {
        // Release time T not yet reached
        continue;
      }

      // Exactly T counts as reached
      const paperResults = await this._processPaperAtReleaseTime(paperData, currentChainTime, nowMs);
      results.push({ paperId: paperData.paperId, results: paperResults });
    }

    return {
      status: "ok",
      blockTimestamp: currentChainTime,
      results
    };
  }

  async _processPaperAtReleaseTime(paperData, currentChainTime, nowMs) {
    const { paperId, ciphertextBuf, label } = paperData;
    const paperResults = [];

    // 1. Fetch authorized centers
    let centerAddresses;
    try {
      centerAddresses = await this.contract.getAuthorizedCenters(paperId);
    } catch (err) {
      return [{ error: `Failed to fetch authorized centers for ${paperId}: ${err.message}` }];
    }

    const CENTER_ROLE = await this.contract.CENTER_ROLE();

    // Semaphore / worker queue for concurrency control
    const queue = [...centerAddresses];
    const workers = [];
    const concurrencyLimit = Math.min(this.concurrency, queue.length || 1);

    const runWorker = async () => {
      while (queue.length > 0) {
        const center = queue.shift();
        if (!center) break;

        const res = await this._processCenterDelivery(
          paperId,
          center,
          paperData,
          CENTER_ROLE,
          currentChainTime,
          nowMs
        );
        paperResults.push(res);
      }
    };

    for (let i = 0; i < concurrencyLimit; i++) {
      workers.push(runWorker());
    }

    await Promise.all(workers);
    return paperResults;
  }

  async _processCenterDelivery(paperId, center, paperData, CENTER_ROLE, currentChainTime, nowMs) {
    const centerNorm = center.toLowerCase();
    const existing = this.state.getDeliveryRecord(paperId, centerNorm);

    // Rule: Never resend to a center marked success
    if (existing && existing.status === "success") {
      // If delivery succeeded but on-chain logging was interrupted, retry on-chain record
      if (!existing.recordedOnChain) {
        await this._attemptOnChainRecord(paperId, center, true);
      }
      return { center, status: "already_success" };
    }

    // Check if previously failed and retry window expired
    if (existing && existing.status === "failed") {
      return { center, status: "permanently_failed" };
    }

    // Check retry interval backoff
    if (existing && existing.lastAttemptTime) {
      const elapsed = nowMs - existing.lastAttemptTime;
      if (elapsed < this.retryIntervalMs) {
        return { center, status: "backoff_waiting", remainingMs: this.retryIntervalMs - elapsed };
      }

      // Check if retry window has expired
      const totalElapsed = nowMs - (existing.firstAttemptTime || existing.lastAttemptTime);
      if (totalElapsed >= this.retryWindowMs) {
        this.state.setDeliveryRecord(paperId, centerNorm, {
          status: "failed",
          lastError: "Retry window expired"
        });
        await this._attemptOnChainRecord(paperId, center, false);
        return { center, status: "window_expired" };
      }
    }

    // 2. Fetch center info and verify CENTER_ROLE
    let centerInfo;
    try {
      centerInfo = await this.contract.getCenterInfo(paperId, center);
    } catch (err) {
      return { center, status: "error", error: `getCenterInfo failed: ${err.message}` };
    }

    if (!centerInfo.authorized) {
      return { center, status: "revoked_or_not_authorized" };
    }

    const hasRole = await this.contract.hasRole(CENTER_ROLE, center);
    if (!hasRole) {
      // Decision: a center that lost CENTER_ROLE gets nothing; skip, log, and record locally
      this.state.setDeliveryRecord(paperId, centerNorm, {
        status: "skipped_lacks_role",
        lastError: "Center lacks CENTER_ROLE"
      });
      return { center, status: "skipped_lacks_role" };
    }

    // 3. Decrypt own share in-memory & re-encrypt to center's public key
    let plaintextShare;
    let shareToCenterCiphertext;
    try {
      plaintextShare = decryptWith(this.rsaPrivateKeyPem, paperData.ciphertextBuf, paperData.label);

      // Re-encrypt share with RSA-OAEP to center's public key
      const centerLabel = Buffer.concat([
        Buffer.from("ChronoSeal/v1/share-to-center/", "utf8"),
        Buffer.from(paperId.replace(/^0x/, ""), "hex")
      ]);
      shareToCenterCiphertext = encryptTo(centerInfo.publicKey, plaintextShare, centerLabel);
    } catch (err) {
      return { center, status: "crypto_error", error: err.message };
    } finally {
      if (plaintextShare) {
        zeroBuffer(plaintextShare); // Zero intermediate plaintext share immediately
      }
    }

    // 4. Construct EIP-191 signed wire payload
    const payload = await createSignedSharePayload(
      this.signer,
      this.chainId,
      this.contractAddress,
      paperId,
      center,
      shareToCenterCiphertext.toString("base64"),
      currentChainTime
    );

    // 5. Update state to pending before POST
    const attempts = (existing?.attempts || 0) + 1;
    const firstAttemptTime = existing?.firstAttemptTime || nowMs;

    this.state.setDeliveryRecord(paperId, centerNorm, {
      status: "pending",
      attempts,
      firstAttemptTime,
      lastAttemptTime: nowMs,
      endpoint: centerInfo.endpoint
    });

    // 6. Execute POST delivery to center
    try {
      this.activePushes++;
      await postShareToCenter(centerInfo.endpoint, payload, {
        timeoutMs: this.perCenterTimeoutMs,
        maxResponseBytes: this.maxResponseBytes,
        allowHttp: this.allowHttp,
        allowPrivateNetworks: this.allowPrivateNetworks
      });

      // Delivery succeeded
      this.state.setDeliveryRecord(paperId, centerNorm, {
        status: "success",
        lastError: null
      });

      // Attempt on-chain delivery record
      await this._attemptOnChainRecord(paperId, center, true);

      return { center, status: "success", attempts };
    } catch (pushErr) {
      const isWindowExpired = (nowMs - firstAttemptTime) >= this.retryWindowMs;
      const finalStatus = isWindowExpired ? "failed" : "pending";

      this.state.setDeliveryRecord(paperId, centerNorm, {
        status: finalStatus,
        lastError: pushErr.message
      });

      if (isWindowExpired) {
        await this._attemptOnChainRecord(paperId, center, false);
      }

      return {
        center,
        status: finalStatus === "failed" ? "failed_window_expired" : "push_failed_retry_scheduled",
        attempts,
        error: pushErr.message
      };
    } finally {
      this.activePushes--;
    }
  }

  async _attemptOnChainRecord(paperId, center, success) {
    const centerNorm = center.toLowerCase();
    try {
      const tx = await this.contract.connect(this.signer).recordShareDelivery(paperId, center, success);
      const receipt = await tx.wait();

      this.state.setDeliveryRecord(paperId, centerNorm, {
        recordedOnChain: true,
        recordedTxHash: receipt.hash,
        recordedSuccess: success
      });
      return receipt;
    } catch (txErr) {
      // Contract might have already recorded success, or caller lacks role
      // A failed on-chain record must never crash the service and is retried separately
      this.state.setDeliveryRecord(paperId, centerNorm, {
        recordedOnChain: false,
        onChainError: txErr.message
      });
      return null;
    }
  }

  start() {
    if (this.isRunning) return;
    this.isRunning = true;

    const poll = async () => {
      if (!this.isRunning) return;
      try {
        await this.tick();
      } catch (err) {
        console.error("Custodian polling tick error:", err.message);
      }

      if (this.isRunning) {
        this.pollTimer = setTimeout(poll, this.pollIntervalMs);
      }
    };

    poll();
  }

  async stop() {
    this.isRunning = false;
    if (this.pollTimer) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }

    // Wait for in-flight pushes to complete
    let waitCount = 0;
    while (this.activePushes > 0 && waitCount < 50) {
      await new Promise((r) => setTimeout(r, 100));
      waitCount++;
    }

    if (this.state) {
      this.state.save();
    }
  }
}

module.exports = {
  CustodianService,
};
