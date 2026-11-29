/**
 * ChronoSeal Exam Center State Manager
 *
 * Persists received shares, reconstruction status, and security incident counters.
 * All writes use atomic temporary-file creation and rename.
 *
 * CRITICAL HYGIENE RULE: Zero plaintext shares, zero private keys, and zero
 * AES keys (K, K1, K2) may ever be stored in the state file.
 */

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

class CenterStateManager {
  constructor(stateFilePath, centerAddress) {
    this.stateFilePath = stateFilePath;
    this.centerAddress = (centerAddress || "").toLowerCase();
    this.papers = new Map(); // paperIdLower -> { shares: Map(custodianLower -> shareObj), reconstructed: bool, ... }
    this.incidentCounters = {
      badSchema: 0,
      badSignature: 0,
      unauthorizedSigner: 0,
      earlyRejection: 0,
      decryptError: 0,
      conflict: 0,
      replay: 0,
      rateLimited: 0
    };
  }

  async load() {
    if (!fs.existsSync(this.stateFilePath)) {
      return;
    }

    let raw;
    try {
      raw = fs.readFileSync(this.stateFilePath, "utf8");
    } catch (err) {
      throw new Error(`Failed to read state file at '${this.stateFilePath}': ${err.message}`);
    }

    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new Error(`Corrupted center state file at '${this.stateFilePath}': invalid JSON`);
    }

    if (parsed.centerAddress && this.centerAddress && parsed.centerAddress.toLowerCase() !== this.centerAddress) {
      throw new Error(
        `State file address mismatch: expected '${this.centerAddress}', found '${parsed.centerAddress}'`
      );
    }

    if (parsed.incidentCounters && typeof parsed.incidentCounters === "object") {
      this.incidentCounters = { ...this.incidentCounters, ...parsed.incidentCounters };
    }

    if (parsed.papers && typeof parsed.papers === "object") {
      for (const [pId, pData] of Object.entries(parsed.papers)) {
        const pIdLower = pId.toLowerCase();
        const shareMap = new Map();
        if (pData.shares && typeof pData.shares === "object") {
          for (const [cAddr, sObj] of Object.entries(pData.shares)) {
            shareMap.set(cAddr.toLowerCase(), {
              custodian: sObj.custodian,
              shareCiphertext: sObj.shareCiphertext,
              receivedAt: sObj.receivedAt,
              blockTimestamp: sObj.blockTimestamp
            });
          }
        }

        this.papers.set(pIdLower, {
          shares: shareMap,
          reconstructed: Boolean(pData.reconstructed),
          reconstructedAt: pData.reconstructedAt || null,
          outputPath: pData.outputPath || null,
          successfulSubset: pData.successfulSubset || null
        });
      }
    }
  }

  async save() {
    const serializedPapers = {};
    for (const [pId, pData] of this.papers.entries()) {
      const serializedShares = {};
      for (const [cAddr, sObj] of pData.shares.entries()) {
        serializedShares[cAddr] = sObj;
      }
      serializedPapers[pId] = {
        shares: serializedShares,
        reconstructed: pData.reconstructed,
        reconstructedAt: pData.reconstructedAt,
        outputPath: pData.outputPath,
        successfulSubset: pData.successfulSubset || null
      };
    }

    const payload = {
      version: "1.0",
      centerAddress: this.centerAddress,
      updatedAt: new Date().toISOString(),
      incidentCounters: this.incidentCounters,
      papers: serializedPapers
    };

    const dir = path.dirname(this.stateFilePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    const tempPath = `${this.stateFilePath}.${crypto.randomBytes(8).toString("hex")}.tmp`;
    fs.writeFileSync(tempPath, JSON.stringify(payload, null, 2), "utf8");

    try {
      fs.chmodSync(tempPath, 0o600);
    } catch (e) {}

    fs.renameSync(tempPath, this.stateFilePath);
  }

  getPaper(paperId) {
    const pIdLower = paperId.toLowerCase();
    if (!this.papers.has(pIdLower)) {
      this.papers.set(pIdLower, {
        shares: new Map(),
        reconstructed: false,
        reconstructedAt: null,
        outputPath: null,
        successfulSubset: null
      });
    }
    return this.papers.get(pIdLower);
  }

  hasShare(paperId, custodian) {
    const p = this.getPaper(paperId);
    return p.shares.has(custodian.toLowerCase());
  }

  getShare(paperId, custodian) {
    const p = this.getPaper(paperId);
    return p.shares.get(custodian.toLowerCase()) || null;
  }

  getSharesForPaper(paperId) {
    const p = this.getPaper(paperId);
    return Array.from(p.shares.values());
  }

  recordShare(paperId, custodian, shareCiphertext, blockTimestamp) {
    const p = this.getPaper(paperId);
    const cLower = custodian.toLowerCase();
    const record = {
      custodian,
      shareCiphertext,
      receivedAt: Date.now(),
      blockTimestamp: Number(blockTimestamp) || 0
    };
    p.shares.set(cLower, record);
  }

  markReconstructed(paperId, outputPath, successfulSubset = null) {
    const p = this.getPaper(paperId);
    p.reconstructed = true;
    p.reconstructedAt = new Date().toISOString();
    p.outputPath = outputPath;
    p.successfulSubset = successfulSubset ? [...successfulSubset] : null;
  }

  incrementIncident(type) {
    if (Object.prototype.hasOwnProperty.call(this.incidentCounters, type)) {
      this.incidentCounters[type]++;
    }
  }
}

module.exports = {
  CenterStateManager
};

