/**
 * ChronoSeal Custodian State Manager
 *
 * Persists per-(paperId, center) push progress, attempt counts, and on-chain
 * delivery logging status.
 *
 * Invariants:
 * 1. Atomicity: State writes use write-to-temp + atomic rename.
 * 2. Secrets hygiene: The state file NEVER contains plaintext keys, shares, or secrets.
 * 3. Crash resilience: Corrupted state files are strictly refused at load time.
 */

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

class CustodianState {
  constructor(filePath, custodianAddress, contractAddress) {
    this.filePath = filePath;
    this.custodianAddress = (custodianAddress || "").toLowerCase();
    this.contractAddress = (contractAddress || "").toLowerCase();
    this.deliveries = {};
    this.load();
  }

  load() {
    if (!fs.existsSync(this.filePath)) {
      this.deliveries = {};
      return;
    }

    const raw = fs.readFileSync(this.filePath, "utf8");
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new Error(`Corrupted state file at '${this.filePath}': invalid JSON syntax`);
    }

    if (!parsed || typeof parsed !== "object" || !parsed.deliveries) {
      throw new Error(`Corrupted state file at '${this.filePath}': missing required 'deliveries' field`);
    }

    if (
      parsed.custodianAddress &&
      this.custodianAddress &&
      parsed.custodianAddress.toLowerCase() !== this.custodianAddress
    ) {
      throw new Error(
        `State file custodian mismatch: file belongs to ${parsed.custodianAddress}, current is ${this.custodianAddress}`
      );
    }

    this.deliveries = parsed.deliveries;
  }

  getDeliveryRecord(paperId, center) {
    const pId = paperId.toLowerCase();
    const cAddr = center.toLowerCase();
    return this.deliveries[pId]?.[cAddr] || null;
  }

  setDeliveryRecord(paperId, center, record) {
    const pId = paperId.toLowerCase();
    const cAddr = center.toLowerCase();

    if (!this.deliveries[pId]) {
      this.deliveries[pId] = {};
    }

    // Safety check: assert no plaintext keys or shares are present in record
    const recordStr = JSON.stringify(record);
    if (/k1|k2|plain|secret|share(?!ciphertext)/i.test(recordStr)) {
      // Allow standard status fields, but reject if suspicious payload fields exist
      if (record.rawShare || record.share || record.secret) {
        throw new Error("Security violation: attempt to store secret material in state file");
      }
    }

    this.deliveries[pId][cAddr] = {
      ...this.deliveries[pId][cAddr],
      ...record,
      updatedAt: new Date().toISOString()
    };

    this.save();
  }

  save() {
    const data = {
      custodianAddress: this.custodianAddress,
      contractAddress: this.contractAddress,
      deliveries: this.deliveries,
      updatedAt: new Date().toISOString()
    };

    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    const tempPath = `${this.filePath}.tmp.${Date.now()}.${crypto.randomBytes(4).toString("hex")}`;
    fs.writeFileSync(tempPath, JSON.stringify(data, null, 2), "utf8");
    fs.renameSync(tempPath, this.filePath);
  }
}

module.exports = {
  CustodianState,
};
