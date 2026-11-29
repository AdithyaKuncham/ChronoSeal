const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { IpfsAdapter } = require("./adapter");

/**
 * Mock IPFS adapter for local offline testing and CI.
 * Content-addressed, files persisted to a local directory, CIDs prefixed with "MOCK-".
 * 
 * [TEST DOUBLE - NOT A DECENTRALIZED STORAGE NODE]
 */
class MockIpfsAdapter extends IpfsAdapter {
  /**
   * @param {string} [storageDir] Directory to store content-addressed mock files.
   */
  constructor(storageDir) {
    super();
    this.storageDir = storageDir || path.resolve(__dirname, "../../out/mock-ipfs");
    if (!fs.existsSync(this.storageDir)) {
      fs.mkdirSync(this.storageDir, { recursive: true });
    }
  }

  /**
   * Computes deterministic content-addressed mock CID.
   * @param {Buffer} bytes 
   * @returns {string} MOCK-<sha256-hex>
   */
  computeCid(bytes) {
    const hash = crypto.createHash("sha256").update(bytes).digest("hex");
    return `MOCK-${hash}`;
  }

  /**
   * Stores binary payload to local content-addressed store.
   * @param {Buffer|string} bytes 
   * @returns {Promise<string>}
   */
  async add(bytes) {
    const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
    const cid = this.computeCid(buf);
    const filePath = path.join(this.storageDir, `${cid}.bin`);
    fs.writeFileSync(filePath, buf);
    return cid;
  }

  /**
   * Retrieves binary payload from local store by CID.
   * @param {string} cid 
   * @returns {Promise<Buffer>}
   */
  async get(cid) {
    if (!cid || typeof cid !== "string") {
      throw new Error("ChronoSeal [MOCK-IPFS]: CID must be a non-empty string");
    }
    const filePath = path.join(this.storageDir, `${cid}.bin`);
    if (!fs.existsSync(filePath)) {
      throw new Error(`ChronoSeal [MOCK-IPFS]: CID not found in local mock store: ${cid}`);
    }
    return fs.readFileSync(filePath);
  }
}

module.exports = {
  MockIpfsAdapter,
};

