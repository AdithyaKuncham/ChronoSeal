const { IpfsAdapter } = require("./adapter");

/**
 * Real IPFS storage adapter connecting to a Kubo RPC API node (e.g. Kubo daemon at http://127.0.0.1:5001).
 * Uses the modern ESM package 'kubo-rpc-client' loaded via dynamic import.
 */
class KuboIpfsAdapter extends IpfsAdapter {
  /**
   * @param {string|object} [options] Connection string URL or configuration object.
   */
  constructor(options = "http://127.0.0.1:5001") {
    super();
    this.options = options;
    this._client = null;
  }

  /**
   * Lazily loads the Kubo RPC client via dynamic ESM import.
   * @returns {Promise<any>}
   */
  async getClient() {
    if (!this._client) {
      const { create } = await import("kubo-rpc-client");
      this._client = create(this.options);
    }
    return this._client;
  }

  /**
   * Checks whether the target Kubo daemon is online and responsive.
   * @returns {Promise<boolean>}
   */
  async isAvailable() {
    try {
      const client = await this.getClient();
      // Fast identity query to test RPC responsiveness
      await client.id();
      return true;
    } catch (err) {
      return false;
    }
  }

  /**
   * Pins binary payload to the Kubo IPFS daemon.
   * @param {Buffer|string} bytes
   * @param {object} [addOptions] Extra kubo-rpc-client add options (e.g. chunker, cidVersion, rawLeaves).
   *   Defaults to { pin: true }, which is what the owner flow has always used.
   * @returns {Promise<string>} IPFS CID string (e.g., Qm... or bafy...)
   */
  async add(bytes, addOptions = {}) {
    const client = await this.getClient();
    const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
    try {
      const result = await client.add(buf, { pin: true, ...addOptions });
      return result.cid.toString();
    } catch (err) {
      throw new Error(`ChronoSeal [Kubo IPFS]: Failed to add file to IPFS node: ${err.message}`);
    }
  }

  /**
   * Retrieves and concatenates chunked payload from IPFS by CID.
   * @param {string} cid 
   * @returns {Promise<Buffer>}
   */
  async get(cid) {
    const client = await this.getClient();
    try {
      const chunks = [];
      for await (const chunk of client.cat(cid)) {
        chunks.push(chunk);
      }
      return Buffer.concat(chunks);
    } catch (err) {
      throw new Error(`ChronoSeal [Kubo IPFS]: Failed to retrieve CID ${cid} from IPFS: ${err.message}`);
    }
  }
}

module.exports = {
  KuboIpfsAdapter,
};

