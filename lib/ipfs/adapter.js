/**
 * Base interface for IPFS storage adapters in ChronoSeal.
 */
class IpfsAdapter {
  /**
   * Adds binary payload to IPFS.
   * @param {Buffer} bytes 
   * @returns {Promise<string>} Content Identifier (CID)
   */
  async add(bytes) {
    throw new Error("IpfsAdapter: add(bytes) not implemented");
  }

  /**
   * Retrieves binary payload from IPFS by CID.
   * @param {string} cid 
   * @returns {Promise<Buffer>} Binary payload
   */
  async get(cid) {
    throw new Error("IpfsAdapter: get(cid) not implemented");
  }
}

module.exports = {
  IpfsAdapter,
};

