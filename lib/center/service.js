/**
 * ChronoSeal Exam Center Receiver Service (Phase 5)
 *
 * Implements Feature F8 (receiver side) and Feature F9 (hash integrity):
 * 1. POST /receive-share:
 *    - Schema & size validation (400, 413, 429)
 *    - On-chain paper verification (404)
 *    - Center authorization check (403)
 *    - EIP-191 domain-separated signature validation (401, 403)
 *    - Chain time gating: latestBlock.timestamp >= T (425)
 *    - RSA-OAEP decryptability dry-run (422)
 *    - Idempotency & conflict detection (200 on exact/re-encrypted identical, 409 on conflict)
 *    - Atomic encrypted state persistence
 *    - Response: strictly unsigned {"status":"stored"}
 * 2. GET /health:
 *    - Public healthcheck (200)
 * 3. GET /status:
 *    - Constant-time admin token validation (401)
 *    - Metadata status reporting (never leaks secrets)
 */

const express = require("express");
const crypto = require("crypto");
const { ethers } = require("ethers");
const { CenterStateManager } = require("./state");
const { reconstructPaper } = require("./reconstruct");
const { verifySharePayload } = require("../custodian/client");
const { encryptTo, decryptWith } = require("../crypto/rsa");
const { zeroBuffer } = require("../crypto/keysplit");

class CenterService {
  constructor(options = {}) {
    const {
      centerAddress,
      rsaPrivateKeyPem,
      contract,
      stateFilePath,
      adminToken,
      centerK1Package,
      ipfs,
      configuredPaperId,
      validateOnStartup = false,
      maxBodyBytes = 65536,
      rateLimitWindowMs = 60000,
      maxRequestsPerWindow = 100,
      custodianCacheTtlMs = 60000
    } = options;

    if (!centerAddress) throw new Error("CenterService: missing centerAddress");
    if (!rsaPrivateKeyPem) throw new Error("CenterService: missing rsaPrivateKeyPem");
    if (!contract) throw new Error("CenterService: missing contract");
    if (!stateFilePath) throw new Error("CenterService: missing stateFilePath");

    this.centerAddress = centerAddress.toLowerCase();
    this.rsaPrivateKeyPem = rsaPrivateKeyPem;
    this.contract = contract;
    this.stateFilePath = stateFilePath;
    this.adminToken = adminToken || null;
    this.centerK1Package = centerK1Package || null;
    this.ipfs = ipfs || null;
    this.configuredPaperId = configuredPaperId || null;
    this.validateOnStartup = Boolean(validateOnStartup);

    this.maxBodyBytes = maxBodyBytes;
    this.rateLimitWindowMs = rateLimitWindowMs;
    this.maxRequestsPerWindow = maxRequestsPerWindow;
    this.custodianCacheTtlMs = custodianCacheTtlMs;

    this.state = new CenterStateManager(this.stateFilePath, this.centerAddress);
    this.app = null;
    this.server = null;

    // Cache: paperId -> { custodians: string[], fetchedAt: number }
    this.custodianCache = new Map();
    // Rate limiter: ip -> { count: number, windowStart: number }
    this.rateLimits = new Map();
  }

  async init() {
    await this.state.load();

    // Startup sanity validation (verifies CENTER_ROLE, RSA key matching, and paper authorization)
    if (this.validateOnStartup) {
      const centerRole = await this.contract.CENTER_ROLE();
      const hasCenterRole = await this.contract.hasRole(centerRole, this.centerAddress);
      if (!hasCenterRole) {
        throw new Error(`CenterService startup validation failed: address '${this.centerAddress}' lacks CENTER_ROLE`);
      }

      const paperToCheck = this.configuredPaperId || (this.centerK1Package && this.centerK1Package.paperId);
      if (paperToCheck) {
        let centerInfo;
        try {
          centerInfo = await this.contract.getCenterInfo(paperToCheck, this.centerAddress);
        } catch (err) {
          throw new Error(`CenterService startup validation failed: failed querying center info for paper ${paperToCheck} (${err.message})`);
        }

        if (!centerInfo.authorized) {
          throw new Error(`CenterService startup validation failed: center '${this.centerAddress}' is not authorized for paper ${paperToCheck}`);
        }

        // Verify RSA private key corresponds to on-chain registered public key
        if (centerInfo.publicKey) {
          const testMsg = Buffer.from("ChronoSeal-Key-Match-Check", "utf8");
          try {
            const enc = encryptTo(centerInfo.publicKey, testMsg);
            const dec = decryptWith(this.rsaPrivateKeyPem, enc);
            if (!dec.equals(testMsg)) {
              throw new Error("mismatch");
            }
          } catch (err) {
            throw new Error(`CenterService startup validation failed: local RSA key does not match on-chain registered public key for paper ${paperToCheck}`);
          }
        }

        // Verify centerK1Package paperId matches configuredPaperId if both provided
        if (this.centerK1Package && this.configuredPaperId && this.centerK1Package.paperId !== this.configuredPaperId) {
          throw new Error(`CenterService startup validation failed: configured K1 package paperId (${this.centerK1Package.paperId}) does not match configuredPaperId (${this.configuredPaperId})`);
        }

        // Verify local RSA key decrypts K1 package (dry run, then zero buffer)
        if (this.centerK1Package && (this.centerK1Package.encryptedK1 || this.centerK1Package.k1Ciphertext)) {
          const encK1 = this.centerK1Package.encryptedK1 || this.centerK1Package.k1Ciphertext;
          const k1Label = Buffer.concat([
            Buffer.from("ChronoSeal/v1/center-k1/", "utf8"),
            Buffer.from(paperToCheck.replace(/^0x/, ""), "hex")
          ]);
          let testK1;
          try {
            testK1 = decryptWith(this.rsaPrivateKeyPem, Buffer.from(encK1, "base64"), k1Label);
            zeroBuffer(testK1);
          } catch (err) {
            throw new Error(`CenterService startup validation failed: failed to decrypt K1 package with local RSA key for paper ${paperToCheck} (${err.message})`);
          }
        }

        // Verify local CID and hash match on-chain paper metadata
        const localCid = this.centerK1Package?.ipfsCid || this.centerK1Package?.cid || this.localCid;
        const localHash = this.centerK1Package?.sha256Hash || this.centerK1Package?.fileHash || this.localHash;
        if (localCid || localHash) {
          let onChainPaper;
          try {
            onChainPaper = await this.contract.getPaper(paperToCheck);
          } catch (err) {
            throw new Error(`CenterService startup validation failed: failed querying on-chain paper ${paperToCheck} (${err.message})`);
          }
          if (localCid && onChainPaper.cid && localCid !== onChainPaper.cid) {
            throw new Error(`CenterService startup validation failed: local CID (${localCid}) does not match on-chain CID (${onChainPaper.cid}) for paper ${paperToCheck}`);
          }
          if (localHash && onChainPaper.fileHash && localHash.toLowerCase() !== onChainPaper.fileHash.toLowerCase()) {
            throw new Error(`CenterService startup validation failed: local file hash (${localHash}) does not match on-chain file hash (${onChainPaper.fileHash}) for paper ${paperToCheck}`);
          }
        }
      }
    }

    this._buildApp();
  }

  _checkRateLimit(ip) {
    const now = Date.now();
    let entry = this.rateLimits.get(ip);
    if (!entry || now - entry.windowStart > this.rateLimitWindowMs) {
      entry = { count: 1, windowStart: now };
      this.rateLimits.set(ip, entry);
      return true;
    }

    if (entry.count >= this.maxRequestsPerWindow) {
      this.state.incrementIncident("rateLimited");
      return false;
    }

    entry.count++;
    return true;
  }

  async _getCachedCustodians(paperId) {
    const now = Date.now();
    const cached = this.custodianCache.get(paperId.toLowerCase());
    if (cached && now - cached.fetchedAt < this.custodianCacheTtlMs) {
      return cached.custodians;
    }

    const listed = await this.contract.getCustodians(paperId);
    const normalized = listed.map((c) => c.toLowerCase());
    this.custodianCache.set(paperId.toLowerCase(), {
      custodians: normalized,
      fetchedAt: now
    });
    return normalized;
  }

  _buildApp() {
    const app = express();
    app.disable("x-powered-by");

    // Rate limiting middleware
    app.use((req, res, next) => {
      const clientIp = req.ip || req.socket.remoteAddress || "127.0.0.1";
      if (!this._checkRateLimit(clientIp)) {
        return res.status(429).json({ error: "Too Many Requests" });
      }
      next();
    });

    // Custom raw JSON body parser enforcing maxBodyBytes
    app.use((req, res, next) => {
      if (req.method === "POST" && req.path === "/receive-share") {
        const contentType = req.headers["content-type"] || "";
        if (!contentType.toLowerCase().includes("application/json")) {
          return res.status(400).json({ error: "Bad Request: Content-Type must be application/json" });
        }
      }

      let received = 0;
      let exceeded = false;
      const chunks = [];

      req.on("data", (chunk) => {
        if (exceeded) return;
        received += chunk.length;
        if (received > this.maxBodyBytes) {
          exceeded = true;
          req.pause();
          res.setHeader("Connection", "close");
          res.status(413).json({ error: "Payload Too Large: Exceeds 64 KB limit" });
          return;
        }
        chunks.push(chunk);
      });

      req.on("end", () => {
        if (res.headersSent || exceeded) return;
        const raw = Buffer.concat(chunks).toString("utf8");
        if (!raw.trim()) {
          req.body = {};
          return next();
        }
        try {
          req.body = JSON.parse(raw);
          next();
        } catch (e) {
          this.state.incrementIncident("badSchema");
          return res.status(400).json({ error: "Bad Request: Malformed JSON" });
        }
      });
    });

    // -----------------------------------------------------------------------
    // GET /health (Public)
    // -----------------------------------------------------------------------
    app.get("/health", (req, res) => {
      res.status(200).json({
        status: "ok",
        center: this.centerAddress,
        timestamp: Date.now()
      });
    });

    // -----------------------------------------------------------------------
    // GET /status (Admin - Constant Time Token Check)
    // -----------------------------------------------------------------------
    app.get("/status", async (req, res) => {
      if (!this.adminToken) {
        return res.status(403).json({ error: "Admin status endpoint disabled (no token configured)" });
      }

      const authHeader = req.headers.authorization || "";
      const prefix = "Bearer ";
      if (!authHeader.startsWith(prefix)) {
        return res.status(401).json({ error: "Unauthorized: Missing Bearer token" });
      }

      const tokenProvided = authHeader.slice(prefix.length).trim();
      const tokenExpected = this.adminToken;

      const bufA = Buffer.from(tokenProvided, "utf8");
      const bufB = Buffer.from(tokenExpected, "utf8");

      let authorized = false;
      if (bufA.length === bufB.length) {
        authorized = crypto.timingSafeEqual(bufA, bufB);
      }

      if (!authorized) {
        return res.status(401).json({ error: "Unauthorized: Invalid admin token" });
      }

      const trackedPapers = [];
      for (const [pId, pData] of this.state.papers.entries()) {
        let threshold = 0;
        let releaseTime = 0;
        try {
          const onChain = await this.contract.getPaper(pId);
          threshold = Number(onChain.threshold);
          releaseTime = Number(onChain.releaseTime);
        } catch (e) {}

        trackedPapers.push({
          paperId: pId,
          sharesReceived: pData.shares.size,
          threshold,
          releaseTime,
          reconstructed: pData.reconstructed,
          reconstructedAt: pData.reconstructedAt
        });
      }

      res.status(200).json({
        status: "ok",
        centerAddress: this.centerAddress,
        incidentCounters: this.state.incidentCounters,
        trackedPapers
      });
    });

    // -----------------------------------------------------------------------
    // POST /receive-share (Feature F8 Receiver Side)
    // -----------------------------------------------------------------------
    app.post("/receive-share", async (req, res) => {
      const payload = req.body;

      // 1. Schema Validation
      if (
        !payload ||
        typeof payload !== "object" ||
        payload.version !== "1.0" ||
        !payload.paperId ||
        typeof payload.paperId !== "string" ||
        !payload.custodian ||
        !ethers.isAddress(payload.custodian) ||
        !payload.center ||
        !ethers.isAddress(payload.center) ||
        !payload.shareCiphertext ||
        typeof payload.shareCiphertext !== "string" ||
        typeof payload.sentAtBlockTimestamp !== "number" ||
        !payload.signature ||
        typeof payload.signature !== "string"
      ) {
        this.state.incrementIncident("badSchema");
        return res.status(400).json({ error: "Bad Request: Invalid share payload schema" });
      }

      const { paperId, custodian, center, shareCiphertext, sentAtBlockTimestamp } = payload;
      const paperIdLower = paperId.toLowerCase();
      const custLower = custodian.toLowerCase();
      const centerLower = center.toLowerCase();

      // 2. Validate Target Center
      if (centerLower !== this.centerAddress) {
        this.state.incrementIncident("badSchema");
        return res.status(403).json({ error: "Forbidden: Payload center does not match this exam center" });
      }

      // 3. On-Chain Paper Existence & Center Authorization
      let onChainPaper;
      try {
        onChainPaper = await this.contract.getPaper(paperId);
      } catch (err) {
        return res.status(404).json({ error: `Not Found: Paper ${paperId} does not exist on-chain` });
      }

      if (!onChainPaper.active) {
        return res.status(404).json({ error: `Not Found: Paper ${paperId} is inactive on-chain` });
      }

      let centerInfo;
      try {
        centerInfo = await this.contract.getCenterInfo(paperId, this.centerAddress);
      } catch (err) {
        return res.status(403).json({ error: "Forbidden: Center lookup failed" });
      }

      if (!centerInfo.authorized) {
        return res.status(403).json({ error: "Forbidden: Center is not authorized on this paper" });
      }

      // 4. EIP-191 Signature Verification & Custodian Role Check
      const provider = this.contract.runner?.provider || this.contract.provider;
      const network = await provider.getNetwork();
      const contractAddress = await this.contract.getAddress();

      let verifyResult;
      try {
        verifyResult = verifySharePayload(payload, network.chainId, contractAddress);
      } catch (err) {
        this.state.incrementIncident("badSignature");
        return res.status(401).json({ error: `Unauthorized: ${err.message}` });
      }

      const signerAddress = verifyResult.custodian || verifyResult.signer;
      if (!verifyResult.verified || signerAddress.toLowerCase() !== custLower) {
        this.state.incrementIncident("badSignature");
        return res.status(401).json({ error: "Unauthorized: Signature does not match claimed custodian" });
      }

      // Verify signer holds CUSTODIAN_ROLE and is listed on the paper
      const custodianRole = await this.contract.CUSTODIAN_ROLE();
      const holdsRole = await this.contract.hasRole(custodianRole, custLower);
      const listedCustodians = await this._getCachedCustodians(paperId);
      const isListed = listedCustodians.includes(custLower);

      if (!holdsRole || !isListed) {
        this.state.incrementIncident("unauthorizedSigner");
        return res.status(403).json({ error: "Forbidden: Signer is not an authorized custodian on paper" });
      }

      // Check per-paper share cap: cannot store more unique shares than authorized custodians
      const existingShares = this.state.getSharesForPaper(paperId);
      const existingForCust = this.state.getShare(paperId, custLower);
      if (!existingForCust && existingShares.length >= listedCustodians.length) {
        return res.status(400).json({ error: "Bad Request: Per-paper share cap reached" });
      }

      // 5. Release Time Gating Check (latestBlock.timestamp >= T)
      const latestBlock = await provider.getBlock("latest");
      const releaseTime = Number(onChainPaper.releaseTime);
      if (latestBlock.timestamp < releaseTime) {
        this.state.incrementIncident("earlyRejection");
        return res.status(425).json({
          error: "Too Early: Release time T not yet reached on-chain",
          chainTimestamp: latestBlock.timestamp,
          releaseTime
        });
      }

      // 6. Decryptability Check (Dry-run RSA-OAEP with center private key)
      const paperIdBuf = Buffer.from(paperId.replace(/^0x/, ""), "hex");
      const shareLabel = Buffer.concat([
        Buffer.from("ChronoSeal/v1/share-to-center/", "utf8"),
        paperIdBuf
      ]);
      let decryptedShareBuf;
      try {
        decryptedShareBuf = decryptWith(
          this.rsaPrivateKeyPem,
          Buffer.from(shareCiphertext, "base64"),
          shareLabel
        );
      } catch (err) {
        this.state.incrementIncident("decryptError");
        return res.status(422).json({
          error: "Unprocessable Entity: Unable to decrypt share ciphertext with center RSA private key"
        });
      }

      const incomingShareStr = decryptedShareBuf.toString("utf8").trim();
      zeroBuffer(decryptedShareBuf);

      // 7. Idempotency & Conflict Resolution
      const existing = this.state.getShare(paperId, custLower);
      if (existing) {
        if (existing.shareCiphertext === shareCiphertext) {
          // Exact duplicate retransmission
          return res.status(200).json({ status: "stored" });
        }

        // Re-encrypted duplicate check: decrypt existing ciphertext to compare plaintexts
        let existingShareBuf;
        try {
          existingShareBuf = decryptWith(
            this.rsaPrivateKeyPem,
            Buffer.from(existing.shareCiphertext, "base64"),
            shareLabel
          );
          const existingShareStr = existingShareBuf.toString("utf8").trim();
          zeroBuffer(existingShareBuf);

          if (existingShareStr === incomingShareStr) {
            // Re-encrypted identical share: accept idempotently without overwriting
            return res.status(200).json({ status: "stored" });
          } else {
            // Conflicting share from same custodian!
            this.state.incrementIncident("conflict");
            return res.status(409).json({
              error: "Conflict: Conflicting share received for custodian already on file"
            });
          }
        } catch (e) {
          // If existing share was corrupted, overwrite with valid new share
        }
      }

      // 8. Atomic Encrypted State Persistence
      this.state.recordShare(paperId, custLower, shareCiphertext, sentAtBlockTimestamp);
      await this.state.save();

      // Return strictly unsigned response
      return res.status(200).json({ status: "stored" });
    });

    this.app = app;
  }

  async start(port = 0, host = "127.0.0.1") {
    if (!this.app) {
      await this.init();
    }
    return new Promise((resolve) => {
      this.server = this.app.listen(port, host, () => {
        const addr = this.server.address();
        resolve(addr.port);
      });
      // Harden server with HTTP headers and request timeouts
      this.server.headersTimeout = 10000;
      this.server.requestTimeout = 30000;
    });
  }

  async stop() {
    if (this.server) {
      await new Promise((resolve) => this.server.close(resolve));
      this.server = null;
    }
  }

  async triggerReconstruction(paperId, outFilePath) {
    if (!this.centerK1Package) {
      throw new Error("CenterService: centerK1Package must be configured for reconstruction");
    }
    if (!this.ipfs) {
      throw new Error("CenterService: IPFS adapter must be configured for reconstruction");
    }

    const shares = this.state.getSharesForPaper(paperId);
    const result = await reconstructPaper({
      paperId,
      rsaPrivateKeyPem: this.rsaPrivateKeyPem,
      centerK1Package: this.centerK1Package,
      shares,
      contract: this.contract,
      ipfs: this.ipfs,
      outFilePath
    });

    this.state.markReconstructed(paperId, outFilePath, result.successfulSubset);
    await this.state.save();
    return result;
  }
}

module.exports = {
  CenterService
};
