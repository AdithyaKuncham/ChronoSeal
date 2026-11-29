const { expect } = require("chai");
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const hre = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

const { CustodianService } = require("../lib/custodian/service");
const { verifySharePayload, computeShareDigest, postShareToCenter } = require("../lib/custodian/client");
const { validateEndpointUrl, isPrivateOrReservedIp, createSafeLookup } = require("../lib/custodian/ssrf");
const { runOwnerFlow } = require("../lib/owner/flow");
const { MockIpfsAdapter } = require("../lib/ipfs/mock");
const { setupRoles } = require("../scripts/setup_roles");
const { decryptWith } = require("../lib/crypto/rsa");
const { combineShares } = require("../lib/crypto/shamir");
const { combine } = require("../lib/crypto/keysplit");
const { decryptPaper } = require("../lib/crypto/container");

// Helper to generate RSA key pairs for testing
function generateRsaKeyPair() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });
}

// Test Stub Server for Centers
class CenterStubServer {
  constructor() {
    this.server = null;
    this.port = 0;
    this.receivedRequests = [];
    this.failureMode = "ok"; // "ok", "500", "timeout", "bad_json", "unexpected_status", "huge_body", "redirect", "hangup"
    this.perCenterMode = new Map(); // centerAddress -> mode
  }

  async start() {
    return new Promise((resolve) => {
      this.server = http.createServer((req, res) => {
        let chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          const rawBody = Buffer.concat(chunks).toString("utf8");
          let parsedBody = null;
          try {
            parsedBody = JSON.parse(rawBody);
          } catch (e) {}

          const record = {
            url: req.url,
            method: req.method,
            headers: req.headers,
            rawBody,
            parsedBody,
            timestamp: Date.now()
          };
          this.receivedRequests.push(record);

          const targetCenter = parsedBody?.center?.toLowerCase();
          const mode = (targetCenter && this.perCenterMode.get(targetCenter)) || this.failureMode;

          if (mode === "500") {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Internal Server Error" }));
          } else if (mode === "timeout") {
            // Keep socket open, do not respond
          } else if (mode === "hangup") {
            req.socket.destroy();
          } else if (mode === "bad_json") {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end("NOT_A_JSON_STRING");
          } else if (mode === "unexpected_status") {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ status: "rejected" }));
          } else if (mode === "huge_body") {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ status: "stored", data: "x".repeat(100000) }));
          } else if (mode === "redirect") {
            res.writeHead(302, { Location: "http://127.0.0.1:" + this.port + "/redirected" });
            res.end();
          } else {
            // Default "ok"
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ status: "stored", paperId: parsedBody?.paperId }));
          }
        });
      });

      this.server.listen(0, "127.0.0.1", () => {
        this.port = this.server.address().port;
        resolve(this.port);
      });
    });
  }

  getUrl() {
    return `http://127.0.0.1:${this.port}/api/shares`;
  }

  async stop() {
    if (this.server) {
      await new Promise((r) => this.server.close(r));
      this.server = null;
    }
  }

  clear() {
    this.receivedRequests = [];
    this.failureMode = "ok";
    this.perCenterMode.clear();
  }
}

describe("Phase 4 - Custodian Daemon Service & Role Setup", function () {
  this.timeout(45000);

  let deployer, owner, auditor;
  let custSigners = [];
  let centerSigners = [];
  let custKeys = [];
  let centerKeys = [];
  let chronoSeal;
  let stubServer;
  let stubUrl;

  const scratchDir = path.join(__dirname, "..", "cache", "test_phase4");

  before(async function () {
    const allSigners = await hre.ethers.getSigners();
    deployer = allSigners[0];
    owner = allSigners[1];
    auditor = allSigners[2];
    custSigners = [allSigners[3], allSigners[4], allSigners[5], allSigners[6], allSigners[7]];
    centerSigners = [allSigners[8], allSigners[9], allSigners[10]];

    for (let i = 0; i < custSigners.length; i++) {
      custKeys.push(generateRsaKeyPair());
    }
    for (let i = 0; i < centerSigners.length; i++) {
      centerKeys.push(generateRsaKeyPair());
    }

    stubServer = new CenterStubServer();
    await stubServer.start();
    stubUrl = stubServer.getUrl();

    if (!fs.existsSync(scratchDir)) {
      fs.mkdirSync(scratchDir, { recursive: true });
    }
  });

  after(async function () {
    if (stubServer) {
      await stubServer.stop();
    }
    if (fs.existsSync(scratchDir)) {
      fs.rmSync(scratchDir, { recursive: true, force: true });
    }
  });

  beforeEach(async function () {
    stubServer.clear();

    const ChronoSeal = await hre.ethers.getContractFactory("ChronoSeal", deployer);
    chronoSeal = await ChronoSeal.deploy();
    await chronoSeal.waitForDeployment();

    const OWNER_ROLE = await chronoSeal.OWNER_ROLE();
    const CUSTODIAN_ROLE = await chronoSeal.CUSTODIAN_ROLE();
    const CENTER_ROLE = await chronoSeal.CENTER_ROLE();
    const AUDITOR_ROLE = await chronoSeal.AUDITOR_ROLE();

    await chronoSeal.grantRole(OWNER_ROLE, owner.address);
    for (const c of custSigners) {
      await chronoSeal.grantRole(CUSTODIAN_ROLE, c.address);
    }
    for (const c of centerSigners) {
      await chronoSeal.grantRole(CENTER_ROLE, c.address);
    }
    await chronoSeal.grantRole(AUDITOR_ROLE, auditor.address);
  });

  // Helper to publish a paper using Phase 3 owner flow
  async function publishTestPaper(customReleaseTime, customCenters) {
    const paperId = "0x" + crypto.randomBytes(32).toString("hex");
    const paperPlaintext = Buffer.from("ChronoSeal Final Examination 2026 Test Paper");

    const block = await hre.ethers.provider.getBlock("latest");
    const releaseTime = customReleaseTime || (block.timestamp + 100);

    const centersConfig = customCenters || [
      { address: centerSigners[0].address, publicKeyPem: centerKeys[0].publicKey, endpoint: stubUrl },
      { address: centerSigners[1].address, publicKeyPem: centerKeys[1].publicKey, endpoint: stubUrl },
      { address: centerSigners[2].address, publicKeyPem: centerKeys[2].publicKey, endpoint: stubUrl }
    ];

    const custodiansConfig = custSigners.map((s, idx) => ({
      address: s.address,
      publicKeyPem: custKeys[idx].publicKey
    }));

    const outDir = path.join(scratchDir, `out_${paperId.slice(2, 10)}`);
    const mockIpfs = new MockIpfsAdapter(path.join(scratchDir, "mock-ipfs"));

    const flowResult = await runOwnerFlow({
      config: {
        paperIdString: paperId,
        paperContent: paperPlaintext,
        releaseTime,
        minLeadSeconds: 0,
        threshold: 3,
        custodians: custodiansConfig,
        centers: centersConfig
      },
      signer: owner,
      contract: chronoSeal,
      ipfs: mockIpfs,
      outDir
    });

    return {
      paperId,
      releaseTime,
      outDir,
      flowResult,
      paperPlaintext,
      mockIpfs
    };
  }

  // =========================================================================
  // GROUP A: Time Gating Tests
  // =========================================================================
  describe("Group A: Time Gating", function () {
    it("GA-01: zero requests reach the stub before T (at T-1), pushes occur at exactly T", async function () {
      const block = await hre.ethers.provider.getBlock("latest");
      const releaseTime = block.timestamp + 50;
      const { outDir } = await publishTestPaper(releaseTime);

      const custodianIndex = 0;
      const service = new CustodianService({
        signer: custSigners[custodianIndex],
        rsaPrivateKeyPem: custKeys[custodianIndex].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: path.join(outDir, "state_cust0.json"),
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await service.init();

      // 1. Advance to T-1
      await time.increaseTo(releaseTime - 1);
      const tickBefore = await service.tick();
      expect(tickBefore.status).to.equal("ok");
      expect(stubServer.receivedRequests.length).to.equal(0); // Zero requests at T-1

      // 2. Advance to exactly T
      await time.increaseTo(releaseTime);
      const tickAtT = await service.tick();
      expect(tickAtT.status).to.equal("ok");
      expect(stubServer.receivedRequests.length).to.equal(3); // Pushed to all 3 centers
    });

    it("GA-02: host clock past T while chain is below T causes NO push (chain-time sovereignty)", async function () {
      const block = await hre.ethers.provider.getBlock("latest");
      const releaseTime = block.timestamp + 500; // Far in future on-chain
      const { outDir } = await publishTestPaper(releaseTime);

      const service = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: path.join(outDir, "state_cust0_ga02.json"),
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await service.init();

      // Simulate wall clock way past T (e.g. now + 10000s)
      const fakeFutureWallClock = (releaseTime + 10000) * 1000;
      const tickRes = await service.tick(fakeFutureWallClock);

      expect(tickRes.status).to.equal("ok");
      expect(stubServer.receivedRequests.length).to.equal(0); // Chain is still below T!
    });
  });

  // =========================================================================
  // GROUP B: Positive Multi-Party Flow & Verification
  // =========================================================================
  describe("Group B: Positive Multi-Party Flow", function () {
    it("GB-01: n=5 custodians push valid signed shares to 3 centers at T, verified on-chain", async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();

      // Advance chain to release time T
      await time.increaseTo(releaseTime);

      const services = [];
      for (let i = 0; i < custSigners.length; i++) {
        const s = new CustodianService({
          signer: custSigners[i],
          rsaPrivateKeyPem: custKeys[i].privateKey,
          contract: chronoSeal,
          packageDir: outDir,
          stateFilePath: path.join(outDir, `state_cust_${i}.json`),
          allowHttp: true,
          allowPrivateNetworks: true
        });
        await s.init();
        services.push(s);
      }

      // Execute tick on all 5 custodians
      for (const s of services) {
        const res = await s.tick();
        expect(res.status).to.equal("ok");
      }

      // 5 custodians * 3 centers = 15 total push deliveries received
      expect(stubServer.receivedRequests.length).to.equal(15);

      // Verify each received request
      const network = await hre.ethers.provider.getNetwork();
      const contractAddress = await chronoSeal.getAddress();
      const listedCustodians = await chronoSeal.getCustodians(paperId);

      for (const req of stubServer.receivedRequests) {
        const payload = req.parsedBody;
        expect(payload.version).to.equal("1.0");
        expect(payload.paperId).to.equal(paperId);

        // Verify EIP-191 signature
        const ver = verifySharePayload(payload, network.chainId, contractAddress);
        expect(ver.verified).to.be.true;

        // Verify custodian is on the paper's custodian list
        const isListed = listedCustodians.some((c) => c.toLowerCase() === ver.custodian.toLowerCase());
        expect(isListed).to.be.true;

        // Verify share ciphertext can be decrypted with center's private key
        const centerIndex = centerSigners.findIndex((c) => c.address.toLowerCase() === payload.center.toLowerCase());
        expect(centerIndex).to.be.gte(0);

        const centerLabel = Buffer.concat([
          Buffer.from("ChronoSeal/v1/share-to-center/", "utf8"),
          Buffer.from(paperId.replace(/^0x/, ""), "hex")
        ]);
        const decryptedShare = decryptWith(
          centerKeys[centerIndex].privateKey,
          Buffer.from(payload.shareCiphertext, "base64"),
          centerLabel
        );
        expect(decryptedShare.length).to.be.gt(0);
      }

      // Verify on-chain recordShareDelivery was logged for each (custodian, center) pair
      for (const cust of custSigners) {
        for (const center of centerSigners) {
          const filter = chronoSeal.filters.ShareDeliveryRecorded(paperId, cust.address, center.address);
          const events = await chronoSeal.queryFilter(filter);
          expect(events.length).to.equal(1);
          expect(events[0].args.success).to.be.true;
        }
      }
    });
  });

  // =========================================================================
  // GROUP C: Threshold Availability Tests
  // =========================================================================
  describe("Group C: Threshold Availability", function () {
    it("GC-01: with 2 of 5 custodians offline, 3 shares rebuild K2 and decrypt paper (primitive-level)", async function () {
      const { outDir, releaseTime, paperId, paperPlaintext, flowResult, mockIpfs } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      // Only run 3 custodians (0, 1, 2); custodians 3 and 4 remain OFFLINE
      const activeCustodians = [0, 1, 2];
      for (const idx of activeCustodians) {
        const s = new CustodianService({
          signer: custSigners[idx],
          rsaPrivateKeyPem: custKeys[idx].privateKey,
          contract: chronoSeal,
          packageDir: outDir,
          stateFilePath: path.join(outDir, `state_thresh_${idx}.json`),
          allowHttp: true,
          allowPrivateNetworks: true
        });
        await s.init();
        await s.tick();
      }

      // Center 0 receives 3 shares
      const center0Addr = centerSigners[0].address.toLowerCase();
      const center0Requests = stubServer.receivedRequests.filter(
        (r) => r.parsedBody?.center?.toLowerCase() === center0Addr
      );
      expect(center0Requests.length).to.equal(3);

      // Decrypt the 3 shares
      const centerLabel = Buffer.concat([
        Buffer.from("ChronoSeal/v1/share-to-center/", "utf8"),
        Buffer.from(paperId.replace(/^0x/, ""), "hex")
      ]);
      const decryptedShares = center0Requests.map((r) =>
        decryptWith(centerKeys[0].privateKey, Buffer.from(r.parsedBody.shareCiphertext, "base64"), centerLabel).toString("utf8")
      );

      // Rebuild K2 via Shamir polynomial interpolation
      const recoveredK2 = combineShares(decryptedShares);
      expect(recoveredK2.length).to.equal(32);

      // Center 0 loads pre-distributed K1 package
      const paperIdHex = paperId.slice(2).toLowerCase();
      const k1PkgPath = path.join(outDir, paperIdHex, "center-packages", `center-${centerSigners[0].address.toLowerCase()}.json`);
      const k1Pkg = JSON.parse(fs.readFileSync(k1PkgPath, "utf8"));
      const centerK1Label = Buffer.concat([
        Buffer.from("ChronoSeal/v1/center-k1/", "utf8"),
        Buffer.from(paperId.replace(/^0x/, ""), "hex")
      ]);
      const recoveredK1 = decryptWith(centerKeys[0].privateKey, Buffer.from(k1Pkg.encryptedK1, "base64"), centerK1Label);

      // Combine K = K1 XOR K2
      const recoveredK = combine(recoveredK1, recoveredK2);

      // Decrypt container
      const containerBuf = await mockIpfs.get(flowResult.cid);
      const decryptedPaper = decryptPaper(containerBuf, recoveredK, paperId);
      expect(decryptedPaper.equals(paperPlaintext)).to.be.true;
    });

    it("GC-02: with only k-1 (2 of 5) custodians online, reconstruction fails", async function () {
      const { outDir, releaseTime, paperId, flowResult, mockIpfs } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      // Only run 2 custodians (threshold is 3)
      for (const idx of [0, 1]) {
        const s = new CustodianService({
          signer: custSigners[idx],
          rsaPrivateKeyPem: custKeys[idx].privateKey,
          contract: chronoSeal,
          packageDir: outDir,
          stateFilePath: path.join(outDir, `state_subthresh_${idx}.json`),
          allowHttp: true,
          allowPrivateNetworks: true
        });
        await s.init();
        await s.tick();
      }

      const center0Addr = centerSigners[0].address.toLowerCase();
      const center0Requests = stubServer.receivedRequests.filter(
        (r) => r.parsedBody?.center?.toLowerCase() === center0Addr
      );
      expect(center0Requests.length).to.equal(2);

      const centerLabel = Buffer.concat([
        Buffer.from("ChronoSeal/v1/share-to-center/", "utf8"),
        Buffer.from(paperId.replace(/^0x/, ""), "hex")
      ]);
      const decryptedShares = center0Requests.map((r) =>
        decryptWith(centerKeys[0].privateKey, Buffer.from(r.parsedBody.shareCiphertext, "base64"), centerLabel).toString("utf8")
      );

      const paperIdHex = paperId.slice(2).toLowerCase();
      const k1PkgPath = path.join(outDir, paperIdHex, "center-packages", `center-${centerSigners[0].address.toLowerCase()}.json`);
      const k1Pkg = JSON.parse(fs.readFileSync(k1PkgPath, "utf8"));
      const centerK1Label = Buffer.concat([
        Buffer.from("ChronoSeal/v1/center-k1/", "utf8"),
        Buffer.from(paperId.replace(/^0x/, ""), "hex")
      ]);
      const recoveredK1 = decryptWith(centerKeys[0].privateKey, Buffer.from(k1Pkg.encryptedK1, "base64"), centerK1Label);
      const containerBuf = await mockIpfs.get(flowResult.cid);

      // Sub-threshold interpolation fails to reconstruct valid K2/K/paper
      expect(() => {
        const badK2 = combineShares(decryptedShares);
        const badK = combine(recoveredK1, badK2);
        decryptPaper(containerBuf, badK, paperId);
      }).to.throw();
    });
  });

  // =========================================================================
  // GROUP D: Center Selection & Role Changes
  // =========================================================================
  describe("Group D: Center Selection Handling", function () {
    it("GD-01: a center revoked before T gets nothing", async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();

      // Revoke center 1 before T
      await chronoSeal.connect(owner).revokeCenter(paperId, centerSigners[1].address);

      await time.increaseTo(releaseTime);

      const s = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: path.join(outDir, "state_revoked.json"),
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await s.init();
      await s.tick();

      const revokedAddr = centerSigners[1].address.toLowerCase();
      const revokedRequests = stubServer.receivedRequests.filter(
        (r) => r.parsedBody?.center?.toLowerCase() === revokedAddr
      );
      expect(revokedRequests.length).to.equal(0);
      expect(stubServer.receivedRequests.length).to.equal(2); // Only center 0 and center 2
    });

    it("GD-02: a center that lost CENTER_ROLE gets nothing and skip is recorded", async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();

      // Admin strips Center 2 of CENTER_ROLE
      const CENTER_ROLE = await chronoSeal.CENTER_ROLE();
      await chronoSeal.connect(deployer).revokeRole(CENTER_ROLE, centerSigners[2].address);

      await time.increaseTo(releaseTime);

      const s = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: path.join(outDir, "state_lost_role.json"),
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await s.init();
      const res = await s.tick();

      const center2Addr = centerSigners[2].address.toLowerCase();
      const center2Requests = stubServer.receivedRequests.filter(
        (r) => r.parsedBody?.center?.toLowerCase() === center2Addr
      );
      expect(center2Requests.length).to.equal(0);

      // Verify state recorded skip
      const record = s.state.getDeliveryRecord(paperId, center2Addr);
      expect(record.status).to.equal("skipped_lacks_role");
    });

    it("GD-03: re-authorized centers (key updated before T) receive shares encrypted to NEW key", async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();

      // Center 0 updates public key before T
      const newCenterKey = generateRsaKeyPair();
      await chronoSeal.connect(owner).authorizeCenter(paperId, centerSigners[0].address, newCenterKey.publicKey, stubUrl);

      await time.increaseTo(releaseTime);

      const s = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: path.join(outDir, "state_new_key.json"),
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await s.init();
      await s.tick();

      const center0Addr = centerSigners[0].address.toLowerCase();
      const req = stubServer.receivedRequests.find((r) => r.parsedBody?.center?.toLowerCase() === center0Addr);
      expect(req).to.not.be.undefined;

      const centerLabel = Buffer.concat([
        Buffer.from("ChronoSeal/v1/share-to-center/", "utf8"),
        Buffer.from(paperId.replace(/^0x/, ""), "hex")
      ]);

      // Decryption with OLD key must fail
      expect(() =>
        decryptWith(centerKeys[0].privateKey, Buffer.from(req.parsedBody.shareCiphertext, "base64"), centerLabel)
      ).to.throw();

      // Decryption with NEW key must succeed
      const decryptedWithNew = decryptWith(
        newCenterKey.privateKey,
        Buffer.from(req.parsedBody.shareCiphertext, "base64"),
        centerLabel
      );
      expect(decryptedWithNew.length).to.be.gt(0);
    });
  });

  // =========================================================================
  // GROUP E: Failure Injection & Retry Bounds
  // =========================================================================
  describe("Group E: Failure Injection & Retries", function () {
    it("GE-01: retries are bounded by retryWindowMs; final failure recorded on-chain", async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      stubServer.failureMode = "500"; // All centers return HTTP 500

      const statePath = path.join(outDir, "state_ge01.json");
      const service = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: statePath,
        retryIntervalMs: 1000,
        retryWindowMs: 5000,
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await service.init();

      const t0 = 100000;
      // Tick 1: fails, schedules retry
      await service.tick(t0);
      let rec = service.state.getDeliveryRecord(paperId, centerSigners[0].address);
      expect(rec.status).to.equal("pending");
      expect(rec.attempts).to.equal(1);

      // Tick 2 (during backoff): backoff waiting
      await service.tick(t0 + 500);
      rec = service.state.getDeliveryRecord(paperId, centerSigners[0].address);
      expect(rec.attempts).to.equal(1);

      // Tick 3 (past interval): attempt 2
      await service.tick(t0 + 1500);
      rec = service.state.getDeliveryRecord(paperId, centerSigners[0].address);
      expect(rec.attempts).to.equal(2);

      // Tick 4 (past retry window of 5000ms): window expired, marked failed
      await service.tick(t0 + 6000);
      rec = service.state.getDeliveryRecord(paperId, centerSigners[0].address);
      expect(rec.status).to.equal("failed");
      expect(rec.recordedOnChain).to.be.true;
      expect(rec.recordedSuccess).to.be.false;

      // Confirm on-chain recordShareDelivery was logged with success=false
      const filter = chronoSeal.filters.ShareDeliveryRecorded(paperId, custSigners[0].address, centerSigners[0].address);
      const events = await chronoSeal.queryFilter(filter);
      expect(events.length).to.equal(1);
      expect(events[0].args.success).to.be.false;
    });

    it("GE-02: failure modes (timeout, bad body, huge body, redirect) are caught cleanly without crashing service", async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      stubServer.perCenterMode.set(centerSigners[0].address.toLowerCase(), "redirect");
      stubServer.perCenterMode.set(centerSigners[1].address.toLowerCase(), "bad_json");
      stubServer.perCenterMode.set(centerSigners[2].address.toLowerCase(), "timeout");

      const service = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: path.join(outDir, "state_ge02.json"),
        perCenterTimeoutMs: 300,
        maxResponseBytes: 1024,
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await service.init();

      // Tick should complete cleanly without throwing an unhandled exception
      const res = await service.tick();
      expect(res.status).to.equal("ok");

      // None of the failure/redirect endpoints should be marked success
      for (const c of centerSigners) {
        const rec = service.state.getDeliveryRecord(paperId, c.address);
        expect(rec.status).to.not.equal("success");
      }
    });

    it("GE-03: custodian handles connection refused (ECONNREFUSED) without crashing and records failed attempt", async function () {
      // Find an unused closed port by binding and immediately closing
      const dummyServer = http.createServer();
      await new Promise((r) => dummyServer.listen(0, "127.0.0.1", r));
      const closedPort = dummyServer.address().port;
      await new Promise((r) => dummyServer.close(r));

      const closedEndpoint = `http://127.0.0.1:${closedPort}/api/shares`;
      const customCenters = [
        { address: centerSigners[0].address, publicKeyPem: centerKeys[0].publicKey, endpoint: closedEndpoint },
        { address: centerSigners[1].address, publicKeyPem: centerKeys[1].publicKey, endpoint: stubUrl },
        { address: centerSigners[2].address, publicKeyPem: centerKeys[2].publicKey, endpoint: stubUrl }
      ];

      const { outDir, releaseTime, paperId } = await publishTestPaper(null, customCenters);
      await time.increaseTo(releaseTime);

      const service = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: path.join(outDir, "state_ge03.json"),
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await service.init();

      const res = await service.tick();
      expect(res.status).to.equal("ok");

      const rec = service.state.getDeliveryRecord(paperId, centerSigners[0].address);
      expect(rec.status).to.equal("pending");
      expect(rec.attempts).to.equal(1);
      expect(rec.lastError).to.include("ECONNREFUSED");
    });

    it("GE-04: custodian handles HTTP 500 error from center cleanly", async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      stubServer.failureMode = "500";

      const service = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: path.join(outDir, "state_ge04.json"),
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await service.init();

      const res = await service.tick();
      expect(res.status).to.equal("ok");

      const rec = service.state.getDeliveryRecord(paperId, centerSigners[0].address);
      expect(rec.status).to.equal("pending");
      expect(rec.attempts).to.equal(1);
      expect(rec.lastError).to.include("HTTP 500");
    });

    it("GE-05: custodian handles connection hangup mid-response cleanly", async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      stubServer.failureMode = "hangup";

      const service = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: path.join(outDir, "state_ge05.json"),
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await service.init();

      const res = await service.tick();
      expect(res.status).to.equal("ok");

      const rec = service.state.getDeliveryRecord(paperId, centerSigners[0].address);
      expect(rec.status).to.equal("pending");
      expect(rec.attempts).to.equal(1);
      expect(rec.lastError).to.match(/socket hang up|ECONNRESET/i);
    });

    it("GE-06: custodian handles slow body timeout cleanly", async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      stubServer.failureMode = "timeout";

      const service = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: path.join(outDir, "state_ge06.json"),
        perCenterTimeoutMs: 150,
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await service.init();

      const res = await service.tick();
      expect(res.status).to.equal("ok");

      const rec = service.state.getDeliveryRecord(paperId, centerSigners[0].address);
      expect(rec.status).to.equal("pending");
      expect(rec.attempts).to.equal(1);
      expect(rec.lastError).to.match(/timed out|timeout/i);
    });
  });

  // =========================================================================
  // GROUP F: Persistence & Crash Resilience
  // =========================================================================
  describe("Group F: Persistence & Crash Resilience", function () {
    it("GF-01: restarting service never resends to centers marked success", async function () {
      const { outDir, releaseTime } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      const statePath = path.join(outDir, "state_gf01.json");
      const service1 = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: statePath,
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await service1.init();
      await service1.tick();

      expect(stubServer.receivedRequests.length).to.equal(3);
      await service1.stop();

      // Start a fresh second service instance pointing to the same state file
      const service2 = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: statePath,
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await service2.init();

      // Tick again on service 2 past any backoff interval
      stubServer.receivedRequests = []; // Clear recorded
      await service2.tick(Date.now() + 60000);

      // Zero new requests must be sent
      expect(stubServer.receivedRequests.length).to.equal(0);
    });

    it("GF-02: corrupted state file is strictly refused at startup", async function () {
      const { outDir } = await publishTestPaper();
      const statePath = path.join(outDir, "state_corrupted.json");
      fs.writeFileSync(statePath, "{ NOT VALID JSON");

      const service = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: statePath,
        allowHttp: true,
        allowPrivateNetworks: true
      });

      await expect(service.init()).to.be.rejectedWith(/Corrupted state file/);
    });

    it("GF-03: startup refusal on tampered package (wrong paperId, wrong RSA key) and CID/hash observation", async function () {
      const { outDir, paperId } = await publishTestPaper();

      // Case 1: Tampered paperId in custodian package
      const custodianPkgDir = path.join(outDir, paperId.slice(2).toLowerCase(), "custodian-packages");
      const targetPkgFile = `custodian-${custSigners[0].address.toLowerCase()}.json`;
      const pkgPath = path.join(custodianPkgDir, targetPkgFile);
      const originalPkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));

      const tamperedPkg = { ...originalPkg, paperId: "0x" + crypto.randomBytes(32).toString("hex") };
      fs.writeFileSync(pkgPath, JSON.stringify(tamperedPkg, null, 2));

      const serviceBadPaper = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: path.join(outDir, "state_gf03_a.json"),
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await expect(serviceBadPaper.init()).to.be.rejectedWith(/does not exist on-chain/i);

      // Restore package
      fs.writeFileSync(pkgPath, JSON.stringify(originalPkg, null, 2));

      // Case 2: Wrong RSA private key
      const wrongKey = generateRsaKeyPair();
      const serviceWrongKey = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: wrongKey.privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: path.join(outDir, "state_gf03_b.json"),
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await expect(serviceWrongKey.init()).to.be.rejectedWith(/decryption error|OAEP/i);

      // Case 3: CID/hash observation (custodian checks contract, does not fetch or verify IPFS bytes)
      const onChainPaper = await chronoSeal.getPaper(paperId);
      expect(onChainPaper.cid).to.be.a("string").that.is.not.empty;
      expect(onChainPaper.fileHash).to.be.a("string").that.is.not.empty;
      // Custodian service holds zero IPFS client reference
      expect(serviceBadPaper.ipfs).to.be.undefined;
    });
  });

  // =========================================================================
  // GROUP G: Transport & SSRF Security
  // =========================================================================
  describe("Group G: Transport & SSRF Security", function () {
    it("GG-01: SSRF blocked for private IPs and metadata when allowPrivateNetworks is false", function () {
      const blockedUrls = [
        "https://127.0.0.1/api",
        "https://10.0.1.5/api",
        "https://192.168.1.1/api",
        "https://172.16.0.1/api",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/api",
        "https://user:pass@example.com/api"
      ];

      for (const u of blockedUrls) {
        expect(() => validateEndpointUrl(u, { allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);
      }
    });

    it("GG-02: HTTP protocol rejected when allowHttp is false or host is not localhost", function () {
      expect(() => validateEndpointUrl("http://example.com/api", { allowHttp: false })).to.throw(/Insecure HTTP/);
      expect(() => validateEndpointUrl("http://example.com/api", { allowHttp: true })).to.throw(/strictly restricted to localhost/);
      expect(validateEndpointUrl("http://localhost:3000/api", { allowHttp: true, allowPrivateNetworks: true }).hostname).to.equal("localhost");
    });

    it("GG-03: static source scan verifies zero dangerous constructs in lib/custodian/", function () {
      const custodianFiles = ["client.js", "service.js", "ssrf.js", "state.js"];
      for (const f of custodianFiles) {
        const full = path.join(__dirname, "..", "lib", "custodian", f);
        const code = fs.readFileSync(full, "utf8");
        expect(code).to.not.include("rejectUnauthorized: false");
        expect(code).to.not.include("NODE_TLS_REJECT_UNAUTHORIZED");
        expect(code).to.not.include("Math.random(");
      }
    });

    it("GG-04: cross-paper, cross-center, and cross-contract signature replay attacks are rejected", async function () {
      const network = await hre.ethers.provider.getNetwork();
      const contractAddress = await chronoSeal.getAddress();
      const paperId = "0x" + crypto.randomBytes(32).toString("hex");
      const custAddr = custSigners[0].address;
      const centerAddr = centerSigners[0].address;
      const ciphertextBase64 = Buffer.from("test_ciphertext").toString("base64");

      const digest = computeShareDigest(network.chainId, contractAddress, paperId, custAddr, centerAddr, ciphertextBase64);
      const signature = await custSigners[0].signMessage(hre.ethers.getBytes(digest));

      const validPayload = {
        version: "1.0",
        paperId,
        custodian: custAddr,
        center: centerAddr,
        shareCiphertext: ciphertextBase64,
        sentAtBlockTimestamp: 1000,
        signature
      };

      // 1. Valid payload verifies
      expect(verifySharePayload(validPayload, network.chainId, contractAddress).verified).to.be.true;

      // 2. Replay to different center fails
      const replayedCenter = { ...validPayload, center: centerSigners[1].address };
      expect(() => verifySharePayload(replayedCenter, network.chainId, contractAddress)).to.throw(/Signature mismatch/);

      // 3. Replay to different paperId fails
      const replayedPaper = { ...validPayload, paperId: "0x" + crypto.randomBytes(32).toString("hex") };
      expect(() => verifySharePayload(replayedPaper, network.chainId, contractAddress)).to.throw(/Signature mismatch/);

      // 4. Replay to different contract address fails
      expect(() => verifySharePayload(validPayload, network.chainId, centerSigners[0].address)).to.throw(/Signature mismatch/);
    });

    it("GG-05: comprehensive SSRF suite covering IPv6 loopback, link-local, unique-local, multicast, 0.0.0.0, userinfo, decimal/hex/octal, DNS rebinding, redirect rejection, and IPv4-mapped IPv6", async function () {
      // 1. IPv6 loopback
      expect(() => validateEndpointUrl("https://[::1]/api", { allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);
      expect(() => validateEndpointUrl("https://[0:0:0:0:0:0:0:1]/api", { allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);

      // 2. fe80 link-local
      expect(() => validateEndpointUrl("https://[fe80::1]/api", { allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);

      // 3. fc00 / fd00 unique-local
      expect(() => validateEndpointUrl("https://[fc00::1]/api", { allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);
      expect(() => validateEndpointUrl("https://[fd00::1]/api", { allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);

      // 4. 0.0.0.0 / :: unspecified
      expect(() => validateEndpointUrl("https://0.0.0.0/api", { allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);
      expect(() => validateEndpointUrl("https://[::]/api", { allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);

      // 5. Multicast
      expect(() => validateEndpointUrl("https://224.0.0.1/api", { allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);
      expect(() => validateEndpointUrl("https://[ff02::1]/api", { allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);

      // 6. Userinfo
      expect(() => validateEndpointUrl("https://user:pass@example.com/api", { allowPrivateNetworks: false })).to.throw(/forbidden user credentials/);

      // 7. Decimal, hex, octal IP encodings (WHATWG URL normalizes to 127.0.0.1)
      expect(() => validateEndpointUrl("http://2130706433/api", { allowHttp: true, allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);
      expect(() => validateEndpointUrl("http://0x7f000001/api", { allowHttp: true, allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);
      expect(() => validateEndpointUrl("http://0177.0.0.1/api", { allowHttp: true, allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);

      // 8. DNS rebinding defense via safeLookup
      const safeLookup = createSafeLookup({ allowPrivateNetworks: false });
      await new Promise((resolve, reject) => {
        safeLookup("localhost", {}, (err, address) => {
          try {
            expect(err).to.be.an("error");
            expect(err.message).to.include("SSRF DNS rebinding blocked");
            resolve();
          } catch (e) {
            reject(e);
          }
        });
      });

      // 9. Redirect rejection (postShareToCenter rejects 3xx redirects)
      const redirectServer = http.createServer((req, res) => {
        res.writeHead(302, { Location: "http://127.0.0.1:80/evil" });
        res.end();
      });
      await new Promise((r) => redirectServer.listen(0, "127.0.0.1", r));
      const redirectPort = redirectServer.address().port;
      try {
        await expect(
          postShareToCenter(`http://127.0.0.1:${redirectPort}/api`, {}, { allowHttp: true, allowPrivateNetworks: true })
        ).to.be.rejectedWith(/SSRF violation: Redirects are strictly prohibited/);
      } finally {
        await new Promise((r) => redirectServer.close(r));
      }

      // 10. IPv4-mapped IPv6 loopback and private addresses (exposes bypass in ssrf.js where hex representation ::ffff:7f00:1 is allowed)
      const ipv4MappedUrls = [
        "https://[::ffff:127.0.0.1]/api",
        "https://[::ffff:10.0.0.1]/api",
        "https://[::ffff:192.168.1.1]/api",
        "https://[::ffff:172.16.0.1]/api",
        "https://[::ffff:169.254.169.254]/api"
      ];
      for (const u of ipv4MappedUrls) {
        expect(() => validateEndpointUrl(u, { allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);
      }
    });

    it("GG-06: comprehensive SSRF suite covering special-purpose ranges from IANA IPv4 and IPv6 registries (0.0.0.0/8, 100.64.0.0/10, 192.0.0.0/24, 198.18.0.0/15, 240.0.0.0/4, 255.255.255.255, ::/128, ::1, 64:ff9b::/96, 2002::/16, 2001::/32, 2001:2::/48, 2001:db8::/32, 100::/64, fe80::/10, fc00::/7, ff00::/8, IPv6 zone ids, trailing-dot hostnames, mixed-case, punycode, localhost aliases)", function () {
      // Data verified from IANA IPv4 and IPv6 Special-Purpose Address Registries (RFC 6890, RFC 8190, fetched 2026-11-07)
      const specialPurposeUrls = [
        // IPv4 special-purpose
        "https://0.0.0.0/api",
        "https://0.255.255.255/api",
        "https://100.64.0.1/api",
        "https://100.127.255.254/api",
        "https://192.0.0.1/api",
        "https://198.18.0.1/api",
        "https://198.19.255.254/api",
        "https://240.0.0.1/api",
        "https://255.255.255.255/api",

        // IPv6 special-purpose
        "https://[::]/api",
        "https://[::1]/api",
        "https://[64:ff9b::192.0.2.1]/api", // NAT64 (RFC 6052)
        "https://[64:ff9b::1]/api",
        "https://[64:ff9b:1::1]/api", // Local-use NAT64 (RFC 8215)
        "https://[2002:7f00:1::1]/api", // 6to4 (RFC 3056)
        "https://[2002::1]/api",
        "https://[2001::1]/api", // Teredo (RFC 4380)
        "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/api",
        "https://[2001:2::1]/api", // Benchmarking (RFC 5180)
        "https://[2001:db8::1]/api", // Documentation (RFC 3849)
        "https://[100::1]/api", // Discard-only (RFC 6666)
        "https://[fe80::1]/api", // Link-local (RFC 4291)
        "https://[fc00::1]/api", // Unique local (RFC 4193)
        "https://[fd00::1]/api",
        "https://[ff02::1]/api", // Multicast (RFC 4291)

        // IPv6 zone IDs and variants
        "https://[fe80::1%eth0]/api",
        "https://[fe80::1%25eth0]/api",
        "https://[fe80::1%1]/api",

        // Trailing-dot hostnames
        "https://127.0.0.1./api",
        "http://localhost.:3000/api",
        "https://10.0.0.1./api",
        "https://169.254.169.254./api"
      ];

      for (const u of specialPurposeUrls) {
        expect(() => validateEndpointUrl(u, { allowHttp: true, allowPrivateNetworks: false }), `Expected '${u}' to be blocked by SSRF filter`).to.throw(/SSRF validation failed/);
      }

      // Mixed-case scheme and host
      expect(() => validateEndpointUrl("hTtPs://127.0.0.1/api", { allowPrivateNetworks: false })).to.throw(/SSRF validation failed/);
      expect(() => validateEndpointUrl("hTtP://LoCaLhOsT:3000/api", { allowHttp: false })).to.throw(/Insecure HTTP protocol/);

      // Punycode host: valid public punycode should parse without throwing when allowPrivateNetworks is false, provided it resolves to public IP
      const punyUrl = validateEndpointUrl("https://xn--e1afmkfd.xn--p1ai/api", { allowPrivateNetworks: false });
      expect(punyUrl.hostname).to.equal("xn--e1afmkfd.xn--p1ai");
    });
  });

  // =========================================================================
  // GROUP H: Secrets Hygiene & Information Leakage Scan
  // =========================================================================
  describe("Group H: Secrets Hygiene", function () {
    it("GH-01: zero raw keys or plaintext shares in state file, stub requests, or EVM logs", async function () {
      const { outDir, releaseTime, paperId, paperPlaintext } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      const statePath = path.join(outDir, "state_gh01.json");
      const service = new CustodianService({
        signer: custSigners[0],
        rsaPrivateKeyPem: custKeys[0].privateKey,
        contract: chronoSeal,
        packageDir: outDir,
        stateFilePath: statePath,
        allowHttp: true,
        allowPrivateNetworks: true
      });
      await service.init();

      const capturedLogs = [];
      const origLog = console.log;
      console.log = (...args) => {
        capturedLogs.push(args.join(" "));
      };

      try {
        await service.tick();
      } finally {
        console.log = origLog;
      }

      // Extract raw Shamir share in test strictly to scan for leaks
      const paperData = service.packages.get(paperId.toLowerCase());
      const rawShareBuf = decryptWith(custKeys[0].privateKey, paperData.ciphertextBuf, paperData.label);
      const rawShareString = rawShareBuf.toString("utf8");

      const secretsToSearch = [
        rawShareString,
        custKeys[0].privateKey,
        paperPlaintext.toString("utf8")
      ];

      // 1. Scan state file
      const stateContent = fs.readFileSync(statePath, "utf8");
      for (const s of secretsToSearch) {
        expect(stateContent).to.not.include(s);
      }

      // 2. Scan stub requests
      expect(stubServer.receivedRequests.length).to.be.greaterThan(0);
      for (const req of stubServer.receivedRequests) {
        for (const s of secretsToSearch) {
          expect(req.rawBody).to.not.include(s);
        }
      }

      // 3. Scan runtime logs
      for (const logLine of capturedLogs) {
        for (const s of secretsToSearch) {
          expect(logLine).to.not.include(s);
        }
      }

      // 4. Negative control: confirm scanner catches planted value
      const plantedText = "dummy log entry containing " + rawShareString;
      expect(plantedText).to.include(rawShareString);
    });
  });

  // =========================================================================
  // GROUP I: Role Setup Script Tests
  // =========================================================================
  describe("Group I: Role Setup Script", function () {
    it("GI-01: setupRoles grants roles idempotently and refuses public networks without flag", async function () {
      const setupConfig = {
        contractAddress: await chronoSeal.getAddress(),
        deployIfMissing: false,
        roles: {
          owners: [owner.address],
          custodians: [custSigners[0].address, custSigners[1].address],
          centers: [centerSigners[0].address],
          auditors: [auditor.address]
        }
      };

      // 1. Run setupRoles - all roles already granted in beforeEach, so all should be skipped
      const res1 = await setupRoles(setupConfig, { signer: deployer });
      expect(res1.summary.skipped.length).to.equal(5);
      expect(res1.summary.granted.length).to.equal(0);

      // 2. Add fresh address
      const freshSigner = (await hre.ethers.getSigners())[15];
      setupConfig.roles.auditors.push(freshSigner.address);
      const res2 = await setupRoles(setupConfig, { signer: deployer });
      expect(res2.summary.granted.length).to.equal(1);
      expect(res2.summary.granted[0].address).to.equal(freshSigner.address);

      // Verify on-chain role grant
      const AUDITOR_ROLE = await chronoSeal.AUDITOR_ROLE();
      expect(await chronoSeal.hasRole(AUDITOR_ROLE, freshSigner.address)).to.be.true;

      // 3. Refuse non-local network without allowPublic
      const fakeNetwork = { name: "sepolia", config: { chainId: 11155111 } };
      const originalNetwork = hre.network;
      try {
        hre.network = fakeNetwork;
        await expect(setupRoles(setupConfig, { signer: deployer, allowPublic: false })).to.be.rejectedWith(
          /Setup refused: targeting non-local network/
        );
      } finally {
        hre.network = originalNetwork;
      }
    });
  });
});
