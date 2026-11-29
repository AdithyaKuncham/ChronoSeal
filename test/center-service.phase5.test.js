/**
 * Phase 5 Exam Center Service & Reconstruction Test Suite
 *
 * Verifies:
 * - Feature F8 receiver side: POST /receive-share validation pipeline, idempotency, conflict detection.
 * - Feature F9: SHA-256 hash integrity check against on-chain hash BEFORE decryption.
 * - Reconstruction engine: K1 + Shamir K2 recovery, combinatorial subset search under corrupted shares.
 * - Persistence, HTTP transport hardening, secrets hygiene, and end-to-end integration smoke.
 */

const { expect } = require("chai");
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const hre = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

const { CenterService } = require("../lib/center/service");
const { reconstructPaper, getCombinations } = require("../lib/center/reconstruct");
const { CustodianService } = require("../lib/custodian/service");
const { computeShareDigest, postShareToCenter, createSignedSharePayload } = require("../lib/custodian/client");
const { runOwnerFlow } = require("../lib/owner/flow");
const { MockIpfsAdapter } = require("../lib/ipfs/mock");
const { encryptTo, decryptWith } = require("../lib/crypto/rsa");
const { splitSecret, combineShares } = require("../lib/crypto/shamir");
const { combine, zeroBuffer } = require("../lib/crypto/keysplit");
const { encryptPaper, decryptPaper } = require("../lib/crypto/container");

function generateRsaKeyPair() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });
}

function makeCustodianLabel(paperId) {
  return Buffer.concat([
    Buffer.from("ChronoSeal/v1/custodian-share/", "utf8"),
    Buffer.from(paperId.replace(/^0x/, ""), "hex")
  ]);
}

function makeShareToCenterLabel(paperId) {
  return Buffer.concat([
    Buffer.from("ChronoSeal/v1/share-to-center/", "utf8"),
    Buffer.from(paperId.replace(/^0x/, ""), "hex")
  ]);
}

function makeHttpRequest(url, options = {}, body = null) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const reqOptions = {
      hostname: u.hostname,
      port: u.port,
      path: u.pathname + u.search,
      method: options.method || "GET",
      headers: options.headers || {}
    };

    const req = http.request(reqOptions, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const rawBody = Buffer.concat(chunks).toString("utf8");
        let parsed = null;
        try {
          parsed = JSON.parse(rawBody);
        } catch (e) {}
        resolve({
          statusCode: res.statusCode,
          headers: res.headers,
          rawBody,
          body: parsed
        });
      });
    });

    req.on("error", reject);

    if (body) {
      if (typeof body === "string" || Buffer.isBuffer(body)) {
        req.write(body);
      } else {
        req.write(JSON.stringify(body));
      }
    }
    req.end();
  });
}

describe("Phase 5 - Exam Center Service & Reconstruction", function () {
  this.timeout(40000);

  let deployer, owner, auditor;
  let custSigners = [];
  let centerSigners = [];
  let custKeys = [];
  let centerKeys = [];
  let chronoSeal;

  const scratchDir = path.join(__dirname, "..", "cache", "test_phase5");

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

    if (!fs.existsSync(scratchDir)) {
      fs.mkdirSync(scratchDir, { recursive: true });
    }
  });

  after(async function () {
    if (fs.existsSync(scratchDir)) {
      fs.rmSync(scratchDir, { recursive: true, force: true });
    }
  });

  beforeEach(async function () {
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
  async function publishTestPaper(customReleaseTime, endpointUrl = "http://127.0.0.1:3000/receive-share") {
    const paperId = "0x" + crypto.randomBytes(32).toString("hex");
    const paperPlaintext = Buffer.from("ChronoSeal Confidential Examination Paper 2026");

    const block = await hre.ethers.provider.getBlock("latest");
    const releaseTime = customReleaseTime || (block.timestamp + 100);

    const centersConfig = centerSigners.map((s, idx) => ({
      address: s.address,
      publicKeyPem: centerKeys[idx].publicKey,
      endpoint: endpointUrl
    }));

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

    // Read center K1 package for center 0
    const paperHex = paperId.slice(2).toLowerCase();
    const center0PkgPath = path.join(
      outDir,
      paperHex,
      "center-packages",
      `center-${centerSigners[0].address.toLowerCase()}.json`
    );
    const center0K1Package = JSON.parse(fs.readFileSync(center0PkgPath, "utf8"));

    return {
      paperId,
      releaseTime,
      outDir,
      flowResult,
      paperPlaintext,
      mockIpfs,
      center0K1Package
    };
  }

  // Helper to construct a valid signed share payload from custodian i to center j
  async function makeSignedSharePayload(paperId, custIdx, centerIdx, customCiphertext) {
    const network = await hre.ethers.provider.getNetwork();
    const contractAddress = await chronoSeal.getAddress();
    const custSigner = custSigners[custIdx];
    const centerSigner = centerSigners[centerIdx];

    let ciphertextBase64;
    if (customCiphertext) {
      ciphertextBase64 = customCiphertext;
    } else {
      // Create a valid encrypted share for this center
      const fakeShare = "80101" + crypto.randomBytes(32).toString("hex");
      const shareLabel = makeShareToCenterLabel(paperId);
      const encrypted = encryptTo(centerKeys[centerIdx].publicKey, Buffer.from(fakeShare, "utf8"), shareLabel);
      ciphertextBase64 = encrypted.toString("base64");
    }

    const digest = computeShareDigest(
      network.chainId,
      contractAddress,
      paperId,
      custSigner.address,
      centerSigner.address,
      ciphertextBase64
    );

    const signature = await custSigner.signMessage(hre.ethers.getBytes(digest));

    return {
      version: "1.0",
      paperId,
      custodian: custSigner.address,
      center: centerSigner.address,
      shareCiphertext: ciphertextBase64,
      sentAtBlockTimestamp: 1000,
      signature
    };
  }

  // =========================================================================
  // GROUP A: Positive Multi-Party Flow & Response Contract
  // =========================================================================
  describe("Group A: Positive Multi-Party Flow", function () {
    let centerService, centerPort, centerBaseUrl;

    afterEach(async function () {
      if (centerService) {
        await centerService.stop();
        centerService = null;
      }
    });

    it("GA-01: k=3 of n=5 custodians push valid shares at T; center stores shares and reconstructs paper byte-for-byte", async function () {
      const { outDir, releaseTime, paperId, paperPlaintext, mockIpfs, center0K1Package } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      const statePath = path.join(outDir, "center_state_ga01.json");
      centerService = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: statePath,
        centerK1Package: center0K1Package,
        ipfs: mockIpfs
      });
      await centerService.init();
      centerPort = await centerService.start(0);
      centerBaseUrl = `http://127.0.0.1:${centerPort}`;

      // 1. Custodians 0, 1, 2 extract their real shares from custodian-packages and push to center
      const paperHex = paperId.slice(2).toLowerCase();
      for (let i = 0; i < 3; i++) {
        const custPkgPath = path.join(
          outDir,
          paperHex,
          "custodian-packages",
          `custodian-${custSigners[i].address.toLowerCase()}.json`
        );
        const custPkg = JSON.parse(fs.readFileSync(custPkgPath, "utf8"));
        const shareLabel = makeCustodianLabel(paperId);
        const decryptedShareBuf = decryptWith(
          custKeys[i].privateKey,
          Buffer.from(custPkg.encryptedShare, "base64"),
          shareLabel
        );
        const rawShareStr = decryptedShareBuf.toString("utf8");

        // Re-encrypt for center 0
        const toCenterLabel = makeShareToCenterLabel(paperId);
        const encToCenter = encryptTo(centerKeys[0].publicKey, Buffer.from(rawShareStr, "utf8"), toCenterLabel);
        const ciphertextBase64 = encToCenter.toString("base64");

        const payload = await makeSignedSharePayload(paperId, i, 0, ciphertextBase64);
        const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
          method: "POST",
          headers: { "Content-Type": "application/json" }
        }, payload);

        expect(res.statusCode).to.equal(200);
        expect(res.body).to.deep.equal({ status: "stored" });
      }

      // 2. Trigger reconstruction at center
      const outFilePath = path.join(outDir, "reconstructed_paper.txt");
      const recResult = await centerService.triggerReconstruction(paperId, outFilePath);

      expect(recResult.sharesEvaluated).to.equal(3);
      expect(recResult.threshold).to.equal(3);
      expect(recResult.plaintextBuffer.equals(paperPlaintext)).to.be.true;

      // 3. Confirm file written to disk matches byte-for-byte
      const fileBytes = fs.readFileSync(outFilePath);
      expect(fileBytes.equals(paperPlaintext)).to.be.true;
    });

    it("GA-02: unsigned 200 response check confirms exactly {'status':'stored'} and zero receipt signature fields", async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      centerService = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: path.join(outDir, "center_state_ga02.json")
      });
      await centerService.init();
      centerPort = await centerService.start(0);
      centerBaseUrl = `http://127.0.0.1:${centerPort}`;

      const payload = await makeSignedSharePayload(paperId, 0, 0);
      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(200);
      expect(res.body).to.deep.equal({ status: "stored" });
      expect(res.body.signature).to.be.undefined;
      expect(res.body.receipt).to.be.undefined;
      expect(res.body.centerSignature).to.be.undefined;
    });
  });

  // =========================================================================
  // GROUP B: Input & Validation Negatives
  // =========================================================================
  describe("Group B: Input & Validation Negatives", function () {
    let centerService, centerPort, centerBaseUrl, testPaperId, testOutDir;

    beforeEach(async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();
      await time.increaseTo(releaseTime);
      testPaperId = paperId;
      testOutDir = outDir;

      centerService = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: path.join(outDir, "center_state_gb.json")
      });
      await centerService.init();
      centerPort = await centerService.start(0);
      centerBaseUrl = `http://127.0.0.1:${centerPort}`;
    });

    afterEach(async function () {
      if (centerService) {
        await centerService.stop();
        centerService = null;
      }
    });

    it("GB-01: wrong Content-Type returns 400 Bad Request", async function () {
      const payload = await makeSignedSharePayload(testPaperId, 0, 0);
      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "text/plain" }
      }, JSON.stringify(payload));

      expect(res.statusCode).to.equal(400);
      expect(res.body.error).to.include("Content-Type must be application/json");
    });

    it("GB-02: malformed JSON returns 400 Bad Request", async function () {
      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, "{ NOT_VALID_JSON");

      expect(res.statusCode).to.equal(400);
      expect(res.body.error).to.include("Malformed JSON");
      expect(centerService.state.incidentCounters.badSchema).to.be.greaterThan(0);
    });

    it("GB-03: missing required schema fields returns 400 Bad Request", async function () {
      const valid = await makeSignedSharePayload(testPaperId, 0, 0);
      const fields = ["version", "paperId", "custodian", "center", "shareCiphertext", "sentAtBlockTimestamp", "signature"];

      for (const field of fields) {
        const copy = { ...valid };
        delete copy[field];
        const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
          method: "POST",
          headers: { "Content-Type": "application/json" }
        }, copy);
        expect(res.statusCode).to.equal(400);
        expect(res.body.error).to.include("Invalid share payload schema");
      }
    });

    it("GB-04: unsupported protocol version returns 400 Bad Request", async function () {
      const payload = await makeSignedSharePayload(testPaperId, 0, 0);
      payload.version = "2.0";
      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(400);
      expect(res.body.error).to.include("Invalid share payload schema");
    });

    it("GB-05: unknown paperId returns 404 Not Found", async function () {
      const fakePaperId = "0x" + crypto.randomBytes(32).toString("hex");
      const payload = await makeSignedSharePayload(fakePaperId, 0, 0);
      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(404);
      expect(res.body.error).to.include("does not exist on-chain");
    });

    it("GB-06: target center mismatch returns 403 Forbidden", async function () {
      const payload = await makeSignedSharePayload(testPaperId, 0, 0);
      payload.center = centerSigners[1].address; // Pointing to center 1 instead of center 0

      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(403);
      expect(res.body.error).to.include("does not match this exam center");
    });

    it("GB-07: center not authorized on paper returns 403 Forbidden", async function () {
      const block = await hre.ethers.provider.getBlock("latest");
      const unauthPaperId = "0x" + crypto.randomBytes(32).toString("hex");
      const mockIpfs = new MockIpfsAdapter(path.join(scratchDir, "mock-ipfs-unauth"));

      await runOwnerFlow({
        config: {
          paperIdString: unauthPaperId,
          paperContent: Buffer.from("Test Paper Unauth"),
          releaseTime: block.timestamp + 50,
          minLeadSeconds: 0,
          threshold: 3,
          custodians: custSigners.map((s, idx) => ({ address: s.address, publicKeyPem: custKeys[idx].publicKey })),
          centers: [
            { address: centerSigners[1].address, publicKeyPem: centerKeys[1].publicKey, endpoint: "http://127.0.0.1:3000" }
          ]
        },
        signer: owner,
        contract: chronoSeal,
        ipfs: mockIpfs,
        outDir: path.join(scratchDir, "unauth_paper")
      });

      const payload = await makeSignedSharePayload(unauthPaperId, 0, 0);
      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(403);
      expect(res.body.error).to.include("Center is not authorized");
    });

    it("GB-08: signer lacking CUSTODIAN_ROLE returns 403 Forbidden", async function () {
      // Deploy paper with an un-roled signer
      const unroledSigner = (await hre.ethers.getSigners())[15];
      const network = await hre.ethers.provider.getNetwork();
      const contractAddress = await chronoSeal.getAddress();
      const fakeShare = "80101" + crypto.randomBytes(32).toString("hex");
      const shareLabel = makeShareToCenterLabel(testPaperId);
      const encrypted = encryptTo(centerKeys[0].publicKey, Buffer.from(fakeShare, "utf8"), shareLabel);
      const ciphertextBase64 = encrypted.toString("base64");

      const digest = computeShareDigest(
        network.chainId,
        contractAddress,
        testPaperId,
        unroledSigner.address,
        centerSigners[0].address,
        ciphertextBase64
      );
      const signature = await unroledSigner.signMessage(hre.ethers.getBytes(digest));

      const payload = {
        version: "1.0",
        paperId: testPaperId,
        custodian: unroledSigner.address,
        center: centerSigners[0].address,
        shareCiphertext: ciphertextBase64,
        sentAtBlockTimestamp: 1000,
        signature
      };

      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(403);
      expect(res.body.error).to.include("not an authorized custodian");
      expect(centerService.state.incidentCounters.unauthorizedSigner).to.be.greaterThan(0);
    });

    it("GB-09: invalid EIP-191 signature returns 401 Unauthorized", async function () {
      const payload = await makeSignedSharePayload(testPaperId, 0, 0);
      // Alter signature
      payload.signature = payload.signature.slice(0, -4) + "beef";

      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(401);
      expect(res.body.error).to.include("Signature");
      expect(centerService.state.incidentCounters.badSignature).to.be.greaterThan(0);
    });

    it("GB-10: undecryptable ciphertext returns 422 Unprocessable Entity", async function () {
      // Encrypt to wrong RSA key (center 1's key instead of center 0)
      const fakeShare = "80101" + crypto.randomBytes(32).toString("hex");
      const shareLabel = makeShareToCenterLabel(testPaperId);
      const wrongEncrypted = encryptTo(centerKeys[1].publicKey, Buffer.from(fakeShare, "utf8"), shareLabel);

      const payload = await makeSignedSharePayload(testPaperId, 0, 0, wrongEncrypted.toString("base64"));
      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(422);
      expect(res.body.error).to.include("Unable to decrypt share");
      expect(centerService.state.incidentCounters.decryptError).to.be.greaterThan(0);
    });

    it("GB-11: cross-paper signature replay returns 401 Unauthorized", async function () {
      // Publish Paper 2 on-chain
      const { paperId: paper2Id } = await publishTestPaper();

      // Sign payload intended for testPaperId
      const payload = await makeSignedSharePayload(testPaperId, 0, 0);

      // Replay the payload to Paper 2 without re-signing
      payload.paperId = paper2Id;

      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(401);
      expect(res.body.error).to.include("Signature");
    });

    it("GB-12: signer holding global CUSTODIAN_ROLE but not on paper's custodian list is rejected with 403", async function () {
      const extraCustodian = (await hre.ethers.getSigners())[18];
      const custodianRole = await chronoSeal.CUSTODIAN_ROLE();
      await chronoSeal.connect(deployer).grantRole(custodianRole, extraCustodian.address);

      const toCenterLabel = makeShareToCenterLabel(testPaperId);
      const encToCenter = encryptTo(centerKeys[0].publicKey, Buffer.from("dummy-share", "utf8"), toCenterLabel).toString("base64");

      const provider = chronoSeal.runner?.provider || chronoSeal.provider;
      const network = await provider.getNetwork();
      const contractAddress = await chronoSeal.getAddress();
      const payload = await createSignedSharePayload(
        extraCustodian,
        network.chainId,
        contractAddress,
        testPaperId,
        centerSigners[0].address,
        encToCenter,
        1000
      );

      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(403);
      expect(res.body.error).to.include("not an authorized custodian");
    });

    it("GB-13: replay to another center, chain id, or contract address fails EIP-191 digest verification with 401", async function () {
      const toCenterLabel = makeShareToCenterLabel(testPaperId);
      const encToCenter = encryptTo(centerKeys[0].publicKey, Buffer.from("dummy-share", "utf8"), toCenterLabel).toString("base64");
      const provider = chronoSeal.runner?.provider || chronoSeal.provider;
      const network = await provider.getNetwork();
      const contractAddress = await chronoSeal.getAddress();

      // 1. Replay to another center
      const payloadOtherCenter = await createSignedSharePayload(
        custSigners[0],
        network.chainId,
        contractAddress,
        testPaperId,
        centerSigners[1].address,
        encToCenter,
        1000
      );
      payloadOtherCenter.center = centerSigners[0].address;

      const res1 = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payloadOtherCenter);
      expect(res1.statusCode).to.equal(401);
      expect(res1.body.error).to.include("Signature");

      // 2. Replay to another chainId
      const payloadOtherChain = await createSignedSharePayload(
        custSigners[0],
        999999n,
        contractAddress,
        testPaperId,
        centerSigners[0].address,
        encToCenter,
        1000
      );
      const res2 = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payloadOtherChain);
      expect(res2.statusCode).to.equal(401);
      expect(res2.body.error).to.include("Signature");

      // 3. Replay to another contract address
      const payloadOtherContract = await createSignedSharePayload(
        custSigners[0],
        network.chainId,
        "0x000000000000000000000000000000000000dEaD",
        testPaperId,
        centerSigners[0].address,
        encToCenter,
        1000
      );
      const res3 = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payloadOtherContract);
      expect(res3.statusCode).to.equal(401);
      expect(res3.body.error).to.include("Signature");
    });
  });

  // =========================================================================
  // GROUP C: Time Gating
  // =========================================================================
  describe("Group C: Time Gating", function () {
    let centerService, centerPort, centerBaseUrl, testPaperId, releaseTime;

    beforeEach(async function () {
      const block = await hre.ethers.provider.getBlock("latest");
      releaseTime = block.timestamp + 500;
      const { outDir, paperId } = await publishTestPaper(releaseTime);
      testPaperId = paperId;

      centerService = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: path.join(outDir, "center_state_gc.json")
      });
      await centerService.init();
      centerPort = await centerService.start(0);
      centerBaseUrl = `http://127.0.0.1:${centerPort}`;
    });

    afterEach(async function () {
      if (centerService) {
        await centerService.stop();
        centerService = null;
      }
    });

    it("GC-01: push before release time T (at T-1) is rejected with HTTP 425 Too Early", async function () {
      await time.increaseTo(releaseTime - 1);

      const payload = await makeSignedSharePayload(testPaperId, 0, 0);
      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(425);
      expect(res.body.error).to.include("Release time T not yet reached");
      expect(centerService.state.incidentCounters.earlyRejection).to.be.greaterThan(0);
    });

    it("GC-02: push at exactly release time T is accepted with HTTP 200", async function () {
      await time.increaseTo(releaseTime);

      const payload = await makeSignedSharePayload(testPaperId, 0, 0);
      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(200);
      expect(res.body).to.deep.equal({ status: "stored" });
    });

    it("GC-03: host system clock past T while blockchain latest block is below T returns 425 (chain sovereignty)", async function () {
      // Do NOT advance chain time; latest block is still < releaseTime
      const payload = await makeSignedSharePayload(testPaperId, 0, 0);
      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);

      expect(res.statusCode).to.equal(425);
    });

    it("GC-04: 425 retry by real custodian daemon when center's view of the chain lags below T", async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();

      // Setup a mock center HTTP server that simulates 425 on first request, then 200 on retry
      let requestCount = 0;
      const lagServer = http.createServer((req, res) => {
        requestCount++;
        if (requestCount === 1) {
          res.writeHead(425, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Too Early: Release time T not yet reached on-chain", releaseTime }));
        } else {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "stored" }));
        }
      });
      await new Promise((r) => lagServer.listen(0, "127.0.0.1", r));
      const lagPort = lagServer.address().port;
      const lagEndpoint = `http://127.0.0.1:${lagPort}/receive-share`;

      try {
        // Authorize center with lagEndpoint on-chain before T
        const dummyCenterSigner = (await hre.ethers.getSigners())[17];
        const centerRole = await chronoSeal.CENTER_ROLE();
        await chronoSeal.connect(deployer).grantRole(centerRole, dummyCenterSigner.address);
        await chronoSeal.connect(owner).authorizeCenter(
          paperId,
          dummyCenterSigner.address,
          centerKeys[0].publicKey,
          lagEndpoint
        );

        // Advance to releaseTime
        await time.increaseTo(releaseTime);

        const paperHex = paperId.slice(2).toLowerCase();
        const custodianPkgDir = path.join(outDir, paperHex, "custodian-packages");

        const custodianService = new CustodianService({
          signer: custSigners[0],
          rsaPrivateKeyPem: custKeys[0].privateKey,
          contract: chronoSeal,
          packageDir: custodianPkgDir,
          stateFilePath: path.join(outDir, "cust_retry_gc04.json"),
          pollIntervalMs: 50,
          retryIntervalMs: 50,
          retryWindowMs: 2000,
          allowHttp: true,
          allowPrivateNetworks: true
        });

        await custodianService.init();

        // First tick: encounters 425
        const tick1 = await custodianService.tick();
        const rec1 = custodianService.state.getDeliveryRecord(paperId, dummyCenterSigner.address);
        expect(rec1.status).to.equal("pending");
        expect(rec1.attempts).to.equal(1);

        // Advance local time slightly so retryIntervalMs elapses
        await new Promise((r) => setTimeout(r, 60));

        // Second tick: retries and succeeds with 200
        const tick2 = await custodianService.tick();
        const rec2 = custodianService.state.getDeliveryRecord(paperId, dummyCenterSigner.address);
        expect(rec2.status).to.equal("success");
        expect(rec2.attempts).to.equal(2);
      } finally {
        await new Promise((r) => lagServer.close(r));
      }
    });
  });

  // =========================================================================
  // GROUP D: Idempotency & Conflict Handling
  // =========================================================================
  describe("Group D: Idempotency & Conflict Handling", function () {
    let centerService, centerPort, centerBaseUrl, testPaperId, testOutDir;

    beforeEach(async function () {
      const { outDir, releaseTime, paperId } = await publishTestPaper();
      await time.increaseTo(releaseTime);
      testPaperId = paperId;
      testOutDir = outDir;

      centerService = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: path.join(outDir, "center_state_gd.json")
      });
      await centerService.init();
      centerPort = await centerService.start(0);
      centerBaseUrl = `http://127.0.0.1:${centerPort}`;
    });

    afterEach(async function () {
      if (centerService) {
        await centerService.stop();
        centerService = null;
      }
    });

    it("GD-01: exact duplicate share retransmission returns 200 without creating duplicates", async function () {
      const payload = await makeSignedSharePayload(testPaperId, 0, 0);

      // Attempt 1
      const res1 = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);
      expect(res1.statusCode).to.equal(200);

      // Attempt 2 (exact same payload)
      const res2 = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload);
      expect(res2.statusCode).to.equal(200);
      expect(res2.body).to.deep.equal({ status: "stored" });

      const shares = centerService.state.getSharesForPaper(testPaperId);
      expect(shares.length).to.equal(1);
    });

    it("GD-02: re-encrypted identical share returns 200 without overwriting state", async function () {
      const rawShare = "80101" + crypto.randomBytes(32).toString("hex");
      const shareLabel = makeShareToCenterLabel(testPaperId);

      // Encrypt 1 (OAEP random padding 1)
      const enc1 = encryptTo(centerKeys[0].publicKey, Buffer.from(rawShare, "utf8"), shareLabel).toString("base64");
      // Encrypt 2 (OAEP fresh random padding 2, same plaintext)
      const enc2 = encryptTo(centerKeys[0].publicKey, Buffer.from(rawShare, "utf8"), shareLabel).toString("base64");
      expect(enc1).to.not.equal(enc2);

      const payload1 = await makeSignedSharePayload(testPaperId, 0, 0, enc1);
      const payload2 = await makeSignedSharePayload(testPaperId, 0, 0, enc2);

      const res1 = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload1);
      expect(res1.statusCode).to.equal(200);

      const res2 = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload2);
      expect(res2.statusCode).to.equal(200);
      expect(res2.body).to.deep.equal({ status: "stored" });

      const storedShare = centerService.state.getShare(testPaperId, custSigners[0].address);
      expect(storedShare.shareCiphertext).to.equal(enc1); // Retained original without churn
    });

    it("GD-03: conflicting share from same custodian returns 409 Conflict", async function () {
      const shareLabel = makeShareToCenterLabel(testPaperId);
      const rawShare1 = "80101" + crypto.randomBytes(32).toString("hex");
      const rawShare2 = "80101" + crypto.randomBytes(32).toString("hex"); // Conflicting plaintext

      const enc1 = encryptTo(centerKeys[0].publicKey, Buffer.from(rawShare1, "utf8"), shareLabel).toString("base64");
      const enc2 = encryptTo(centerKeys[0].publicKey, Buffer.from(rawShare2, "utf8"), shareLabel).toString("base64");

      const payload1 = await makeSignedSharePayload(testPaperId, 0, 0, enc1);
      const payload2 = await makeSignedSharePayload(testPaperId, 0, 0, enc2);

      const res1 = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload1);
      expect(res1.statusCode).to.equal(200);

      const res2 = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, payload2);
      expect(res2.statusCode).to.equal(409);
      expect(res2.body.error).to.include("Conflicting share");
      expect(centerService.state.incidentCounters.conflict).to.be.greaterThan(0);
    });
  });

  // =========================================================================
  // GROUP E: Reconstruction Engine (Feature F9)
  // =========================================================================
  describe("Group E: Reconstruction Engine (Feature F9)", function () {
    it("GE-01: exact k=3 shares reconstructs paper correctly", async function () {
      const { outDir, releaseTime, paperId, paperPlaintext, mockIpfs, center0K1Package } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      const paperHex = paperId.slice(2).toLowerCase();
      const collectedShares = [];

      for (let i = 0; i < 3; i++) {
        const custPkgPath = path.join(outDir, paperHex, "custodian-packages", `custodian-${custSigners[i].address.toLowerCase()}.json`);
        const custPkg = JSON.parse(fs.readFileSync(custPkgPath, "utf8"));
        const shareLabel = makeCustodianLabel(paperId);
        const decShare = decryptWith(custKeys[i].privateKey, Buffer.from(custPkg.encryptedShare, "base64"), shareLabel).toString("utf8");

        const toCenterLabel = makeShareToCenterLabel(paperId);
        const encToCenter = encryptTo(centerKeys[0].publicKey, Buffer.from(decShare, "utf8"), toCenterLabel).toString("base64");
        collectedShares.push({ custodian: custSigners[i].address, shareCiphertext: encToCenter });
      }

      const res = await reconstructPaper({
        paperId,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        centerK1Package: center0K1Package,
        shares: collectedShares,
        contract: chronoSeal,
        ipfs: mockIpfs
      });

      expect(res.plaintextBuffer.equals(paperPlaintext)).to.be.true;
      expect(res.successfulSubset).to.be.an("array").with.lengthOf(3);
      expect(res.successfulSubset).to.deep.equal([
        custSigners[0].address,
        custSigners[1].address,
        custSigners[2].address
      ]);
    });

    it("GE-02: > k shares (all n=5) reconstructs paper correctly", async function () {
      const { outDir, releaseTime, paperId, paperPlaintext, mockIpfs, center0K1Package } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      const paperHex = paperId.slice(2).toLowerCase();
      const collectedShares = [];

      for (let i = 0; i < 5; i++) {
        const custPkgPath = path.join(outDir, paperHex, "custodian-packages", `custodian-${custSigners[i].address.toLowerCase()}.json`);
        const custPkg = JSON.parse(fs.readFileSync(custPkgPath, "utf8"));
        const shareLabel = makeCustodianLabel(paperId);
        const decShare = decryptWith(custKeys[i].privateKey, Buffer.from(custPkg.encryptedShare, "base64"), shareLabel).toString("utf8");

        const toCenterLabel = makeShareToCenterLabel(paperId);
        const encToCenter = encryptTo(centerKeys[0].publicKey, Buffer.from(decShare, "utf8"), toCenterLabel).toString("base64");
        collectedShares.push({ custodian: custSigners[i].address, shareCiphertext: encToCenter });
      }

      const res = await reconstructPaper({
        paperId,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        centerK1Package: center0K1Package,
        shares: collectedShares,
        contract: chronoSeal,
        ipfs: mockIpfs
      });

      expect(res.plaintextBuffer.equals(paperPlaintext)).to.be.true;
      expect(res.successfulSubset).to.be.an("array").with.lengthOf(3);
      expect(res.successfulSubset).to.deep.equal([
        custSigners[0].address,
        custSigners[1].address,
        custSigners[2].address
      ]);
    });

    it("GE-03: 1 corrupted share among 4 shares recovered via combinatorial subset search", async function () {
      const { outDir, releaseTime, paperId, paperPlaintext, mockIpfs, center0K1Package } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      const paperHex = paperId.slice(2).toLowerCase();
      const collectedShares = [];

      // Add 1 corrupted share at position 0
      const corruptedShare = "80101" + crypto.randomBytes(32).toString("hex");
      const toCenterLabel = makeShareToCenterLabel(paperId);
      const encCorrupted = encryptTo(centerKeys[0].publicKey, Buffer.from(corruptedShare, "utf8"), toCenterLabel).toString("base64");
      collectedShares.push({ custodian: custSigners[0].address, shareCiphertext: encCorrupted });

      // Add 3 honest shares (custodians 1, 2, 3)
      for (let i = 1; i <= 3; i++) {
        const custPkgPath = path.join(outDir, paperHex, "custodian-packages", `custodian-${custSigners[i].address.toLowerCase()}.json`);
        const custPkg = JSON.parse(fs.readFileSync(custPkgPath, "utf8"));
        const shareLabel = makeCustodianLabel(paperId);
        const decShare = decryptWith(custKeys[i].privateKey, Buffer.from(custPkg.encryptedShare, "base64"), shareLabel).toString("utf8");

        const encToCenter = encryptTo(centerKeys[0].publicKey, Buffer.from(decShare, "utf8"), toCenterLabel).toString("base64");
        collectedShares.push({ custodian: custSigners[i].address, shareCiphertext: encToCenter });
      }

      const res = await reconstructPaper({
        paperId,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        centerK1Package: center0K1Package,
        shares: collectedShares,
        contract: chronoSeal,
        ipfs: mockIpfs,
        maxSubsetAttempts: 20
      });

      expect(res.plaintextBuffer.equals(paperPlaintext)).to.be.true;
      expect(res.successfulSubset).to.be.an("array").with.lengthOf(3);
      expect(res.successfulSubset).to.deep.equal([
        custSigners[1].address,
        custSigners[2].address,
        custSigners[3].address
      ]);
    });

    it("GE-04: < k shares strictly refuses reconstruction with clear threshold error", async function () {
      const { outDir, releaseTime, paperId, mockIpfs, center0K1Package } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      // Pass only 2 shares when k=3
      const collectedShares = [
        { custodian: custSigners[0].address, shareCiphertext: Buffer.from("dummy1").toString("base64") },
        { custodian: custSigners[1].address, shareCiphertext: Buffer.from("dummy2").toString("base64") }
      ];

      await expect(
        reconstructPaper({
          paperId,
          rsaPrivateKeyPem: centerKeys[0].privateKey,
          centerK1Package: center0K1Package,
          shares: collectedShares,
          contract: chronoSeal,
          ipfs: mockIpfs
        })
      ).to.be.rejectedWith(/insufficient.*shares/i);
    });

    it("GE-05: wrong center K1 package fails reconstruction with decryption error", async function () {
      const { outDir, releaseTime, paperId, mockIpfs } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      // Wrong K1 package (encrypted to center 1 instead of center 0)
      const paperHex = paperId.slice(2).toLowerCase();
      const center1PkgPath = path.join(outDir, paperHex, "center-packages", `center-${centerSigners[1].address.toLowerCase()}.json`);
      const center1K1Package = JSON.parse(fs.readFileSync(center1PkgPath, "utf8"));

      const collectedShares = [
        { custodian: custSigners[0].address, shareCiphertext: Buffer.from("dummy1").toString("base64") },
        { custodian: custSigners[1].address, shareCiphertext: Buffer.from("dummy2").toString("base64") },
        { custodian: custSigners[2].address, shareCiphertext: Buffer.from("dummy3").toString("base64") }
      ];

      await expect(
        reconstructPaper({
          paperId,
          rsaPrivateKeyPem: centerKeys[0].privateKey, // Center 0's private key
          centerK1Package: center1K1Package, // Center 1's package
          shares: collectedShares,
          contract: chronoSeal,
          ipfs: mockIpfs
        })
      ).to.be.rejectedWith(/failed to decrypt center K1/i);
    });

    it("GE-06: IPFS container SHA-256 hash mismatch fails BEFORE attempting decryption (Feature F9)", async function () {
      const { outDir, releaseTime, paperId, center0K1Package } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      // Tampered IPFS adapter returning altered container bytes
      const tamperedIpfs = {
        async get(cid) {
          return Buffer.from("CORRUPTED_CONTAINER_BYTES_THAT_DO_NOT_MATCH_HASH");
        }
      };

      const collectedShares = [
        { custodian: custSigners[0].address, shareCiphertext: Buffer.from("dummy1").toString("base64") },
        { custodian: custSigners[1].address, shareCiphertext: Buffer.from("dummy2").toString("base64") },
        { custodian: custSigners[2].address, shareCiphertext: Buffer.from("dummy3").toString("base64") }
      ];

      await expect(
        reconstructPaper({
          paperId,
          rsaPrivateKeyPem: centerKeys[0].privateKey,
          centerK1Package: center0K1Package,
          shares: collectedShares,
          contract: chronoSeal,
          ipfs: tamperedIpfs
        })
      ).to.be.rejectedWith(/SHA-256 hash mismatch/i);
    });

    it("GE-07: oversize IPFS container is rejected before processing", async function () {
      const { releaseTime, paperId, center0K1Package } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      const hugeIpfs = {
        async get(cid) {
          return Buffer.alloc(1024 * 1024 * 2); // 2 MB
        }
      };

      const dummyShares = [
        { custodian: custSigners[0].address, shareCiphertext: Buffer.from("dummy1").toString("base64") },
        { custodian: custSigners[1].address, shareCiphertext: Buffer.from("dummy2").toString("base64") },
        { custodian: custSigners[2].address, shareCiphertext: Buffer.from("dummy3").toString("base64") }
      ];

      await expect(
        reconstructPaper({
          paperId,
          rsaPrivateKeyPem: centerKeys[0].privateKey,
          centerK1Package: center0K1Package,
          shares: dummyShares,
          contract: chronoSeal,
          ipfs: hugeIpfs,
          maxContainerBytes: 1024 * 1024 // 1 MB limit
        })
      ).to.be.rejectedWith(/exceeds max allowed size/i);
    });

    it("GE-08: wrong paperId in container AAD fails reconstruction with authentication tag error", async function () {
      const { outDir, releaseTime, paperId, paperPlaintext, mockIpfs, center0K1Package } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      const paperHex = paperId.slice(2).toLowerCase();
      const collectedShares = [];
      for (let i = 0; i < 3; i++) {
        const custPkgPath = path.join(outDir, paperHex, "custodian-packages", `custodian-${custSigners[i].address.toLowerCase()}.json`);
        const custPkg = JSON.parse(fs.readFileSync(custPkgPath, "utf8"));
        const shareLabel = makeCustodianLabel(paperId);
        const decShare = decryptWith(custKeys[i].privateKey, Buffer.from(custPkg.encryptedShare, "base64"), shareLabel).toString("utf8");

        const toCenterLabel = makeShareToCenterLabel(paperId);
        const encToCenter = encryptTo(centerKeys[0].publicKey, Buffer.from(decShare, "utf8"), toCenterLabel).toString("base64");
        collectedShares.push({ custodian: custSigners[i].address, shareCiphertext: encToCenter });
      }

      // Re-encrypt dummy payload with fakePaperId in AAD
      const fakePaperId = "0x" + "aa".repeat(32);
      const dummyK = crypto.randomBytes(32);
      const tamperedContainer = encryptPaper(Buffer.from("tampered"), dummyK, fakePaperId);
      const tamperedHash = hre.ethers.sha256(tamperedContainer);

      const tamperedIpfs = {
        async get(cid) { return tamperedContainer; }
      };

      const mockContract = {
        async getPaper(pId) {
          return {
            paperId: pId,
            fileHash: tamperedHash, // hash matches so SHA-256 integrity check passes, isolating AAD check
            cid: "tampered-cid",
            releaseTime: 1000,
            threshold: 3,
            active: true
          };
        },
        runner: {
          provider: {
            async getBlock() { return { timestamp: 2000 }; }
          }
        }
      };

      await expect(
        reconstructPaper({
          paperId,
          rsaPrivateKeyPem: centerKeys[0].privateKey,
          centerK1Package: center0K1Package,
          shares: collectedShares,
          contract: mockContract,
          ipfs: tamperedIpfs
        })
      ).to.be.rejectedWith(/reconstruction failed across all/i);
    });

    it("GE-09: reconstruction refused below T even with shares injected into center state", async function () {
      const { outDir, paperId, mockIpfs, center0K1Package } = await publishTestPaper();
      // Notice: Do NOT advance chain time to releaseTime. Chain timestamp is < T.
      const statePath = path.join(outDir, "center_state_ge09.json");
      const centerService = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: statePath,
        centerK1Package: center0K1Package,
        ipfs: mockIpfs
      });
      await centerService.init();

      // Inject 3 dummy shares into state
      for (let i = 0; i < 3; i++) {
        centerService.state.recordShare(paperId, custSigners[i].address, Buffer.from("dummy").toString("base64"), 1000);
      }
      await centerService.state.save();

      const outFilePath = path.join(outDir, "reconstructed_ge09.txt");
      await expect(
        centerService.triggerReconstruction(paperId, outFilePath)
      ).to.be.rejectedWith(/cannot reconstruct before release time T/i);
    });

    it("GE-10: per-paper share cap check rejects excessive shares exceeding authorized custodian count", async function () {
      const { releaseTime, paperId } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      const statePath = path.join(scratchDir, "center_state_ge10.json");
      const centerService = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: statePath
      });
      await centerService.init();
      const port = await centerService.start(0);
      const url = `http://127.0.0.1:${port}`;

      try {
        // Send 5 valid shares from the 5 authorized custodians
        for (let i = 0; i < 5; i++) {
          const payload = await makeSignedSharePayload(paperId, i, 0);
          const res = await makeHttpRequest(`${url}/receive-share`, {
            method: "POST",
            headers: { "Content-Type": "application/json" }
          }, payload);
          expect(res.statusCode).to.equal(200);
        }

        // Now attempt to submit a 6th unique share from a custodian holding CUSTODIAN_ROLE
        const extraSigner = (await hre.ethers.getSigners())[19];
        const custodianRole = await chronoSeal.CUSTODIAN_ROLE();
        await chronoSeal.connect(deployer).grantRole(custodianRole, extraSigner.address);

        const toCenterLabel = makeShareToCenterLabel(paperId);
        const encToCenter = encryptTo(centerKeys[0].publicKey, Buffer.from("dummy-share-extra", "utf8"), toCenterLabel).toString("base64");
        const provider = chronoSeal.runner?.provider || chronoSeal.provider;
        const network = await provider.getNetwork();
        const contractAddress = await chronoSeal.getAddress();
        const payloadExtra = await createSignedSharePayload(
          extraSigner,
          network.chainId,
          contractAddress,
          paperId,
          centerSigners[0].address,
          encToCenter,
          1000
        );

        const resExtra = await makeHttpRequest(`${url}/receive-share`, {
          method: "POST",
          headers: { "Content-Type": "application/json" }
        }, payloadExtra);

        expect([400, 403]).to.include(resExtra.statusCode);
      } finally {
        await centerService.stop();
      }
    });

    it("GE-11: comprehensive combinatorial subset search: (2,3), (3,5), (5,9) corrupt shares at each position and worst-case positions (0,1)", async function () {
      // Tests combinatorial subset search under deterministic lexicographical backtracking order:
      // (k,n) = (2,3): C(3,2) = 3
      // (k,n) = (3,5): C(5,3) = 10
      // (k,n) = (5,9): C(9,5) = 126 <= 200 default bound
      const configs = [
        { k: 2, n: 3, expectedCombos: 3 },
        { k: 3, n: 5, expectedCombos: 10 },
        { k: 5, n: 9, expectedCombos: 126 }
      ];

      for (const cfg of configs) {
        const { k, n, expectedCombos } = cfg;
        const testPlaintext = Buffer.from(`ChronoSeal Combinatorial Test k=${k} n=${n}`, "utf8");
        const { generateKeys } = require("../lib/crypto/keysplit");
        const { K, K1, K2 } = generateKeys();
        const paperId = "0x" + crypto.randomBytes(32).toString("hex");

        const container = encryptPaper(testPlaintext, K, paperId);
        const ipfsMock = {
          async get(cid) { return container; }
        };

        const centerRsa = generateRsaKeyPair();
        const k1Label = Buffer.concat([
          Buffer.from("ChronoSeal/v1/center-k1/", "utf8"),
          Buffer.from(paperId.slice(2), "hex")
        ]);
        const centerK1Package = {
          paperId,
          center: centerSigners[0].address,
          encryptedK1: encryptTo(centerRsa.publicKey, K1, k1Label).toString("base64")
        };

        const rawShares = splitSecret(K2, n, k);
        const dummyCustodians = [];
        for (let i = 0; i < n; i++) {
          dummyCustodians.push(hre.ethers.Wallet.createRandom().address);
        }

        const mockContract = {
          async getPaper(pId) {
            return {
              paperId: pId,
              fileHash: hre.ethers.sha256(container),
              cid: "mock-cid",
              releaseTime: 1000,
              threshold: k,
              active: true
            };
          },
          runner: {
            provider: {
              async getBlock() { return { timestamp: 2000 }; }
            }
          }
        };

        // 1. Test 1 corrupt share at EACH index position 0 .. n-1
        for (let corruptIdx = 0; corruptIdx < n; corruptIdx++) {
          const sharesInput = [];
          for (let i = 0; i < n; i++) {
            let shareStr = rawShares[i];
            if (i === corruptIdx) {
              // Corrupt the share data while maintaining valid hex structure
              shareStr = "80101" + crypto.randomBytes(32).toString("hex");
            }
            const label = makeShareToCenterLabel(paperId);
            const enc = encryptTo(centerRsa.publicKey, Buffer.from(shareStr, "utf8"), label).toString("base64");
            sharesInput.push({
              custodian: dummyCustodians[i],
              shareCiphertext: enc
            });
          }

          const res = await reconstructPaper({
            paperId,
            rsaPrivateKeyPem: centerRsa.privateKey,
            centerK1Package,
            shares: sharesInput,
            contract: mockContract,
            ipfs: ipfsMock,
            maxSubsetAttempts: 200
          });

          expect(res.plaintextBuffer.equals(testPlaintext)).to.be.true;
        }

        // 2. For (k=5, n=9), test TWO corrupt shares at worst-case positions (indices 0 and 1)
        if (k === 5 && n === 9) {
          const sharesInput = [];
          for (let i = 0; i < n; i++) {
            let shareStr = rawShares[i];
            if (i === 0 || i === 1) {
              shareStr = "80101" + crypto.randomBytes(32).toString("hex");
            }
            const label = makeShareToCenterLabel(paperId);
            const enc = encryptTo(centerRsa.publicKey, Buffer.from(shareStr, "utf8"), label).toString("base64");
            sharesInput.push({
              custodian: dummyCustodians[i],
              shareCiphertext: enc
            });
          }

          const resWorst = await reconstructPaper({
            paperId,
            rsaPrivateKeyPem: centerRsa.privateKey,
            centerK1Package,
            shares: sharesInput,
            contract: mockContract,
            ipfs: ipfsMock,
            maxSubsetAttempts: 200
          });

          expect(resWorst.plaintextBuffer.equals(testPlaintext)).to.be.true;
        }
      }
    });
  });

  // =========================================================================
  // GROUP F: Persistence & Crash Resilience
  // =========================================================================
  describe("Group F: Persistence & Crash Resilience", function () {
    let centerService, centerPort, centerBaseUrl;

    afterEach(async function () {
      if (centerService) {
        await centerService.stop();
        centerService = null;
      }
    });

    it("GF-01: received shares survive daemon restart and can be reconstructed", async function () {
      const { outDir, releaseTime, paperId, paperPlaintext, mockIpfs, center0K1Package } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      const statePath = path.join(outDir, "center_state_gf01.json");

      // Instance 1: Receive 3 shares
      centerService = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: statePath,
        centerK1Package: center0K1Package,
        ipfs: mockIpfs
      });
      await centerService.init();
      centerPort = await centerService.start(0);
      centerBaseUrl = `http://127.0.0.1:${centerPort}`;

      const paperHex = paperId.slice(2).toLowerCase();
      for (let i = 0; i < 3; i++) {
        const custPkgPath = path.join(outDir, paperHex, "custodian-packages", `custodian-${custSigners[i].address.toLowerCase()}.json`);
        const custPkg = JSON.parse(fs.readFileSync(custPkgPath, "utf8"));
        const shareLabel = makeCustodianLabel(paperId);
        const decShare = decryptWith(custKeys[i].privateKey, Buffer.from(custPkg.encryptedShare, "base64"), shareLabel).toString("utf8");

        const toCenterLabel = makeShareToCenterLabel(paperId);
        const encToCenter = encryptTo(centerKeys[0].publicKey, Buffer.from(decShare, "utf8"), toCenterLabel).toString("base64");

        const payload = await makeSignedSharePayload(paperId, i, 0, encToCenter);
        await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
          method: "POST",
          headers: { "Content-Type": "application/json" }
        }, payload);
      }

      // Stop instance 1
      await centerService.stop();

      // Instance 2: Start fresh instance against same state file
      const service2 = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: statePath,
        centerK1Package: center0K1Package,
        ipfs: mockIpfs
      });
      await service2.init();

      // Verify loaded shares
      const loadedShares = service2.state.getSharesForPaper(paperId);
      expect(loadedShares.length).to.equal(3);

      // Reconstruct on instance 2
      const outFilePath = path.join(outDir, "reconstructed_gf01.txt");
      const recResult = await service2.triggerReconstruction(paperId, outFilePath);
      expect(recResult.plaintextBuffer.equals(paperPlaintext)).to.be.true;
    });

    it("GF-02: corrupted center state file is strictly refused at startup", async function () {
      const { outDir } = await publishTestPaper();
      const statePath = path.join(outDir, "corrupted_center_state.json");
      fs.writeFileSync(statePath, "{ NOT VALID JSON");

      const badService = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: statePath
      });

      await expect(badService.init()).to.be.rejectedWith(/Corrupted center state file/i);
    });

    it("GF-03: startup refusal if center address lacks CENTER_ROLE, RSA key mismatches on-chain key, center not authorized for paper, or K1 package is for different paper", async function () {
      const { outDir, paperId, center0K1Package } = await publishTestPaper();
      const nonRoleSigner = (await hre.ethers.getSigners())[19];

      // 1. address lacks CENTER_ROLE
      const s1 = new CenterService({
        centerAddress: nonRoleSigner.address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: path.join(outDir, "state_gf03_s1.json"),
        centerK1Package: center0K1Package,
        validateOnStartup: true
      });
      await expect(s1.init()).to.be.rejectedWith(/CENTER_ROLE/i);

      // 2. RSA key does not match on-chain registered public key
      const otherRsa = generateRsaKeyPair();
      const s2 = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: otherRsa.privateKey,
        contract: chronoSeal,
        stateFilePath: path.join(outDir, "state_gf03_s2.json"),
        configuredPaperId: paperId,
        centerK1Package: center0K1Package,
        validateOnStartup: true
      });
      await expect(s2.init()).to.be.rejectedWith(/RSA key/i);

      // 3. Not authorized for configured paper
      const otherPaperResult = await publishTestPaper();
      await chronoSeal.connect(owner).revokeCenter(otherPaperResult.paperId, centerSigners[0].address);
      const s3 = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: path.join(outDir, "state_gf03_s3.json"),
        configuredPaperId: otherPaperResult.paperId,
        centerK1Package: center0K1Package,
        validateOnStartup: true
      });
      await expect(s3.init()).to.be.rejectedWith(/not authorized/i);

      // 4. K1 package for a different paper
      const wrongK1 = { ...center0K1Package, paperId: "0x" + "bb".repeat(32) };
      const s4 = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: path.join(outDir, "state_gf03_s4.json"),
        configuredPaperId: paperId,
        centerK1Package: wrongK1,
        validateOnStartup: true
      });
      await expect(s4.init()).to.be.rejectedWith(/K1 package/i);

      // 5. K1 package ciphertext corrupted or undecryptable with local RSA key
      const corruptedK1 = {
        ...center0K1Package,
        encryptedK1: Buffer.from("corrupted-k1-ciphertext-not-valid-oaep").toString("base64")
      };
      const s5 = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: path.join(outDir, "state_gf03_s5.json"),
        configuredPaperId: paperId,
        centerK1Package: corruptedK1,
        validateOnStartup: true
      });
      await expect(s5.init()).to.be.rejectedWith(/failed to decrypt K1 package/i);

      // 6. Local CID mismatch against on-chain registered CID
      const wrongCidK1 = {
        ...center0K1Package,
        ipfsCid: "QmWrongCID1234567890abcdef"
      };
      const s6 = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: path.join(outDir, "state_gf03_s6.json"),
        configuredPaperId: paperId,
        centerK1Package: wrongCidK1,
        validateOnStartup: true
      });
      await expect(s6.init()).to.be.rejectedWith(/local CID/i);

      // 7. Local file hash mismatch against on-chain registered fileHash
      const wrongHashK1 = {
        ...center0K1Package,
        sha256Hash: "0x" + "ff".repeat(32)
      };
      const s7 = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: path.join(outDir, "state_gf03_s7.json"),
        configuredPaperId: paperId,
        centerK1Package: wrongHashK1,
        validateOnStartup: true
      });
      await expect(s7.init()).to.be.rejectedWith(/local file hash/i);
    });
  });

  // =========================================================================
  // GROUP G: HTTP Transport & Endpoint Hardening
  // =========================================================================
  describe("Group G: HTTP Transport & Hardening", function () {
    let centerService, centerPort, centerBaseUrl, testOutDir;

    beforeEach(async function () {
      const { outDir } = await publishTestPaper();
      testOutDir = outDir;

      centerService = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: path.join(outDir, "center_state_gg.json"),
        adminToken: "secret-admin-token-12345",
        maxBodyBytes: 1024, // 1 KB limit for testing
        maxRequestsPerWindow: 5,
        rateLimitWindowMs: 10000
      });
      await centerService.init();
      centerPort = await centerService.start(0);
      centerBaseUrl = `http://127.0.0.1:${centerPort}`;
    });

    afterEach(async function () {
      if (centerService) {
        await centerService.stop();
        centerService = null;
      }
    });

    it("GG-01: Express x-powered-by header is strictly disabled", async function () {
      const res = await makeHttpRequest(`${centerBaseUrl}/health`);
      expect(res.headers["x-powered-by"]).to.be.undefined;
    });

    it("GG-02: payload exceeding maxBodyBytes is rejected with HTTP 413 Payload Too Large", async function () {
      const hugeBody = JSON.stringify({ data: "x".repeat(2048) });
      const res = await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
        method: "POST",
        headers: { "Content-Type": "application/json" }
      }, hugeBody);

      expect(res.statusCode).to.equal(413);
      expect(res.body.error).to.include("Payload Too Large");
    });

    it("GG-03: rate limiter rejects requests exceeding quota with HTTP 429", async function () {
      // 5 requests allowed, 6th should return 429
      for (let i = 0; i < 5; i++) {
        const res = await makeHttpRequest(`${centerBaseUrl}/health`);
        expect(res.statusCode).to.equal(200);
      }

      const res6 = await makeHttpRequest(`${centerBaseUrl}/health`);
      expect(res6.statusCode).to.equal(429);
      expect(res6.body.error).to.include("Too Many Requests");
    });

    it("GG-04: GET /status enforces constant-time bearer token check; rejects missing/invalid token", async function () {
      // Missing auth header
      const res1 = await makeHttpRequest(`${centerBaseUrl}/status`);
      expect(res1.statusCode).to.equal(401);

      // Wrong token
      const res2 = await makeHttpRequest(`${centerBaseUrl}/status`, {
        headers: { Authorization: "Bearer wrong-token-xyz" }
      });
      expect(res2.statusCode).to.equal(401);

      // Valid token
      const res3 = await makeHttpRequest(`${centerBaseUrl}/status`, {
        headers: { Authorization: "Bearer secret-admin-token-12345" }
      });
      expect(res3.statusCode).to.equal(200);
      expect(res3.body.status).to.equal("ok");
    });

    it("GG-05: GET /status returns metadata but zero cryptographic secrets", async function () {
      const res = await makeHttpRequest(`${centerBaseUrl}/status`, {
        headers: { Authorization: "Bearer secret-admin-token-12345" }
      });

      expect(res.statusCode).to.equal(200);
      expect(res.body.centerAddress).to.equal(centerSigners[0].address.toLowerCase());
      expect(res.body.incidentCounters).to.be.an("object");

      const rawString = JSON.stringify(res.body);
      expect(rawString).to.not.include("BEGIN RSA PRIVATE KEY");
      expect(rawString).to.not.include("BEGIN PRIVATE KEY");
    });

    it("GG-06: unknown route returns 404, wrong HTTP method returns 404", async function () {
      const res1 = await makeHttpRequest(`${centerBaseUrl}/non-existent-route`);
      expect(res1.statusCode).to.equal(404);

      const res2 = await makeHttpRequest(`${centerBaseUrl}/receive-share`, { method: "GET" });
      expect(res2.statusCode).to.equal(404);

      const res3 = await makeHttpRequest(`${centerBaseUrl}/status`, { method: "POST" });
      expect(res3.statusCode).to.equal(404);
    });

    it("GG-07: server headersTimeout and requestTimeout configured", async function () {
      expect(centerService.server).to.exist;
      expect(centerService.server.headersTimeout).to.be.greaterThan(0);
      expect(centerService.server.requestTimeout).to.be.greaterThan(0);
    });
  });

  // =========================================================================
  // GROUP H: Secrets Hygiene & Information Leakage Scan
  // =========================================================================
  describe("Group H: Secrets Hygiene", function () {
    it("GH-01: zero raw keys or plaintext shares in state file, runtime logs, or responses", async function () {
      const { outDir, releaseTime, paperId, paperPlaintext, mockIpfs, center0K1Package } = await publishTestPaper();
      await time.increaseTo(releaseTime);

      const statePath = path.join(outDir, "center_state_gh01.json");
      const centerService = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: statePath,
        centerK1Package: center0K1Package,
        ipfs: mockIpfs
      });
      await centerService.init();
      const centerPort = await centerService.start(0);
      const centerBaseUrl = `http://127.0.0.1:${centerPort}`;

      const capturedLogs = [];
      const origLog = console.log;
      console.log = (...args) => capturedLogs.push(args.join(" "));

      let rawPlaintextShareToSearch;
      try {
        const paperHex = paperId.slice(2).toLowerCase();
        for (let i = 0; i < 3; i++) {
          const custPkgPath = path.join(outDir, paperHex, "custodian-packages", `custodian-${custSigners[i].address.toLowerCase()}.json`);
          const custPkg = JSON.parse(fs.readFileSync(custPkgPath, "utf8"));
          const shareLabel = makeCustodianLabel(paperId);
          const decShare = decryptWith(custKeys[i].privateKey, Buffer.from(custPkg.encryptedShare, "base64"), shareLabel).toString("utf8");

          if (i === 0) rawPlaintextShareToSearch = decShare;

          const toCenterLabel = makeShareToCenterLabel(paperId);
          const encToCenter = encryptTo(centerKeys[0].publicKey, Buffer.from(decShare, "utf8"), toCenterLabel).toString("base64");

          const payload = await makeSignedSharePayload(paperId, i, 0, encToCenter);
          await makeHttpRequest(`${centerBaseUrl}/receive-share`, {
            method: "POST",
            headers: { "Content-Type": "application/json" }
          }, payload);
        }

        const outFilePath = path.join(outDir, "reconstructed_gh01.txt");
        await centerService.triggerReconstruction(paperId, outFilePath);
      } finally {
        console.log = origLog;
        await centerService.stop();
      }

      // Check state file content
      const stateContent = fs.readFileSync(statePath, "utf8");
      expect(stateContent).to.not.include(rawPlaintextShareToSearch);
      expect(stateContent).to.not.include(centerKeys[0].privateKey);
      expect(stateContent).to.not.include(paperPlaintext.toString("utf8"));

      // Check captured logs
      for (const line of capturedLogs) {
        expect(line).to.not.include(rawPlaintextShareToSearch);
        expect(line).to.not.include(centerKeys[0].privateKey);
      }
    });

    it("GH-02: static source scan confirms zero occurrences of Math.random() in lib/center/ and scripts/center.js", function () {
      const centerFiles = [
        path.join(__dirname, "..", "lib", "center", "service.js"),
        path.join(__dirname, "..", "lib", "center", "state.js"),
        path.join(__dirname, "..", "lib", "center", "reconstruct.js"),
        path.join(__dirname, "..", "scripts", "center.js")
      ];

      for (const f of centerFiles) {
        const code = fs.readFileSync(f, "utf8");
        expect(code).to.not.include("Math.random(");
      }
    });

    it("GH-03: secrets-scanner negative control detects deliberately planted plaintext secret", function () {
      const plantedSecret = "SEC-TEST-PLANTED-PLAINTEXT-SECRET-12345";
      const dirtyLogs = ["Daemon started", `Debug share received: ${plantedSecret}`, "Operation done"];
      let caught = false;
      try {
        for (const l of dirtyLogs) {
          expect(l).to.not.include(plantedSecret);
        }
      } catch (err) {
        caught = true;
      }
      expect(caught, "Expected scanner to catch planted secret in logs").to.be.true;
    });

    it("GH-04: static scan confirms zero occurrences of rejectUnauthorized: false and NODE_TLS_REJECT_UNAUTHORIZED across lib/ and scripts/", function () {
      const dirs = [path.join(__dirname, "..", "lib"), path.join(__dirname, "..", "scripts")];
      for (const d of dirs) {
        const files = fs.readdirSync(d, { recursive: true });
        for (const f of files) {
          const fullPath = path.join(d, f);
          if (fs.statSync(fullPath).isFile() && fullPath.endsWith(".js")) {
            const content = fs.readFileSync(fullPath, "utf8");
            expect(content).to.not.include("rejectUnauthorized: false");
            expect(content).to.not.include("rejectUnauthorized:false");
            expect(content).to.not.include("NODE_TLS_REJECT_UNAUTHORIZED");
          }
        }
      }
    });
  });

  // =========================================================================
  // GROUP I: End-to-End System Integration Smoke Test
  // =========================================================================
  describe("Group I: End-to-End Multi-Party Smoke Test", function () {
    let centerService, centerPort, centerBaseUrl;

    afterEach(async function () {
      if (centerService) {
        await centerService.stop();
        centerService = null;
      }
    });

    it("GI-01: complete pipeline: Owner registers -> Custodians push at T -> Center receives -> Paper reconstructed byte-for-byte", async function () {
      const block = await hre.ethers.provider.getBlock("latest");
      const releaseTime = block.timestamp + 30;

      // Start Center 0 service
      const scratchSub = path.join(scratchDir, "smoke_gi01");
      fs.mkdirSync(scratchSub, { recursive: true });
      const statePath = path.join(scratchSub, "center_state_gi01.json");

      centerService = new CenterService({
        centerAddress: centerSigners[0].address,
        rsaPrivateKeyPem: centerKeys[0].privateKey,
        contract: chronoSeal,
        stateFilePath: statePath
      });
      await centerService.init();
      centerPort = await centerService.start(0);
      centerBaseUrl = `http://127.0.0.1:${centerPort}`;

      // 1. Owner flow creates paper and registers with Center 0's actual endpoint
      const centerReceiveUrl = `${centerBaseUrl}/receive-share`;
      const { outDir, paperId, paperPlaintext, mockIpfs, center0K1Package } = await publishTestPaper(
        releaseTime,
        centerReceiveUrl
      );

      centerService.centerK1Package = center0K1Package;
      centerService.ipfs = mockIpfs;

      // 2. Advance time to T
      await time.increaseTo(releaseTime);

      // 3. Custodians 0, 1, 2 run autonomous ticks to push shares to center
      for (let i = 0; i < 3; i++) {
        const custService = new CustodianService({
          signer: custSigners[i],
          rsaPrivateKeyPem: custKeys[i].privateKey,
          contract: chronoSeal,
          packageDir: outDir,
          stateFilePath: path.join(scratchSub, `cust_state_${i}.json`),
          allowHttp: true,
          allowPrivateNetworks: true
        });
        await custService.init();
        const tickRes = await custService.tick();
        expect(tickRes.status).to.equal("ok");
        await custService.stop();
      }

      // 4. Center triggers reconstruction
      const outFilePath = path.join(scratchSub, "reconstructed_smoke.txt");
      const recResult = await centerService.triggerReconstruction(paperId, outFilePath);

      // 5. Verify byte-for-byte plaintext recovery
      expect(recResult.plaintextBuffer.equals(paperPlaintext)).to.be.true;
      const onDiskBytes = fs.readFileSync(outFilePath);
      expect(onDiskBytes.equals(paperPlaintext)).to.be.true;
    });
  });
});
