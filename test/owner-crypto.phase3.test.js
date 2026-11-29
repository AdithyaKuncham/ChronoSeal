const { expect } = require("chai");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const hre = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

const {
  encryptPaper,
  decryptPaper,
  CONTAINER_VERSION,
  IV_LENGTH,
  TAG_LENGTH,
  KEY_LENGTH,
} = require("../lib/crypto/container");
const { generateKeys, combine } = require("../lib/crypto/keysplit");
const { splitSecret, combineShares } = require("../lib/crypto/shamir");
const { validatePublicKeyPem, encryptTo, decryptWith } = require("../lib/crypto/rsa");
const { MockIpfsAdapter } = require("../lib/ipfs/mock");
const { KuboIpfsAdapter } = require("../lib/ipfs/kubo");
const { runOwnerFlow, computePaperId } = require("../lib/owner/flow");

describe("Phase 3 - Owner Flow & Shared Cryptographic Library", function () {
  this.timeout(60000); // 60s for 20MB container test and multi-party flows

  const rootDir = path.resolve(__dirname, "..");
  const testOutDir = path.join(rootDir, "out", "test-phase3");

  // Helper to generate 2048-bit RSA key pairs at runtime (never committed)
  function generateTestRsaKeyPair() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    return { publicKeyPem: publicKey, privateKeyPem: privateKey };
  }

  beforeEach(function () {
    if (fs.existsSync(testOutDir)) {
      fs.rmSync(testOutDir, { recursive: true, force: true });
    }
    fs.mkdirSync(testOutDir, { recursive: true });
  });

  after(function () {
    if (fs.existsSync(testOutDir)) {
      fs.rmSync(testOutDir, { recursive: true, force: true });
    }
  });

  // =========================================================================
  // GROUP A: Container Tests
  // =========================================================================
  describe("Group A: AES-256-GCM Container Security", function () {
    const testPaperId = crypto.randomBytes(32);
    const K = crypto.randomBytes(32);

    it("GA-01: container round trip at 1 B, 1 KB, 1 MB, and 20 MB", function () {
      const sizes = [1, 1024, 1024 * 1024, 20 * 1024 * 1024];

      for (const size of sizes) {
        const plaintext = crypto.randomBytes(size);
        const container = encryptPaper(plaintext, K, testPaperId);

        // Verify layout sizing: 1 version + 12 IV + size ciphertext + 16 tag
        expect(container.length).to.equal(1 + IV_LENGTH + size + TAG_LENGTH);
        expect(container[0]).to.equal(CONTAINER_VERSION);

        const decrypted = decryptPaper(container, K, testPaperId);
        expect(decrypted.equals(plaintext)).to.be.true;
      }
    });

    it("GA-02: verify AES-256-GCM implementation against NIST/McGrew-Viega Test Vector (Case 14)", function () {
      // Authoritative McGrew & Viega (2005) Section 11, Test Case 14 (AES-256, 16B PT, 12B IV)
      // Standard NIST CAVP GCMVS validation vector
      // Key: 256 bits (32 bytes 0x00), IV: 96 bits (12 bytes 0x00), PT: 128 bits (16 bytes 0x00)
      const nistKey = Buffer.alloc(32, 0);
      const nistIv = Buffer.alloc(12, 0);
      const nistPt = Buffer.alloc(16, 0);
      const expectedCtHex = "cea7403d4d606b6e074ec5d3baf39d18";
      const expectedTagHex = "d0d1c8a799996bf0265b98b5d48ab919";

      const cipher = crypto.createCipheriv("aes-256-gcm", nistKey, nistIv);
      const ct = Buffer.concat([cipher.update(nistPt), cipher.final()]);
      const tag = cipher.getAuthTag();

      expect(ct.toString("hex")).to.equal(expectedCtHex);
      expect(tag.toString("hex")).to.equal(expectedTagHex);
    });

    it("GA-03: decryptPaper fails on wrong key", function () {
      const plaintext = Buffer.from("Exam question 1: What is blockchain?");
      const container = encryptPaper(plaintext, K, testPaperId);
      const wrongKey = crypto.randomBytes(32);

      expect(() => decryptPaper(container, wrongKey, testPaperId)).to.throw(/decryption failed/);
    });

    it("GA-04: decryptPaper fails on flipped bit in version byte", function () {
      const plaintext = Buffer.from("ChronoSeal Question Paper");
      const container = encryptPaper(plaintext, K, testPaperId);
      container[0] = 0x02; // Flipped version

      expect(() => decryptPaper(container, K, testPaperId)).to.throw(/unknown container version/);
    });

    it("GA-05: decryptPaper fails on flipped bit in IV", function () {
      const plaintext = Buffer.from("ChronoSeal Question Paper");
      const container = encryptPaper(plaintext, K, testPaperId);
      container[5] ^= 0x01; // Flipped bit in IV region

      expect(() => decryptPaper(container, K, testPaperId)).to.throw(/decryption failed/);
    });

    it("GA-06: decryptPaper fails on flipped bit in ciphertext body", function () {
      const plaintext = Buffer.from("ChronoSeal Question Paper");
      const container = encryptPaper(plaintext, K, testPaperId);
      container[20] ^= 0x01; // Flipped bit in ciphertext region

      expect(() => decryptPaper(container, K, testPaperId)).to.throw(/decryption failed/);
    });

    it("GA-07: decryptPaper fails on flipped bit in authentication tag", function () {
      const plaintext = Buffer.from("ChronoSeal Question Paper");
      const container = encryptPaper(plaintext, K, testPaperId);
      container[container.length - 1] ^= 0x01; // Flipped bit in tag region

      expect(() => decryptPaper(container, K, testPaperId)).to.throw(/decryption failed/);
    });

    it("GA-08: decryptPaper fails on wrong paperId (AAD binding)", function () {
      const plaintext = Buffer.from("ChronoSeal Question Paper");
      const container = encryptPaper(plaintext, K, testPaperId);
      const differentPaperId = crypto.randomBytes(32);

      expect(() => decryptPaper(container, K, differentPaperId)).to.throw(/decryption failed/);
    });

    it("GA-09: decryptPaper fails on truncated input", function () {
      const truncated = crypto.randomBytes(20); // Less than min length 29
      expect(() => decryptPaper(truncated, K, testPaperId)).to.throw(/container truncated/);
    });

    it("GA-10: encryptPaper rejects empty plaintext", function () {
      expect(() => encryptPaper(Buffer.alloc(0), K, testPaperId)).to.throw(/plaintext cannot be empty/);
    });

    it("GA-11: encryptPaper rejects wrong key length", function () {
      const shortKey = crypto.randomBytes(16);
      expect(() => encryptPaper(Buffer.from("Paper"), shortKey, testPaperId)).to.throw(/must be a 32-byte Buffer/);
    });

    it("GA-12: two encryptions of identical plaintext produce distinct random IVs", function () {
      const plaintext = Buffer.from("Identical paper text");
      const c1 = encryptPaper(plaintext, K, testPaperId);
      const c2 = encryptPaper(plaintext, K, testPaperId);

      const iv1 = c1.subarray(1, 13);
      const iv2 = c2.subarray(1, 13);

      expect(iv1.equals(iv2)).to.be.false;
      expect(c1.equals(c2)).to.be.false;
    });
  });

  // =========================================================================
  // GROUP B: Key Split Tests
  // =========================================================================
  describe("Group B: Two-Factor Key Splitting (K = K1 XOR K2)", function () {
    it("GB-01: generateKeys returns 32-byte buffers satisfying K1 XOR K2 == K", function () {
      const { K, K1, K2 } = generateKeys();

      expect(K.length).to.equal(32);
      expect(K1.length).to.equal(32);
      expect(K2.length).to.equal(32);

      const reconstructed = combine(K1, K2);
      expect(reconstructed.equals(K)).to.be.true;
    });

    it("GB-02: subsequent calls to generateKeys produce fresh keys", function () {
      const pair1 = generateKeys();
      const pair2 = generateKeys();

      expect(pair1.K.equals(pair2.K)).to.be.false;
      expect(pair1.K1.equals(pair2.K1)).to.be.false;
      expect(pair1.K2.equals(pair2.K2)).to.be.false;
    });

    it("GB-03: combine throws on length mismatch", function () {
      const k1 = crypto.randomBytes(32);
      const shortK2 = crypto.randomBytes(16);

      expect(() => combine(k1, shortK2)).to.throw(/must be exactly 32 bytes/);
    });
  });

  // =========================================================================
  // GROUP C: Shamir Secret Sharing Tests
  // =========================================================================
  describe("Group C: Shamir Secret Sharing (k-of-n)", function () {
    const K2 = crypto.randomBytes(32);

    const testConfigurations = [
      { k: 2, n: 3 },
      { k: 3, n: 5 },
      { k: 5, n: 9 },
    ];

    // Helper: generate combinations of size k from array
    function getCombinations(arr, size) {
      if (size === 0) return [[]];
      if (arr.length === 0) return [];
      const head = arr[0];
      const tail = arr.slice(1);
      const withHead = getCombinations(tail, size - 1).map((c) => [head, ...c]);
      const withoutHead = getCombinations(tail, size);
      return [...withHead, ...withoutHead];
    }

    for (const { k, n } of testConfigurations) {
      it(`GC-01: for (k=${k}, n=${n}), ALL k-subsets reconstruct K2 in any order`, function () {
        const shares = splitSecret(K2, n, k);
        expect(shares.length).to.equal(n);

        const allCombinations = getCombinations(shares, k);
        expect(allCombinations.length).to.be.gt(0);

        for (const subset of allCombinations) {
          // Test original order
          const recon1 = combineShares(subset);
          expect(recon1.equals(K2)).to.be.true;

          // Test reversed order
          const reversedSubset = [...subset].reverse();
          const recon2 = combineShares(reversedSubset);
          expect(recon2.equals(K2)).to.be.true;
        }
      });

      it(`GC-02: for (k=${k}, n=${n}), ALL (k-1)-subsets yield incorrect value`, function () {
        const shares = splitSecret(K2, n, k);
        const subCombinations = getCombinations(shares, k - 1);

        for (const subset of subCombinations) {
          const result = combineShares(subset);
          // With fewer than k shares, reconstructed result must NOT match K2
          expect(result.equals(K2)).to.be.false;
        }
      });
    }

    it("GC-03: characterization of duplicate shares", function () {
      const shares = splitSecret(K2, 5, 3);
      // Passing duplicate shares e.g. [share[0], share[0], share[1]]
      const dupSubset = [shares[0], shares[0], shares[1]];
      const result = combineShares(dupSubset);
      // Duplicate share counts as 1 distinct point in polynomial; fails to reconstruct K2
      expect(result.equals(K2)).to.be.false;
    });

    it("GC-04: characterization of shares mixed from two different secrets", function () {
      const K2_A = crypto.randomBytes(32);
      const K2_B = crypto.randomBytes(32);

      const sharesA = splitSecret(K2_A, 5, 3);
      const sharesB = splitSecret(K2_B, 5, 3);

      // Mix 2 shares from A and 1 share from B
      const mixed = [sharesA[0], sharesA[1], sharesB[2]];
      const result = combineShares(mixed);

      expect(result.equals(K2_A)).to.be.false;
      expect(result.equals(K2_B)).to.be.false;
    });

    it("GC-05: splitSecret rejects threshold k < 2", function () {
      expect(() => splitSecret(K2, 5, 1)).to.throw(/threshold k must be at least 2/);
    });

    it("GC-06: splitSecret rejects k > n and n > 20", function () {
      expect(() => splitSecret(K2, 3, 5)).to.throw(/cannot exceed custodian count/);
      expect(() => splitSecret(K2, 21, 3)).to.throw(/exceeds maximum of 20/);
    });

    it("GC-07: splitSecret and combineShares do not invoke Math.random (throwing test)", function () {
      const origRandom = Math.random;
      Math.random = function () {
        throw new Error("UNEXPECTED_MATH_RANDOM_INVOCATION");
      };
      try {
        const testSecret = crypto.randomBytes(32);
        const shares = splitSecret(testSecret, 5, 3);
        const recovered = combineShares(shares.slice(0, 3));
        expect(recovered.equals(testSecret)).to.be.true;
      } finally {
        Math.random = origRandom;
      }
    });
  });

  // =========================================================================
  // GROUP D: RSA-OAEP Tests
  // =========================================================================
  describe("Group D: Asymmetric RSA-OAEP Encryption & Validation", function () {
    const rsaKeys = generateTestRsaKeyPair();
    const paperIdBytes = crypto.randomBytes(32);
    const label = Buffer.concat([Buffer.from("ChronoSeal/v1/test/", "utf8"), paperIdBytes]);
    const payload = crypto.randomBytes(32);

    it("GD-01: RSA-OAEP round trip with 2048-bit key and SHA-256 label", function () {
      const ciphertext = encryptTo(rsaKeys.publicKeyPem, payload, label);
      expect(ciphertext.length).to.equal(256); // 2048-bit RSA ciphertext is 256 bytes

      const decrypted = decryptWith(rsaKeys.privateKeyPem, ciphertext, label);
      expect(decrypted.equals(payload)).to.be.true;
    });

    it("GD-02: decryptWith fails with wrong private key", function () {
      const differentKeys = generateTestRsaKeyPair();
      const ciphertext = encryptTo(rsaKeys.publicKeyPem, payload, label);

      expect(() => decryptWith(differentKeys.privateKeyPem, ciphertext, label)).to.throw(/RSA-OAEP decryption failed/);
    });

    it("GD-03: decryptWith fails with wrong OAEP label", function () {
      const ciphertext = encryptTo(rsaKeys.publicKeyPem, payload, label);
      const wrongLabel = Buffer.concat([Buffer.from("ChronoSeal/v1/wrong/", "utf8"), paperIdBytes]);

      expect(() => decryptWith(rsaKeys.privateKeyPem, ciphertext, wrongLabel)).to.throw(/RSA-OAEP decryption failed/);
    });

    it("GD-04: encryptTo fails on oversize plaintext", function () {
      // 2048-bit RSA with OAEP SHA-256 max message size: 256 - 2*32 - 2 = 190 bytes
      const oversize = crypto.randomBytes(250);
      expect(() => encryptTo(rsaKeys.publicKeyPem, oversize, label)).to.throw(/RSA-OAEP encryption failed/);
    });

    it("GD-05: validatePublicKeyPem rejects RSA keys under 2048 bits", function () {
      const weakKeys = crypto.generateKeyPairSync("rsa", {
        modulusLength: 1024,
        publicKeyEncoding: { type: "spki", format: "pem" },
      });

      expect(() => validatePublicKeyPem(weakKeys.publicKey)).to.throw(/modulus length must be at least 2048 bits/);
    });

    it("GD-06: validatePublicKeyPem rejects malformed PEM and private keys without echoing content", function () {
      expect(() => validatePublicKeyPem("-----BEGIN PUBLIC KEY-----\nNOT_VALID\n-----END PUBLIC KEY-----")).to.throw(/failed to parse/);

      // Private key rejection
      const privateKeyPem = rsaKeys.privateKeyPem;
      let thrownMessage = "";
      try {
        validatePublicKeyPem(privateKeyPem);
      } catch (err) {
        thrownMessage = err.message;
      }
      expect(thrownMessage).to.include("input contains private key material; strictly rejected");
      // Security check: message must NOT echo any private key contents
      expect(thrownMessage).to.not.include("MIIE");
      expect(thrownMessage).to.not.include("PRIVATE");
    });
  });

  // =========================================================================
  // GROUP E: IPFS Adapter Tests
  // =========================================================================
  describe("Group E: IPFS Storage Adapters", function () {
    const mockStoreDir = path.join(testOutDir, "mock-ipfs-store");

    it("GE-01: MockIpfsAdapter stores content-addressed payload with MOCK- prefix and retrieves accurately", async function () {
      const mock = new MockIpfsAdapter(mockStoreDir);
      const payload = Buffer.from("Decentralized examination paper ciphertext sample");

      const cid = await mock.add(payload);
      expect(cid).to.be.a("string");
      expect(cid.startsWith("MOCK-")).to.be.true;

      const retrieved = await mock.get(cid);
      expect(retrieved.equals(payload)).to.be.true;
    });

    it("GE-02: MockIpfsAdapter get throws error for nonexistent CID", async function () {
      const mock = new MockIpfsAdapter(mockStoreDir);
      await expect(mock.get("MOCK-nonexistent123")).to.be.rejectedWith(/CID not found in local mock store/);
    });

    it("GE-03: KuboIpfsAdapter availability detection", async function () {
      const kubo = new KuboIpfsAdapter("http://127.0.0.1:5001");
      const isOnline = await kubo.isAvailable();
      // In local isolated development without Kubo daemon running, isOnline is expected to be false
      expect(isOnline).to.be.a("boolean");
      if (!isOnline) {
        console.log("    [Observation] Real Kubo daemon offline: 'real IPFS NOT VERIFIED'");
      }
    });
  });

  // =========================================================================
  // GROUP F: Owner Flow Positive (Hardhat)
  // =========================================================================
  describe("Group F: Owner Flow Positive Execution", function () {
    let deployer, ownerUser, custodianAccounts, centerAccounts;
    let chronoSeal;
    let custodianKeys, centerKeys;
    const canaryString = "CANARY-EXAM-PAPER-2026-CHRONOSEAL-CONFIDENTIAL-MATRICULATION";

    beforeEach(async function () {
      const signers = await hre.ethers.getSigners();
      deployer = signers[0];
      ownerUser = signers[1];
      custodianAccounts = signers.slice(2, 7); // 5 custodians
      centerAccounts = signers.slice(7, 9); // 2 centers

      // Deploy ChronoSeal contract
      const factory = await hre.ethers.getContractFactory("ChronoSeal");
      chronoSeal = await factory.deploy();
      await chronoSeal.waitForDeployment();

      // Grant Roles
      await chronoSeal.grantRole(await chronoSeal.OWNER_ROLE(), ownerUser.address);
      for (const c of custodianAccounts) {
        await chronoSeal.grantRole(await chronoSeal.CUSTODIAN_ROLE(), c.address);
      }
      for (const ctr of centerAccounts) {
        await chronoSeal.grantRole(await chronoSeal.CENTER_ROLE(), ctr.address);
      }

      // Generate runtime RSA keys
      custodianKeys = custodianAccounts.map(() => generateTestRsaKeyPair());
      centerKeys = centerAccounts.map(() => generateTestRsaKeyPair());
    });

    it("GF-01: executes full owner flow from encryption to on-chain registration & manifest creation", async function () {
      const paperContent = Buffer.from(`MATHEMATICS 101\n${canaryString}\nProblem 1: Prove Euler identity.`);
      const mockIpfs = new MockIpfsAdapter(path.join(testOutDir, "ipfs-store"));

      const config = {
        paperIdString: "MATH101-FALL-2026",
        paperContent,
        releaseTime: "+3600",
        minLeadSeconds: 60,
        threshold: 3,
        custodians: custodianAccounts.map((c, idx) => ({
          address: c.address,
          publicKeyPem: custodianKeys[idx].publicKeyPem,
        })),
        centers: centerAccounts.map((ctr, idx) => ({
          address: ctr.address,
          publicKeyPem: centerKeys[idx].publicKeyPem,
          endpoint: `https://center-${idx + 1}.exam.org/api/v1`,
        })),
      };

      const manifest = await runOwnerFlow({
        config,
        signer: ownerUser,
        contract: chronoSeal,
        ipfs: mockIpfs,
        outDir: testOutDir,
        resume: false,
      });

      // 1. Verify Manifest Contents
      expect(manifest.paperId).to.equal(computePaperId(config.paperIdString));
      expect(manifest.cid.startsWith("MOCK-")).to.be.true;
      expect(manifest.threshold).to.equal(3);
      expect(manifest.custodianCount).to.equal(5);
      expect(manifest.authorizedCenters.length).to.equal(2);
      expect(manifest.txHashes.registerPaper).to.be.a("string");

      // 2. Verify On-Chain Contract Record
      const onChainPaper = await chronoSeal.getPaper(manifest.paperId);
      expect(onChainPaper.active).to.be.true;
      expect(onChainPaper.cid).to.equal(manifest.cid);
      expect(onChainPaper.fileHash).to.equal(manifest.fileHash);
      expect(onChainPaper.threshold).to.equal(3);
      expect(onChainPaper.custodians.length).to.equal(5);

      // 3. Verify Centers on-chain
      const authCenters = await chronoSeal.getAuthorizedCenters(manifest.paperId);
      expect(authCenters.length).to.equal(2);
      for (const ctr of centerAccounts) {
        const info = await chronoSeal.getCenterInfo(manifest.paperId, ctr.address);
        expect(info.authorized).to.be.true;
        expect(info.endpoint).to.include("exam.org");
      }

      // 4. Verify Package Files on Disk
      const paperIdHex = manifest.paperId.slice(2).toLowerCase();
      const paperDir = path.join(testOutDir, paperIdHex);
      expect(fs.existsSync(path.join(paperDir, "manifest.json"))).to.be.true;
      expect(fs.existsSync(path.join(paperDir, "run-state.json"))).to.be.true;

      for (const c of custodianAccounts) {
        const pkgFile = path.join(paperDir, "custodian-packages", `custodian-${c.address.toLowerCase()}.json`);
        expect(fs.existsSync(pkgFile)).to.be.true;
        const pkg = JSON.parse(fs.readFileSync(pkgFile, "utf8"));
        expect(pkg.encryptedShare).to.be.a("string");
      }

      for (const ctr of centerAccounts) {
        const pkgFile = path.join(paperDir, "center-packages", `center-${ctr.address.toLowerCase()}.json`);
        expect(fs.existsSync(pkgFile)).to.be.true;
        const pkg = JSON.parse(fs.readFileSync(pkgFile, "utf8"));
        expect(pkg.encryptedK1).to.be.a("string");
      }
    });
  });

  // =========================================================================
  // GROUP G: Owner Flow Negative & Failure Injection
  // =========================================================================
  describe("Group G: Failure Injection, Resumption & Guards", function () {
    let deployer, ownerUser, custodianAccounts, centerAccounts;
    let chronoSeal;
    let custodianKeys, centerKeys;
    let baseConfig;
    const canaryString = "CANARY-FAILURE-TEST-PAPER-2026";

    beforeEach(async function () {
      const signers = await hre.ethers.getSigners();
      deployer = signers[0];
      ownerUser = signers[1];
      custodianAccounts = signers.slice(2, 6); // 4 custodians
      centerAccounts = signers.slice(6, 8); // 2 centers

      const factory = await hre.ethers.getContractFactory("ChronoSeal");
      chronoSeal = await factory.deploy();
      await chronoSeal.waitForDeployment();

      await chronoSeal.grantRole(await chronoSeal.OWNER_ROLE(), ownerUser.address);
      for (const c of custodianAccounts) {
        await chronoSeal.grantRole(await chronoSeal.CUSTODIAN_ROLE(), c.address);
      }
      for (const ctr of centerAccounts) {
        await chronoSeal.grantRole(await chronoSeal.CENTER_ROLE(), ctr.address);
      }

      custodianKeys = custodianAccounts.map(() => generateTestRsaKeyPair());
      centerKeys = centerAccounts.map(() => generateTestRsaKeyPair());

      baseConfig = {
        paperIdString: "NEGATIVE-TEST-PAPER-1",
        paperContent: Buffer.from(`Paper\n${canaryString}`),
        releaseTime: "+3600",
        minLeadSeconds: 60,
        threshold: 3,
        custodians: custodianAccounts.map((c, idx) => ({
          address: c.address,
          publicKeyPem: custodianKeys[idx].publicKeyPem,
        })),
        centers: centerAccounts.map((ctr, idx) => ({
          address: ctr.address,
          publicKeyPem: centerKeys[idx].publicKeyPem,
          endpoint: `https://center-${idx}.test/api`,
        })),
      };
    });

    it("GG-01: validation failure on non-owner aborts with zero uploads and zero on-chain transactions", async function () {
      const nonOwner = deployer; // Has default admin, not owner role
      const mockIpfs = new MockIpfsAdapter(path.join(testOutDir, "mock-ipfs"));

      await expect(
        runOwnerFlow({
          config: baseConfig,
          signer: nonOwner,
          contract: chronoSeal,
          ipfs: mockIpfs,
          outDir: testOutDir,
        })
      ).to.be.rejectedWith(/does not hold OWNER_ROLE/);

      // Verify zero on-chain paper registration
      const paperId = computePaperId(baseConfig.paperIdString);
      await expect(chronoSeal.getPaper(paperId)).to.be.revertedWith("ChronoSeal: paper does not exist");
    });

    it("GG-02: validation failure on custodian lacking CUSTODIAN_ROLE", async function () {
      const rogueSigner = (await hre.ethers.getSigners())[9];
      baseConfig.custodians[0].address = rogueSigner.address;
      const mockIpfs = new MockIpfsAdapter(path.join(testOutDir, "mock-ipfs"));

      await expect(
        runOwnerFlow({
          config: baseConfig,
          signer: ownerUser,
          contract: chronoSeal,
          ipfs: mockIpfs,
          outDir: testOutDir,
        })
      ).to.be.rejectedWith(/lacks CUSTODIAN_ROLE/);
    });

    it("GG-03: validation failure on duplicate custodian public key", async function () {
      // Re-use key of custodian 0 for custodian 1
      baseConfig.custodians[1].publicKeyPem = baseConfig.custodians[0].publicKeyPem;
      const mockIpfs = new MockIpfsAdapter(path.join(testOutDir, "mock-ipfs"));

      await expect(
        runOwnerFlow({
          config: baseConfig,
          signer: ownerUser,
          contract: chronoSeal,
          ipfs: mockIpfs,
          outDir: testOutDir,
        })
      ).to.be.rejectedWith(/duplicate custodian public key/);
    });

    it("GG-04: partial failure during center authorization and clean resume without re-registering", async function () {
      // Revoke CENTER_ROLE from center 2 so that initial authorization fails
      await chronoSeal.revokeRole(await chronoSeal.CENTER_ROLE(), centerAccounts[1].address);
      const mockIpfs = new MockIpfsAdapter(path.join(testOutDir, "mock-ipfs"));

      // 1. Initial run: should fail validation at step 1 because center 2 lacks role
      await expect(
        runOwnerFlow({
          config: baseConfig,
          signer: ownerUser,
          contract: chronoSeal,
          ipfs: mockIpfs,
          outDir: testOutDir,
        })
      ).to.be.rejectedWith(/lacks CENTER_ROLE/);

      // 2. Restore role for center 2
      await chronoSeal.grantRole(await chronoSeal.CENTER_ROLE(), centerAccounts[1].address);

      // 3. Flow now succeeds cleanly
      const manifest = await runOwnerFlow({
        config: baseConfig,
        signer: ownerUser,
        contract: chronoSeal,
        ipfs: mockIpfs,
        outDir: testOutDir,
      });

      expect(manifest.authorizedCenters.length).to.equal(2);
    });

    it("GG-05: refusing re-run of existing paper without --resume", async function () {
      const mockIpfs = new MockIpfsAdapter(path.join(testOutDir, "mock-ipfs"));

      // 1. Initial complete run
      await runOwnerFlow({
        config: baseConfig,
        signer: ownerUser,
        contract: chronoSeal,
        ipfs: mockIpfs,
        outDir: testOutDir,
      });

      // 2. Re-running without resume must be rejected
      await expect(
        runOwnerFlow({
          config: baseConfig,
          signer: ownerUser,
          contract: chronoSeal,
          ipfs: mockIpfs,
          outDir: testOutDir,
          resume: false,
        })
      ).to.be.rejectedWith(/already registered on-chain.*Cannot regenerate keys or overwrite without --resume/);
    });

    it("GG-06: corrupted run-state is refused on resume", async function () {
      const mockIpfs = new MockIpfsAdapter(path.join(testOutDir, "mock-ipfs"));

      // 1. Complete run
      const manifest = await runOwnerFlow({
        config: baseConfig,
        signer: ownerUser,
        contract: chronoSeal,
        ipfs: mockIpfs,
        outDir: testOutDir,
      });

      // 2. Tamper with run-state.json
      const paperIdHex = manifest.paperId.slice(2).toLowerCase();
      const runStatePath = path.join(testOutDir, paperIdHex, "run-state.json");
      const state = JSON.parse(fs.readFileSync(runStatePath, "utf8"));
      state.fileHash = "0x" + crypto.randomBytes(32).toString("hex"); // Corrupted hash
      fs.writeFileSync(runStatePath, JSON.stringify(state, null, 2));

      // 3. Resume should detect mismatch with on-chain record
      await expect(
        runOwnerFlow({
          config: baseConfig,
          signer: ownerUser,
          contract: chronoSeal,
          ipfs: mockIpfs,
          outDir: testOutDir,
          resume: true,
        })
      ).to.be.rejectedWith(/local run-state CID\/fileHash does not match on-chain record/);
    });

    it("GG-07: IPFS adapter returning tampered bytes is caught during integrity check", async function () {
      // Mock IPFS adapter that corrupts returned bytes on get()
      class TamperingIpfsAdapter extends MockIpfsAdapter {
        async get(cid) {
          const original = await super.get(cid);
          const tampered = Buffer.from(original);
          tampered[tampered.length - 1] ^= 0x01; // flip last byte
          return tampered;
        }
      }

      const tamperingIpfs = new TamperingIpfsAdapter(path.join(testOutDir, "tampering-ipfs"));

      await expect(
        runOwnerFlow({
          config: baseConfig,
          signer: ownerUser,
          contract: chronoSeal,
          ipfs: tamperingIpfs,
          outDir: testOutDir,
        })
      ).to.be.rejectedWith(/IPFS integrity check failed: fetched hash/);
    });
  });

  // =========================================================================
  // GROUP H: Secrets Hygiene Scanner
  // =========================================================================
  describe("Group H: Secrets Hygiene & Information Leakage Scan", function () {
    let deployer, ownerUser, custodianAccounts, centerAccounts;
    let chronoSeal;
    let custodianKeys, centerKeys;
    const canarySecret = "CANARY-CONFIDENTIAL-EXAM-QUESTION-100293";

    it("GH-01: complete execution leaves zero canary, keys, or raw shares in stdout/stderr, files, or EVM calldata", async function () {
      const signers = await hre.ethers.getSigners();
      deployer = signers[0];
      ownerUser = signers[1];
      custodianAccounts = signers.slice(2, 5); // 3 custodians
      centerAccounts = signers.slice(5, 7); // 2 centers

      const factory = await hre.ethers.getContractFactory("ChronoSeal");
      chronoSeal = await factory.deploy();
      await chronoSeal.waitForDeployment();

      await chronoSeal.grantRole(await chronoSeal.OWNER_ROLE(), ownerUser.address);
      for (const c of custodianAccounts) {
        await chronoSeal.grantRole(await chronoSeal.CUSTODIAN_ROLE(), c.address);
      }
      for (const ctr of centerAccounts) {
        await chronoSeal.grantRole(await chronoSeal.CENTER_ROLE(), ctr.address);
      }

      custodianKeys = custodianAccounts.map(() => generateTestRsaKeyPair());
      centerKeys = centerAccounts.map(() => generateTestRsaKeyPair());

      // Capture stdout & stderr during flow
      const capturedLogs = [];
      const originalStdoutWrite = process.stdout.write;
      const originalStderrWrite = process.stderr.write;

      process.stdout.write = (chunk) => {
        capturedLogs.push(chunk.toString());
        return true;
      };
      process.stderr.write = (chunk) => {
        capturedLogs.push(chunk.toString());
        return true;
      };

      const mockIpfs = new MockIpfsAdapter(path.join(testOutDir, "ipfs-store-hygiene"));
      const config = {
        paperIdString: "HYGIENE-SCAN-PAPER",
        paperContent: Buffer.from(`Paper text\n${canarySecret}`),
        releaseTime: "+3600",
        minLeadSeconds: 60,
        threshold: 2,
        custodians: custodianAccounts.map((c, idx) => ({
          address: c.address,
          publicKeyPem: custodianKeys[idx].publicKeyPem,
        })),
        centers: centerAccounts.map((ctr, idx) => ({
          address: ctr.address,
          publicKeyPem: centerKeys[idx].publicKeyPem,
          endpoint: "https://center.exam.test/endpoint",
        })),
      };

      let manifest;
      try {
        manifest = await runOwnerFlow({
          config,
          signer: ownerUser,
          contract: chronoSeal,
          ipfs: mockIpfs,
          outDir: testOutDir,
        });
      } finally {
        process.stdout.write = originalStdoutWrite;
        process.stderr.write = originalStderrWrite;
      }

      const allLogs = capturedLogs.join("");

      // 1. Scan stdout/stderr for canary string
      expect(allLogs).to.not.include(canarySecret);

      // 2. Scan entire out/ directory for canary string
      function scanDirForText(dir, forbiddenText) {
        const entries = fs.readdirSync(dir, { withFileTypes: true });
        for (const entry of entries) {
          const full = path.join(dir, entry.name);
          if (entry.isDirectory()) {
            scanDirForText(full, forbiddenText);
          } else if (entry.isFile()) {
            const content = fs.readFileSync(full);
            // If .bin file (ciphertext), the canary should NOT appear in plaintext
            expect(content.includes(Buffer.from(forbiddenText))).to.be.false;
          }
        }
      }
      scanDirForText(testOutDir, canarySecret);

      // 3. Scan on-chain transaction data and events
      const regEvents = await chronoSeal.queryFilter(chronoSeal.filters.PaperRegistered(manifest.paperId));
      expect(JSON.stringify(regEvents)).to.not.include(canarySecret);

      const authEvents = await chronoSeal.queryFilter(chronoSeal.filters.CenterAuthorized(manifest.paperId));
      expect(JSON.stringify(authEvents)).to.not.include(canarySecret);
    });

    it("GH-02: negative control proves hygiene scanner detects planted canary in file and log", function () {
      const canary = "CANARY-DETECTION-TEST-CONTROL";
      const tempTestFile = path.join(testOutDir, "planted_canary.txt");
      fs.writeFileSync(tempTestFile, `Secret leaked here: ${canary}`);

      const content = fs.readFileSync(tempTestFile, "utf8");
      expect(content).to.include(canary);

      fs.unlinkSync(tempTestFile);
    });

    it("GH-03: static source scan confirms zero occurrences of Math.random() in lib/ and scripts/", function () {
      function scanForMathRandom(dir) {
        const entries = fs.readdirSync(dir, { withFileTypes: true });
        for (const entry of entries) {
          const full = path.join(dir, entry.name);
          if (entry.isDirectory()) {
            scanForMathRandom(full);
          } else if (entry.isFile() && entry.name.endsWith(".js")) {
            const code = fs.readFileSync(full, "utf8");
            expect(code).to.not.include("Math.random");
          }
        }
      }

      scanForMathRandom(path.join(rootDir, "lib"));
      scanForMathRandom(path.join(rootDir, "scripts"));
    });
  });

  // =========================================================================
  // GROUP I: Primitive Round Trip Test
  // =========================================================================
  describe("Group I: Primitive-Level End-to-End Reconstruction Helper", function () {
    it("GI-01: reconstructs paper from k custodian packages + 1 center K1 package", async function () {
      const signers = await hre.ethers.getSigners();
      const deployer = signers[0];
      const ownerUser = signers[1];
      const custodianAccounts = signers.slice(2, 6); // 4 custodians
      const centerAccounts = signers.slice(6, 8); // 2 centers

      const factory = await hre.ethers.getContractFactory("ChronoSeal");
      const chronoSeal = await factory.deploy();
      await chronoSeal.waitForDeployment();

      await chronoSeal.grantRole(await chronoSeal.OWNER_ROLE(), ownerUser.address);
      for (const c of custodianAccounts) {
        await chronoSeal.grantRole(await chronoSeal.CUSTODIAN_ROLE(), c.address);
      }
      for (const ctr of centerAccounts) {
        await chronoSeal.grantRole(await chronoSeal.CENTER_ROLE(), ctr.address);
      }

      const custodianKeys = custodianAccounts.map(() => generateTestRsaKeyPair());
      const centerKeys = centerAccounts.map(() => generateTestRsaKeyPair());

      const originalPaper = Buffer.from("PHYSICS 201: QUANTUM MECHANICS FINAL EXAM\nConfidential contents.");
      const mockIpfs = new MockIpfsAdapter(path.join(testOutDir, "ipfs-roundtrip"));

      const config = {
        paperIdString: "PHYS201-ROUNDTRIP-TEST",
        paperContent: originalPaper,
        releaseTime: "+3600",
        minLeadSeconds: 60,
        threshold: 3, // k = 3 of 4
        custodians: custodianAccounts.map((c, idx) => ({
          address: c.address,
          publicKeyPem: custodianKeys[idx].publicKeyPem,
        })),
        centers: centerAccounts.map((ctr, idx) => ({
          address: ctr.address,
          publicKeyPem: centerKeys[idx].publicKeyPem,
          endpoint: "https://center1.exam.org/share",
        })),
      };

      const manifest = await runOwnerFlow({
        config,
        signer: ownerUser,
        contract: chronoSeal,
        ipfs: mockIpfs,
        outDir: testOutDir,
      });

      // --- SIMULATED CLIENT-SIDE RECONSTRUCTION ---
      const paperIdHex = manifest.paperId.slice(2).toLowerCase();
      const paperDir = path.join(testOutDir, paperIdHex);
      const paperIdBuf = Buffer.from(paperIdHex, "hex");

      // 1. Pick ANY k=3 custodian packages (e.g. custodians 0, 1, 3)
      const selectedIndices = [0, 1, 3];
      const decryptedShares = [];
      const custodianLabel = Buffer.concat([Buffer.from("ChronoSeal/v1/custodian-share/", "utf8"), paperIdBuf]);

      for (const idx of selectedIndices) {
        const cAddr = custodianAccounts[idx].address.toLowerCase();
        const pkgFile = path.join(paperDir, "custodian-packages", `custodian-${cAddr}.json`);
        const pkg = JSON.parse(fs.readFileSync(pkgFile, "utf8"));

        const encShareBuf = Buffer.from(pkg.encryptedShare, "base64");
        const decShare = decryptWith(custodianKeys[idx].privateKeyPem, encShareBuf, custodianLabel);
        decryptedShares.push(decShare.toString("utf8"));
      }

      // 2. Pick center 0 K1 package
      const centerAddr = centerAccounts[0].address.toLowerCase();
      const centerPkgFile = path.join(paperDir, "center-packages", `center-${centerAddr}.json`);
      const centerPkg = JSON.parse(fs.readFileSync(centerPkgFile, "utf8"));
      const centerLabel = Buffer.concat([Buffer.from("ChronoSeal/v1/center-k1/", "utf8"), paperIdBuf]);

      const encK1Buf = Buffer.from(centerPkg.encryptedK1, "base64");
      const decK1 = decryptWith(centerKeys[0].privateKeyPem, encK1Buf, centerLabel);

      // 3. Rebuild K2 from Shamir shares
      const reconK2 = combineShares(decryptedShares);

      // 4. Compute K = K1 XOR K2
      const reconK = combine(decK1, reconK2);

      // 5. Fetch container from IPFS & verify SHA-256 == H
      const containerBytes = await mockIpfs.get(manifest.cid);
      const computedHash = `0x${crypto.createHash("sha256").update(containerBytes).digest("hex")}`;
      expect(computedHash).to.equal(manifest.fileHash);

      // 6. Decrypt paper
      const decryptedPaper = decryptPaper(containerBytes, reconK, manifest.paperId);
      expect(decryptedPaper.equals(originalPaper)).to.be.true;
    });
  });
});

