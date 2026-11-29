const { expect } = require("chai");
const { time } = require("@nomicfoundation/hardhat-network-helpers");
const hre = require("hardhat");
const fs = require("fs");
const path = require("path");

describe("Phase 2 - Contract Test Hardening", function () {
  let chronoSeal;
  let admin, ownerA, ownerB, custodian1, custodian2, custodian3, center1, center2, center3, auditor, stranger;
  let OWNER_ROLE, CUSTODIAN_ROLE, CENTER_ROLE, AUDITOR_ROLE, DEFAULT_ADMIN_ROLE;

  const paperId = hre.ethers.keccak256(hre.ethers.toUtf8Bytes("HARDENED_PAPER_2026"));
  const cid = "QmHardenedTestCID123456789012345678901234567890";
  const fileHash = hre.ethers.keccak256(hre.ethers.toUtf8Bytes("CIPHERTEXT_DIGEST_HARDENED"));
  const pubKey1 = "RSA_PUBKEY_CENTER_1";
  const endpoint1 = "https://center1.edu/push";

  // Mulberry32 deterministic PRNG
  function mulberry32(seed) {
    return function () {
      let t = (seed += 0x6d2b79f5);
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  beforeEach(async function () {
    [admin, ownerA, ownerB, custodian1, custodian2, custodian3, center1, center2, center3, auditor, stranger] =
      await hre.ethers.getSigners();

    const ChronoSealFactory = await hre.ethers.getContractFactory("ChronoSeal");
    chronoSeal = await ChronoSealFactory.deploy();
    await chronoSeal.waitForDeployment();

    DEFAULT_ADMIN_ROLE = await chronoSeal.DEFAULT_ADMIN_ROLE();
    OWNER_ROLE = await chronoSeal.OWNER_ROLE();
    CUSTODIAN_ROLE = await chronoSeal.CUSTODIAN_ROLE();
    CENTER_ROLE = await chronoSeal.CENTER_ROLE();
    AUDITOR_ROLE = await chronoSeal.AUDITOR_ROLE();

    await chronoSeal.connect(admin).grantRole(OWNER_ROLE, ownerA.address);
    await chronoSeal.connect(admin).grantRole(OWNER_ROLE, ownerB.address);
    await chronoSeal.connect(admin).grantRole(CUSTODIAN_ROLE, custodian1.address);
    await chronoSeal.connect(admin).grantRole(CUSTODIAN_ROLE, custodian2.address);
    await chronoSeal.connect(admin).grantRole(CUSTODIAN_ROLE, custodian3.address);
    await chronoSeal.connect(admin).grantRole(CENTER_ROLE, center1.address);
    await chronoSeal.connect(admin).grantRole(CENTER_ROLE, center2.address);
    await chronoSeal.connect(admin).grantRole(CENTER_ROLE, center3.address);
    await chronoSeal.connect(admin).grantRole(AUDITOR_ROLE, auditor.address);
  });

  // ===========================================================================
  // GROUP A: Timing Boundaries
  // ===========================================================================
  describe("Group A: Timing Boundaries", function () {
    it("GA-01: authorizeCenter at T-1 succeeds, at exactly T reverts", async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      const T = currentBlock.timestamp + 500;

      await chronoSeal
        .connect(ownerA)
        .registerPaper(paperId, cid, fileHash, T, 1, [custodian1.address]);

      // Set next block timestamp to T - 1 and authorize center1
      await time.setNextBlockTimestamp(T - 1);
      await expect(
        chronoSeal.connect(ownerA).authorizeCenter(paperId, center1.address, pubKey1, endpoint1)
      ).to.emit(chronoSeal, "CenterAuthorized");

      // Verify center1 is authorized
      let centers = await chronoSeal.getAuthorizedCenters(paperId);
      expect(centers).to.include(center1.address);

      // Set next block timestamp to T and attempt to authorize center2
      await time.setNextBlockTimestamp(T);
      await expect(
        chronoSeal.connect(ownerA).authorizeCenter(paperId, center2.address, "KEY2", "URL2")
      ).to.be.revertedWith("ChronoSeal: releaseTime already reached");
    });

    it("GA-02: revokeCenter at T-1 succeeds, at exactly T reverts", async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      const T = currentBlock.timestamp + 500;

      await chronoSeal
        .connect(ownerA)
        .registerPaper(paperId, cid, fileHash, T, 1, [custodian1.address]);

      // Authorize centers at T - 200
      await time.setNextBlockTimestamp(T - 200);
      await chronoSeal.connect(ownerA).authorizeCenter(paperId, center1.address, pubKey1, endpoint1);
      await chronoSeal.connect(ownerA).authorizeCenter(paperId, center2.address, "KEY2", "URL2");

      // Revoke center1 at T - 1 -> succeeds
      await time.setNextBlockTimestamp(T - 1);
      await expect(chronoSeal.connect(ownerA).revokeCenter(paperId, center1.address))
        .to.emit(chronoSeal, "CenterRevoked");

      // Attempt to revoke center2 at exactly T -> reverts
      await time.setNextBlockTimestamp(T);
      await expect(
        chronoSeal.connect(ownerA).revokeCenter(paperId, center2.address)
      ).to.be.revertedWith("ChronoSeal: releaseTime already reached");
    });

    it("GA-03: recordShareDelivery at T-1 reverts, at T succeeds", async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      const T = currentBlock.timestamp + 500;

      await chronoSeal
        .connect(ownerA)
        .registerPaper(paperId, cid, fileHash, T, 1, [custodian1.address]);
      await chronoSeal.connect(ownerA).authorizeCenter(paperId, center1.address, pubKey1, endpoint1);

      // Attempt delivery at T - 1 -> reverts
      await time.setNextBlockTimestamp(T - 1);
      await expect(
        chronoSeal.connect(custodian1).recordShareDelivery(paperId, center1.address, true)
      ).to.be.revertedWith("ChronoSeal: releaseTime not yet reached");

      // Delivery at exactly T -> succeeds
      await time.setNextBlockTimestamp(T);
      await expect(
        chronoSeal.connect(custodian1).recordShareDelivery(paperId, center1.address, true)
      ).to.emit(chronoSeal, "ShareDeliveryRecorded");
    });

    it("GA-04: registerPaper with releaseTime == block.timestamp reverts, T+1 succeeds", async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      const nextTime = currentBlock.timestamp + 100;

      // Mine at nextTime with T = nextTime -> reverts
      await time.setNextBlockTimestamp(nextTime);
      await expect(
        chronoSeal.connect(ownerA).registerPaper(paperId, cid, fileHash, nextTime, 1, [custodian1.address])
      ).to.be.revertedWith("ChronoSeal: releaseTime must be in future");

      // Mine at nextTime + 1 with T = nextTime + 2 -> succeeds
      const validT = nextTime + 2;
      await time.setNextBlockTimestamp(nextTime + 1);
      await expect(
        chronoSeal.connect(ownerA).registerPaper(paperId, cid, fileHash, validT, 1, [custodian1.address])
      ).to.emit(chronoSeal, "PaperRegistered");
    });

    it("GA-05: eth_call edge observation at T-1 vs mined block at T", async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      const T = currentBlock.timestamp + 400;

      await chronoSeal
        .connect(ownerA)
        .registerPaper(paperId, cid, fileHash, T, 1, [custodian1.address]);

      // Mine a block at T - 1
      await time.setNextBlockTimestamp(T - 1);
      await hre.ethers.provider.send("evm_mine", []);

      const latestBlockTMinus1 = await hre.ethers.provider.getBlock("latest");
      expect(latestBlockTMinus1.timestamp).to.equal(T - 1);

      const statusTMinus1 = await chronoSeal.releaseTimeReached(paperId);
      expect(statusTMinus1).to.be.false;

      // Mine block at T
      await time.setNextBlockTimestamp(T);
      await hre.ethers.provider.send("evm_mine", []);

      const latestBlockT = await hre.ethers.provider.getBlock("latest");
      expect(latestBlockT.timestamp).to.equal(T);

      const statusT = await chronoSeal.releaseTimeReached(paperId);
      expect(statusT).to.be.true;

      console.log(
        `    [GA-05 Observation] releaseTimeReached at (T-1 = ${T - 1}): ${statusTMinus1}, at (T = ${T}): ${statusT}`
      );
    });
  });

  // ===========================================================================
  // GROUP B: revokeCenter Negatives
  // ===========================================================================
  describe("Group B: revokeCenter Negatives", function () {
    let T;

    beforeEach(async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      T = currentBlock.timestamp + 1000;

      await chronoSeal
        .connect(ownerA)
        .registerPaper(paperId, cid, fileHash, T, 1, [custodian1.address]);
      await chronoSeal.connect(ownerA).authorizeCenter(paperId, center1.address, pubKey1, endpoint1);
    });

    it("GB-01: non-owner caller reverts", async function () {
      await expect(
        chronoSeal.connect(stranger).revokeCenter(paperId, center1.address)
      ).to.be.revertedWith("ChronoSeal: caller is not paper owner");
    });

    it("GB-02: other owner (cross-owner) reverts", async function () {
      await expect(
        chronoSeal.connect(ownerB).revokeCenter(paperId, center1.address)
      ).to.be.revertedWith("ChronoSeal: caller is not paper owner");
    });

    it("GB-03: revocation after T reverts", async function () {
      await time.increaseTo(T);
      await expect(
        chronoSeal.connect(ownerA).revokeCenter(paperId, center1.address)
      ).to.be.revertedWith("ChronoSeal: releaseTime already reached");
    });

    it("GB-04: center never authorized reverts", async function () {
      await expect(
        chronoSeal.connect(ownerA).revokeCenter(paperId, center2.address)
      ).to.be.revertedWith("ChronoSeal: center not authorized");
    });

    it("GB-05: double revoke reverts", async function () {
      await chronoSeal.connect(ownerA).revokeCenter(paperId, center1.address);
      await expect(
        chronoSeal.connect(ownerA).revokeCenter(paperId, center1.address)
      ).to.be.revertedWith("ChronoSeal: center not authorized");
    });

    it("GB-06: nonexistent paper reverts", async function () {
      const fakePaperId = hre.ethers.keccak256(hre.ethers.toUtf8Bytes("NONEXISTENT_PAPER"));
      await expect(
        chronoSeal.connect(ownerA).revokeCenter(fakePaperId, center1.address)
      ).to.be.revertedWith("ChronoSeal: paper does not exist");
    });
  });

  // ===========================================================================
  // GROUP C: Center List Integrity (Swap-and-Pop)
  // ===========================================================================
  describe("Group C: Center List Integrity (Swap-and-Pop)", function () {
    it("GC-01: authorize 100 centers, revoke first, middle, and last with integrity assertion", async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      const T = currentBlock.timestamp + 50000;
      await chronoSeal
        .connect(ownerA)
        .registerPaper(paperId, cid, fileHash, T, 1, [custodian1.address]);

      // Generate 100 center addresses and grant CENTER_ROLE
      const centers = [];
      for (let i = 0; i < 100; i++) {
        const wallet = hre.ethers.Wallet.createRandom();
        centers.push(wallet.address);
        await chronoSeal.connect(admin).grantRole(CENTER_ROLE, wallet.address);
        await chronoSeal
          .connect(ownerA)
          .authorizeCenter(paperId, wallet.address, `KEY_${i}`, `https://center${i}.edu/api`);
      }

      let authorized = await chronoSeal.getAuthorizedCenters(paperId);
      expect(authorized.length).to.equal(100);
      expect(new Set(authorized).size).to.equal(100);

      // 1. Revoke the first center (index 0)
      const firstCenter = centers[0];
      const lastCenterInitially = centers[99];
      await chronoSeal.connect(ownerA).revokeCenter(paperId, firstCenter);

      authorized = await chronoSeal.getAuthorizedCenters(paperId);
      expect(authorized.length).to.equal(99);
      expect(authorized).to.not.include(firstCenter);
      expect(new Set(authorized).size).to.equal(99);
      // Swap-and-pop verification: last center moved into index 0
      expect(authorized[0]).to.equal(lastCenterInitially);

      const removedInfo1 = await chronoSeal.getCenterInfo(paperId, firstCenter);
      expect(removedInfo1.authorized).to.be.false;
      expect(removedInfo1.publicKey).to.equal("");
      expect(removedInfo1.endpoint).to.equal("");

      // 2. Revoke a middle center (index 49 in the current 99-element array)
      const middleCenter = authorized[49];
      const lastCenterBeforeMid = authorized[authorized.length - 1];
      await chronoSeal.connect(ownerA).revokeCenter(paperId, middleCenter);

      authorized = await chronoSeal.getAuthorizedCenters(paperId);
      expect(authorized.length).to.equal(98);
      expect(authorized).to.not.include(middleCenter);
      expect(new Set(authorized).size).to.equal(98);
      // Swap-and-pop verification: element from end moved into index 49
      expect(authorized[49]).to.equal(lastCenterBeforeMid);

      // 3. Revoke the last center
      const lastCenter = authorized[authorized.length - 1];
      await chronoSeal.connect(ownerA).revokeCenter(paperId, lastCenter);

      authorized = await chronoSeal.getAuthorizedCenters(paperId);
      expect(authorized.length).to.equal(97);
      expect(authorized).to.not.include(lastCenter);
      expect(new Set(authorized).size).to.equal(97);

      // 4. Re-authorizing a revoked center works properly
      await chronoSeal
        .connect(ownerA)
        .authorizeCenter(paperId, firstCenter, "NEW_KEY_0", "https://center0-re.edu/api");

      authorized = await chronoSeal.getAuthorizedCenters(paperId);
      expect(authorized.length).to.equal(98);
      expect(authorized[authorized.length - 1]).to.equal(firstCenter);

      const reauthInfo = await chronoSeal.getCenterInfo(paperId, firstCenter);
      expect(reauthInfo.authorized).to.be.true;
      expect(reauthInfo.publicKey).to.equal("NEW_KEY_0");
    });

    const seeds = [42, 1337, 2026];
    seeds.forEach((seed) => {
      it(`GC-02: seeded randomized 200 operations against reference JS Set (Seed: ${seed})`, async function () {
        const prng = mulberry32(seed);
        const currentBlock = await hre.ethers.provider.getBlock("latest");
        const T = currentBlock.timestamp + 100000;
        const seedPaperId = hre.ethers.keccak256(hre.ethers.toUtf8Bytes(`RAND_PAPER_${seed}`));

        await chronoSeal
          .connect(ownerA)
          .registerPaper(seedPaperId, cid, fileHash, T, 1, [custodian1.address]);

        // Pool of 25 centers
        const poolSize = 25;
        const centerPool = [];
        for (let i = 0; i < poolSize; i++) {
          const wallet = hre.ethers.Wallet.createRandom();
          centerPool.push(wallet.address);
          await chronoSeal.connect(admin).grantRole(CENTER_ROLE, wallet.address);
        }

        const referenceSet = new Set();

        for (let op = 0; op < 200; op++) {
          const centerIndex = Math.floor(prng() * poolSize);
          const center = centerPool[centerIndex];
          const isCurrentlyAuthorized = referenceSet.has(center);

          // If currently in set, 50% chance to revoke; if not, authorize
          if (isCurrentlyAuthorized && prng() > 0.4) {
            await chronoSeal.connect(ownerA).revokeCenter(seedPaperId, center);
            referenceSet.delete(center);
          } else if (!isCurrentlyAuthorized) {
            await chronoSeal
              .connect(ownerA)
              .authorizeCenter(seedPaperId, center, `KEY_${op}`, `URL_${op}`);
            referenceSet.add(center);
          }
        }

        const contractCenters = await chronoSeal.getAuthorizedCenters(seedPaperId);
        expect(contractCenters.length).to.equal(referenceSet.size);
        expect(new Set(contractCenters).size).to.equal(referenceSet.size);

        for (const c of contractCenters) {
          expect(referenceSet.has(c)).to.be.true;
        }

        console.log(
          `    [GC-02] Seed ${seed}: 200 ops completed. Active centers: ${contractCenters.length}, matched JS Set.`
        );
      });
    });
  });

  // ===========================================================================
  // GROUP D: Role Changes After Registration (Characterization Tests)
  // ===========================================================================
  describe("Group D: Role Changes Characterization (No Code Changes)", function () {
    let T;

    beforeEach(async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      T = currentBlock.timestamp + 1000;

      await chronoSeal
        .connect(ownerA)
        .registerPaper(paperId, cid, fileHash, T, 1, [custodian1.address]);
      await chronoSeal.connect(ownerA).authorizeCenter(paperId, center1.address, pubKey1, endpoint1);
    });

    it("GD-01: custodian revoked CUSTODIAN_ROLE after registration can still deliver and remains listed", async function () {
      // Admin revokes CUSTODIAN_ROLE from custodian1
      await chronoSeal.connect(admin).revokeRole(CUSTODIAN_ROLE, custodian1.address);
      expect(await chronoSeal.hasRole(CUSTODIAN_ROLE, custodian1.address)).to.be.false;

      // 1. Custodian is still returned in getCustodians
      const custodians = await chronoSeal.getCustodians(paperId);
      expect(custodians).to.include(custodian1.address);

      // 2. Custodian can still successfully call recordShareDelivery at T
      await time.increaseTo(T);
      await expect(
        chronoSeal.connect(custodian1).recordShareDelivery(paperId, center1.address, true)
      ).to.emit(chronoSeal, "ShareDeliveryRecorded");

      console.log("    [GD-01 Characterization] Custodian retains per-paper delivery right after global role revocation.");
    });

    it("GD-02: center revoked CENTER_ROLE after authorization remains authorized in list", async function () {
      await chronoSeal.connect(admin).revokeRole(CENTER_ROLE, center1.address);
      expect(await chronoSeal.hasRole(CENTER_ROLE, center1.address)).to.be.false;

      const centers = await chronoSeal.getAuthorizedCenters(paperId);
      expect(centers).to.include(center1.address);

      const info = await chronoSeal.getCenterInfo(paperId, center1.address);
      expect(info.authorized).to.be.true;

      console.log("    [GD-02 Characterization] Center remains in authorized list after global role revocation.");
    });

    it("GD-03: owner revoked OWNER_ROLE can still authorize and revoke centers on their paper", async function () {
      await chronoSeal.connect(admin).revokeRole(OWNER_ROLE, ownerA.address);
      expect(await chronoSeal.hasRole(OWNER_ROLE, ownerA.address)).to.be.false;

      // Can still authorize center2
      await expect(
        chronoSeal.connect(ownerA).authorizeCenter(paperId, center2.address, "KEY2", "URL2")
      ).to.emit(chronoSeal, "CenterAuthorized");

      // Can still revoke center1
      await expect(
        chronoSeal.connect(ownerA).revokeCenter(paperId, center1.address)
      ).to.emit(chronoSeal, "CenterRevoked");

      console.log("    [GD-03 Characterization] Owner retains paper management rights after global role revocation.");
    });

    it("GD-04: admin renouncing DEFAULT_ADMIN_ROLE freezes role administration", async function () {
      // Admin renounces DEFAULT_ADMIN_ROLE
      await chronoSeal.connect(admin).renounceRole(DEFAULT_ADMIN_ROLE, admin.address);
      expect(await chronoSeal.hasRole(DEFAULT_ADMIN_ROLE, admin.address)).to.be.false;

      // No one can grant new roles
      await expect(
        chronoSeal.connect(admin).grantRole(OWNER_ROLE, stranger.address)
      ).to.be.revertedWithCustomError(chronoSeal, "AccessControlUnauthorizedAccount");

      // Existing operations proceed normally
      await time.increaseTo(T);
      await expect(
        chronoSeal.connect(custodian1).recordShareDelivery(paperId, center1.address, true)
      ).to.emit(chronoSeal, "ShareDeliveryRecorded");

      console.log("    [GD-04 Characterization] Renouncing admin freezes role management while runtime execution continues.");
    });
  });

  // ===========================================================================
  // GROUP E: Audit Log as Evidence
  // ===========================================================================
  describe("Group E: Audit Log as Evidence", function () {
    it("GE-01: reconstruct complete paper lifecycle timeline using queryFilter", async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      const T = currentBlock.timestamp + 1000;

      // 1. Register Paper
      const tx1 = await chronoSeal
        .connect(ownerA)
        .registerPaper(paperId, cid, fileHash, T, 1, [custodian1.address]);
      await tx1.wait();

      // 2. Authorize Center
      const tx2 = await chronoSeal
        .connect(ownerA)
        .authorizeCenter(paperId, center1.address, pubKey1, endpoint1);
      await tx2.wait();

      // 3. Revoke Center
      const tx3 = await chronoSeal.connect(ownerA).revokeCenter(paperId, center1.address);
      await tx3.wait();

      // 4. Re-authorize & advance to T
      await chronoSeal
        .connect(ownerA)
        .authorizeCenter(paperId, center1.address, pubKey1, endpoint1);
      await time.increaseTo(T);

      // 5. Record Delivery
      const tx5 = await chronoSeal
        .connect(custodian1)
        .recordShareDelivery(paperId, center1.address, true);
      await tx5.wait();

      // Query all events for paperId
      const regEvents = await chronoSeal.queryFilter(chronoSeal.filters.PaperRegistered(paperId));
      const authEvents = await chronoSeal.queryFilter(chronoSeal.filters.CenterAuthorized(paperId));
      const revEvents = await chronoSeal.queryFilter(chronoSeal.filters.CenterRevoked(paperId));
      const delEvents = await chronoSeal.queryFilter(chronoSeal.filters.ShareDeliveryRecorded(paperId));

      expect(regEvents.length).to.equal(1);
      expect(authEvents.length).to.equal(2);
      expect(revEvents.length).to.equal(1);
      expect(delEvents.length).to.equal(1);

      // Verify parameters
      expect(regEvents[0].args.owner).to.equal(ownerA.address);
      expect(regEvents[0].args.cid).to.equal(cid);
      expect(authEvents[0].args.center).to.equal(center1.address);
      expect(revEvents[0].args.center).to.equal(center1.address);
      expect(delEvents[0].args.custodian).to.equal(custodian1.address);
      expect(delEvents[0].args.success).to.be.true;

      // Combine and order by blockNumber and transactionIndex
      const allEvents = [...regEvents, ...authEvents, ...revEvents, ...delEvents].sort((a, b) => {
        if (a.blockNumber !== b.blockNumber) return a.blockNumber - b.blockNumber;
        return a.transactionIndex - b.transactionIndex;
      });

      const eventNames = allEvents.map((e) => e.fragment.name);
      expect(eventNames).to.deep.equal([
        "PaperRegistered",
        "CenterAuthorized",
        "CenterRevoked",
        "CenterAuthorized",
        "ShareDeliveryRecorded",
      ]);
    });

    it("GE-02: filter events by indexed paperId and indexed actors", async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      const T = currentBlock.timestamp + 1000;

      await chronoSeal
        .connect(ownerA)
        .registerPaper(paperId, cid, fileHash, T, 1, [custodian1.address]);
      await chronoSeal.connect(ownerA).authorizeCenter(paperId, center1.address, pubKey1, endpoint1);
      await time.increaseTo(T);
      await chronoSeal.connect(custodian1).recordShareDelivery(paperId, center1.address, true);

      // Filter by indexed paperId and indexed custodian
      const custodianFilter = chronoSeal.filters.ShareDeliveryRecorded(paperId, custodian1.address);
      const custodianLogs = await chronoSeal.queryFilter(custodianFilter);
      expect(custodianLogs.length).to.equal(1);

      // Filter by stranger custodian returns 0
      const strangerFilter = chronoSeal.filters.ShareDeliveryRecorded(paperId, stranger.address);
      const strangerLogs = await chronoSeal.queryFilter(strangerFilter);
      expect(strangerLogs.length).to.equal(0);
    });

    it("GE-03: reverted transactions add exactly zero event logs", async function () {
      const contractAddr = await chronoSeal.getAddress();
      const logsBefore = await hre.ethers.provider.getLogs({
        address: contractAddr,
        fromBlock: 0,
        toBlock: "latest",
      });

      // Call that reverts
      await expect(
        chronoSeal.connect(stranger).registerPaper(paperId, cid, fileHash, 1000, 1, [custodian1.address])
      ).to.be.reverted;

      const logsAfter = await hre.ethers.provider.getLogs({
        address: contractAddr,
        fromBlock: 0,
        toBlock: "latest",
      });

      expect(logsAfter.length).to.equal(logsBefore.length);
      console.log(
        `    [GE-03] Verified: Log count unchanged (${logsBefore.length} -> ${logsAfter.length}); reverted call emitted zero logs.`
      );
    });
  });

  // ===========================================================================
  // GROUP F: Interface Hardening
  // ===========================================================================
  describe("Group F: Interface Hardening", function () {
    it("GF-01: ABI snapshot test matches exact expected signatures fixture", function () {
      const fixturePath = path.resolve(__dirname, "fixtures/chronoSeal.abi.json");
      expect(fs.existsSync(fixturePath), "Fixture must exist").to.be.true;

      const expectedSigs = JSON.parse(fs.readFileSync(fixturePath, "utf8"));

      const actualArtifact = require("../artifacts/contracts/ChronoSeal.sol/ChronoSeal.json");
      const actualSigs = actualArtifact.abi
        .map((x) => x.type + " " + (x.name || "") + "(" + (x.inputs || []).map((i) => i.type).join(",") + ")")
        .sort();

      expect(actualSigs).to.deep.equal(expectedSigs);
      console.log(`    [GF-01] Verified: All ${actualSigs.length} ABI signatures match snapshot fixture.`);
    });

    it("GF-02: negative control on ABI checker detects and flags unexpected function signatures", function () {
      const fixturePath = path.resolve(__dirname, "fixtures/chronoSeal.abi.json");
      const expectedSigs = JSON.parse(fs.readFileSync(fixturePath, "utf8"));

      // Deliberately fabricate an ABI containing a rogue function
      const fakeSigs = [...expectedSigs, "function leakMasterKey(bytes32)"].sort();

      expect(() => {
        expect(fakeSigs).to.deep.equal(expectedSigs);
      }).to.throw();
      console.log("    [GF-02] Negative control verified: ABI mismatch was caught.");
    });

    it("GF-03: source scan verifies zero calls to dangerous opcodes and zero payable modifiers", function () {
      const contractPath = path.resolve(__dirname, "../contracts/ChronoSeal.sol");
      const code = fs.readFileSync(contractPath, "utf8");

      // Check for forbidden terms: call, delegatecall, selfdestruct, tx.origin, payable
      const forbiddenTerms = [
        /\bdelegatecall\b/,
        /\bselfdestruct\b/,
        /\btx\.origin\b/,
        /\bpayable\b/,
        /\bcallcode\b/,
      ];

      const lines = code.split("\n");
      lines.forEach((line, idx) => {
        const trimmed = line.trim();
        if (trimmed.startsWith("//") || trimmed.startsWith("*") || trimmed.startsWith("/*")) return;

        for (const term of forbiddenTerms) {
          const match = trimmed.match(term);
          expect(
            match,
            `Forbidden pattern '${term}' found on line ${idx + 1}: ${trimmed}`
          ).to.be.null;
        }
      });
      console.log("    [GF-03] Verified: Zero occurrences of delegatecall, selfdestruct, tx.origin, or payable.");
    });

    it("GF-04: sending ETH to the contract must revert", async function () {
      const contractAddr = await chronoSeal.getAddress();
      await expect(
        stranger.sendTransaction({
          to: contractAddr,
          value: hre.ethers.parseEther("0.1"),
        })
      ).to.be.reverted;
      console.log("    [GF-04] Verified: Contract rejects incoming ETH transfers.");
    });
  });

  // ===========================================================================
  // GROUP J: Branch Coverage Closure (11 Branches)
  // ===========================================================================
  describe("Group J: Branch Coverage Closure (11 Branches)", function () {
    const nonexistentPaperId = hre.ethers.keccak256(hre.ethers.toUtf8Bytes("nonexistent-paper"));

    it("GJ-01: registerPaper reverts if custodian is address(0) (Branch 1)", async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      const T = currentBlock.timestamp + 1000;
      const testPaper = hre.ethers.keccak256(hre.ethers.toUtf8Bytes("zero-addr-custodian-paper"));

      await expect(
        chronoSeal
          .connect(ownerA)
          .registerPaper(testPaper, cid, fileHash, T, 1, [hre.ethers.ZeroAddress])
      ).to.be.revertedWith("ChronoSeal: custodian cannot be zero address");
    });

    it("GJ-02: authorizeCenter reverts on nonexistent paperId (Branch 2)", async function () {
      await expect(
        chronoSeal
          .connect(ownerA)
          .authorizeCenter(nonexistentPaperId, center1.address, pubKey1, endpoint1)
      ).to.be.revertedWith("ChronoSeal: paper does not exist");
    });

    it("GJ-03: authorizeCenter reverts if center address is address(0) (Branch 3)", async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      const T = currentBlock.timestamp + 1000;
      await chronoSeal.connect(ownerA).registerPaper(paperId, cid, fileHash, T, 1, [custodian1.address]);

      await expect(
        chronoSeal
          .connect(ownerA)
          .authorizeCenter(paperId, hre.ethers.ZeroAddress, pubKey1, endpoint1)
      ).to.be.revertedWith("ChronoSeal: center cannot be zero address");
    });

    it("GJ-04: authorizeCenter on already-authorized center updates info without duplicate array entry (Branch 4)", async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      const T = currentBlock.timestamp + 1000;
      await chronoSeal.connect(ownerA).registerPaper(paperId, cid, fileHash, T, 1, [custodian1.address]);

      // Initial authorization
      await chronoSeal.connect(ownerA).authorizeCenter(paperId, center1.address, pubKey1, endpoint1);
      const listBefore = await chronoSeal.getAuthorizedCenters(paperId);
      expect(listBefore.length).to.equal(1);

      // Re-authorize with updated endpoint and public key (Observed behavior: succeeds, does not revert)
      const updatedPubKey = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA-updated";
      const updatedEndpoint = "https://center1-updated.exam.org/share";
      await expect(
        chronoSeal.connect(ownerA).authorizeCenter(paperId, center1.address, updatedPubKey, updatedEndpoint)
      ).to.emit(chronoSeal, "CenterAuthorized").withArgs(paperId, center1.address, updatedPubKey, updatedEndpoint);

      const listAfter = await chronoSeal.getAuthorizedCenters(paperId);
      expect(listAfter.length).to.equal(1, "Array length must not increase on duplicate authorization");

      const info = await chronoSeal.getCenterInfo(paperId, center1.address);
      expect(info.publicKey).to.equal(updatedPubKey);
      expect(info.endpoint).to.equal(updatedEndpoint);
      expect(info.authorized).to.be.true;
    });

    it("GJ-05: recordShareDelivery reverts on nonexistent paperId (Branch 5)", async function () {
      await expect(
        chronoSeal.connect(custodian1).recordShareDelivery(nonexistentPaperId, center1.address, true)
      ).to.be.revertedWith("ChronoSeal: paper does not exist");
    });

    it("GJ-06: recordShareDelivery with success=false allows repeated records, followed by success=true locking (Branch 6)", async function () {
      const currentBlock = await hre.ethers.provider.getBlock("latest");
      const T = currentBlock.timestamp + 1000;
      await chronoSeal.connect(ownerA).registerPaper(paperId, cid, fileHash, T, 1, [custodian1.address]);
      await chronoSeal.connect(ownerA).authorizeCenter(paperId, center1.address, pubKey1, endpoint1);
      await time.increaseTo(T);

      // 1. Record delivery failure (success = false)
      await expect(
        chronoSeal.connect(custodian1).recordShareDelivery(paperId, center1.address, false)
      ).to.emit(chronoSeal, "ShareDeliveryRecorded");

      // 2. Repeated failure record is allowed (Observed behavior: does NOT revert)
      await expect(
        chronoSeal.connect(custodian1).recordShareDelivery(paperId, center1.address, false)
      ).to.emit(chronoSeal, "ShareDeliveryRecorded");

      // 3. Subsequent success=true record is accepted
      await expect(
        chronoSeal.connect(custodian1).recordShareDelivery(paperId, center1.address, true)
      ).to.emit(chronoSeal, "ShareDeliveryRecorded");

      // 4. After success=true, further records (true or false) revert
      await expect(
        chronoSeal.connect(custodian1).recordShareDelivery(paperId, center1.address, false)
      ).to.be.revertedWith("ChronoSeal: delivery already recorded");

      await expect(
        chronoSeal.connect(custodian1).recordShareDelivery(paperId, center1.address, true)
      ).to.be.revertedWith("ChronoSeal: delivery already recorded");
    });

    it("GJ-07: getPaper reverts on nonexistent paperId (Branch 7)", async function () {
      await expect(
        chronoSeal.getPaper(nonexistentPaperId)
      ).to.be.revertedWith("ChronoSeal: paper does not exist");
    });

    it("GJ-08: getCustodians reverts on nonexistent paperId (Branch 8)", async function () {
      await expect(
        chronoSeal.getCustodians(nonexistentPaperId)
      ).to.be.revertedWith("ChronoSeal: paper does not exist");
    });

    it("GJ-09: getAuthorizedCenters reverts on nonexistent paperId (Branch 9)", async function () {
      await expect(
        chronoSeal.getAuthorizedCenters(nonexistentPaperId)
      ).to.be.revertedWith("ChronoSeal: paper does not exist");
    });

    it("GJ-10: getCenterInfo reverts on nonexistent paperId (Branch 10)", async function () {
      await expect(
        chronoSeal.getCenterInfo(nonexistentPaperId, center1.address)
      ).to.be.revertedWith("ChronoSeal: paper does not exist");
    });

    it("GJ-11: releaseTimeReached reverts on nonexistent paperId (Branch 11)", async function () {
      await expect(
        chronoSeal.releaseTimeReached(nonexistentPaperId)
      ).to.be.revertedWith("ChronoSeal: paper does not exist");
    });
  });
});
