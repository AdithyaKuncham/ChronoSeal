const { expect } = require("chai");
const { time } = require("@nomicfoundation/hardhat-network-helpers");
const hre = require("hardhat");

describe("Phase 0 - Positive: Hardhat Environment & Time-Travel Helpers", function () {
  it("P0-T01: should connect to local network and retrieve valid block number and timestamp", async function () {
    const block = await hre.ethers.provider.getBlock("latest");
    expect(block).to.not.be.null;
    expect(block.number).to.be.a("number").and.to.be.gte(0);
    expect(block.timestamp).to.be.a("number").and.to.be.gt(0);
    console.log(`    [P0-T01] Current Block Number: ${block.number}, Timestamp: ${block.timestamp}`);
  });

  it("P0-T02: should verify test runner executes assertions properly", function () {
    expect(true).to.be.true;
    expect(hre.ethers.version).to.include("6.");
    console.log(`    [P0-T02] Ethers.js version verified: ${hre.ethers.version}`);
  });

  it("P0-T03: should advance chain clock forward by a set amount using time-travel helpers", async function () {
    const initialBlock = await hre.ethers.provider.getBlock("latest");
    const initialTime = initialBlock.timestamp;
    const deltaSeconds = 7200; // 2 hours

    // Advance time by deltaSeconds
    await time.increase(deltaSeconds);
    const postIncreaseBlock = await hre.ethers.provider.getBlock("latest");

    expect(postIncreaseBlock.timestamp).to.be.gte(initialTime + deltaSeconds);
    expect(postIncreaseBlock.number).to.be.gt(initialBlock.number);
    console.log(
      `    [P0-T03] time.increase(${deltaSeconds}s): Initial ${initialTime} -> Advanced ${postIncreaseBlock.timestamp}`
    );

    // Advance directly to explicit target release timestamp T
    const targetT = postIncreaseBlock.timestamp + 86400; // +1 day
    await time.increaseTo(targetT);
    const postTargetBlock = await hre.ethers.provider.getBlock("latest");

    expect(postTargetBlock.timestamp).to.equal(targetT);
    console.log(`    [P0-T03] time.increaseTo(T): Target ${targetT} -> Reached ${postTargetBlock.timestamp}`);
  });
});
