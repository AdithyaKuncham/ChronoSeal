#!/usr/bin/env node
const fs = require("fs");
const path = require("path");
const hre = require("hardhat");
const { runOwnerFlow } = require("../lib/owner/flow");
const { MockIpfsAdapter } = require("../lib/ipfs/mock");
const { KuboIpfsAdapter } = require("../lib/ipfs/kubo");

function parseCliArgs() {
  const args = process.argv.slice(2);
  let configPath = null;
  let resume = false;
  let ipfsMode = process.env.IPFS_MODE || "mock"; // "mock" or "kubo"

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--config" && args[i + 1]) {
      configPath = path.resolve(args[i + 1]);
      i++;
    } else if (args[i] === "--resume") {
      resume = true;
    } else if (args[i] === "--kubo") {
      ipfsMode = "kubo";
    } else if (args[i] === "--mock") {
      ipfsMode = "mock";
    }
  }

  if (!configPath) {
    console.error("Usage: node scripts/owner.js --config <config.json> [--resume] [--mock|--kubo]");
    process.exit(1);
  }

  return { configPath, resume, ipfsMode };
}

async function main() {
  const { configPath, resume, ipfsMode } = parseCliArgs();

  if (!fs.existsSync(configPath)) {
    console.error(`Error: Configuration file not found at ${configPath}`);
    process.exit(1);
  }

  const rawConfig = fs.readFileSync(configPath, "utf8");
  const config = JSON.parse(rawConfig);

  // Setup Signer & Contract
  const [deployer] = await hre.ethers.getSigners();
  const contractAddress = process.env.CONTRACT_ADDRESS || config.contractAddress;

  let contract;
  if (contractAddress) {
    const factory = await hre.ethers.getContractFactory("ChronoSeal");
    contract = factory.attach(contractAddress);
  } else {
    // If running in standalone test or local script without pre-deployed address
    const factory = await hre.ethers.getContractFactory("ChronoSeal");
    contract = await factory.deploy();
    await contract.waitForDeployment();
  }

  // Choose IPFS Adapter
  let ipfs;
  if (ipfsMode === "kubo") {
    const kuboUrl = process.env.KUBO_RPC_URL || "http://127.0.0.1:5001";
    const kubo = new KuboIpfsAdapter(kuboUrl);
    const available = await kubo.isAvailable();
    if (!available) {
      console.warn(`[Warning] Kubo daemon at ${kuboUrl} is unreachable. Falling back to MockIpfsAdapter.`);
      ipfs = new MockIpfsAdapter();
    } else {
      ipfs = kubo;
    }
  } else {
    ipfs = new MockIpfsAdapter();
  }

  console.log("================================================================================");
  console.log("CHRONOSEAL OWNER DISTRIBUTION FLOW");
  console.log(`Paper ID: ${config.paperIdString || config.paperId}`);
  console.log(`Resume Mode: ${resume ? "ENABLED" : "DISABLED"}`);
  console.log(`IPFS Adapter: ${ipfs.constructor.name}`);
  console.log("================================================================================\n");

  try {
    const manifest = await runOwnerFlow({
      config,
      signer: deployer,
      contract,
      ipfs,
      resume,
    });

    console.log(">> Flow completed successfully.");
    console.log(`>> Paper Registered on-chain: ${manifest.paperId}`);
    console.log(`>> IPFS CID: ${manifest.cid}`);
    console.log(`>> Ciphertext SHA-256 Digest: ${manifest.fileHash}`);
    console.log(`>> Release Time T: ${manifest.releaseTime}`);
    console.log(`>> Custodians: ${manifest.custodians.length} (k = ${manifest.threshold})`);
    console.log(`>> Authorized Centers: ${manifest.authorizedCenters.length}`);
    if (manifest.skippedCenters && manifest.skippedCenters.length > 0) {
      console.log(`>> Skipped Centers: ${manifest.skippedCenters.length}`);
    }
  } catch (err) {
    console.error(`\n[FATAL] Owner flow aborted: ${err.message}`);
    process.exit(1);
  }
}

if (require.main === module) {
  main().catch((err) => {
    console.error("Unhandled error:", err);
    process.exit(1);
  });
}

module.exports = { main };

