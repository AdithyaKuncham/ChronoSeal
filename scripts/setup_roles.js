/**
 * ChronoSeal Role Setup Script
 *
 * Deploys ChronoSeal (if required) and grants OWNER, CUSTODIAN, CENTER,
 * and AUDITOR roles from a JSON configuration file.
 *
 * Invariants:
 * 1. Idempotent: Checks `hasRole()` before submitting transactions and skips existing grants.
 * 2. Network safety: Refuses non-local networks unless `--allow-public` is passed.
 * 3. Secrets safety: Config accepts addresses only, never private keys.
 */

const fs = require("fs");
const path = require("path");
const hre = require("hardhat");

const LOCAL_CHAIN_IDS = [31337n, 1337n];
const LOCAL_NETWORK_NAMES = ["hardhat", "localhost"];

function isLocalNetwork(network) {
  const chainId = BigInt(network.config.chainId || 31337);
  const name = (network.name || "").toLowerCase();
  return LOCAL_CHAIN_IDS.includes(chainId) || LOCAL_NETWORK_NAMES.includes(name);
}

async function setupRoles(config, options = {}) {
  const { allowPublic = false, signer } = options;

  // 1. Verify network safety
  const currentNetwork = hre.network;
  const isLocal = isLocalNetwork(currentNetwork);

  if (!isLocal && !allowPublic) {
    throw new Error(
      `Setup refused: targeting non-local network '${currentNetwork.name}' without --allow-public flag.`
    );
  }

  const deployer = signer || (await hre.ethers.getSigners())[0];
  const deployerAddress = await deployer.getAddress();

  let contractAddress = config.contractAddress;
  let chronoSeal;

  // 2. Resolve contract instance or deploy if missing
  if (contractAddress && contractAddress !== hre.ethers.ZeroAddress) {
    const code = await hre.ethers.provider.getCode(contractAddress);
    if (code === "0x" || code === "0x0") {
      if (config.deployIfMissing) {
        console.log(`Contract not found at ${contractAddress}. Deploying new ChronoSeal instance...`);
        const Factory = await hre.ethers.getContractFactory("ChronoSeal", deployer);
        chronoSeal = await Factory.deploy();
        await chronoSeal.waitForDeployment();
        contractAddress = await chronoSeal.getAddress();
        console.log(`Deployed new ChronoSeal at: ${contractAddress}`);
      } else {
        throw new Error(`No contract deployed at configured address: ${contractAddress}`);
      }
    } else {
      chronoSeal = await hre.ethers.getContractAt("ChronoSeal", contractAddress, deployer);
    }
  } else {
    console.log("No contract address configured. Deploying fresh ChronoSeal instance...");
    const Factory = await hre.ethers.getContractFactory("ChronoSeal", deployer);
    chronoSeal = await Factory.deploy();
    await chronoSeal.waitForDeployment();
    contractAddress = await chronoSeal.getAddress();
    console.log(`Deployed fresh ChronoSeal at: ${contractAddress}`);
  }

  // 3. Resolve role identifiers
  const DEFAULT_ADMIN_ROLE = await chronoSeal.DEFAULT_ADMIN_ROLE();
  const OWNER_ROLE = await chronoSeal.OWNER_ROLE();
  const CUSTODIAN_ROLE = await chronoSeal.CUSTODIAN_ROLE();
  const CENTER_ROLE = await chronoSeal.CENTER_ROLE();
  const AUDITOR_ROLE = await chronoSeal.AUDITOR_ROLE();

  // Verify caller has admin rights
  const isAdmin = await chronoSeal.hasRole(DEFAULT_ADMIN_ROLE, deployerAddress);
  if (!isAdmin) {
    throw new Error(`Signer ${deployerAddress} does not have DEFAULT_ADMIN_ROLE on contract ${contractAddress}`);
  }

  const roleDefinitions = [
    { name: "OWNER_ROLE", hash: OWNER_ROLE, addresses: config.roles?.owners || [] },
    { name: "CUSTODIAN_ROLE", hash: CUSTODIAN_ROLE, addresses: config.roles?.custodians || [] },
    { name: "CENTER_ROLE", hash: CENTER_ROLE, addresses: config.roles?.centers || [] },
    { name: "AUDITOR_ROLE", hash: AUDITOR_ROLE, addresses: config.roles?.auditors || [] }
  ];

  const summary = {
    network: currentNetwork.name,
    contractAddress,
    deployer: deployerAddress,
    granted: [],
    skipped: []
  };

  // 4. Grant roles idempotently
  for (const roleDef of roleDefinitions) {
    for (const rawAddr of roleDef.addresses) {
      if (!hre.ethers.isAddress(rawAddr)) {
        throw new Error(`Invalid Ethereum address '${rawAddr}' specified for role ${roleDef.name}`);
      }
      const addr = hre.ethers.getAddress(rawAddr);
      const alreadyHas = await chronoSeal.hasRole(roleDef.hash, addr);

      if (alreadyHas) {
        summary.skipped.push({ role: roleDef.name, address: addr, reason: "Already holds role" });
      } else {
        const tx = await chronoSeal.connect(deployer).grantRole(roleDef.hash, addr);
        await tx.wait();
        summary.granted.push({ role: roleDef.name, address: addr, txHash: tx.hash });
      }
    }
  }

  return { summary, contractAddress, chronoSeal };
}

async function main() {
  const args = process.argv.slice(2);
  let configPath = null;
  let allowPublic = false;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--config" && args[i + 1]) {
      configPath = path.resolve(args[i + 1]);
      i++;
    } else if (args[i] === "--allow-public") {
      allowPublic = true;
    }
  }

  if (!configPath) {
    console.error("Usage: node scripts/setup_roles.js --config <setup.config.json> [--allow-public]");
    process.exit(1);
  }

  if (!fs.existsSync(configPath)) {
    console.error(`Config file not found at: ${configPath}`);
    process.exit(1);
  }

  const config = JSON.parse(fs.readFileSync(configPath, "utf8"));
  console.log(`Loading setup config from: ${configPath}`);
  console.log(`Target network: ${hre.network.name}`);

  const { summary, contractAddress } = await setupRoles(config, { allowPublic });

  console.log("============================================================");
  console.log("ROLE SETUP SUMMARY");
  console.log(`Contract: ${contractAddress}`);
  console.log(`Granted: ${summary.granted.length} roles`);
  summary.granted.forEach((g) => console.log(`  + [GRANTED] ${g.role} -> ${g.address}`));
  console.log(`Skipped: ${summary.skipped.length} roles`);
  summary.skipped.forEach((s) => console.log(`  - [SKIPPED] ${s.role} -> ${s.address} (${s.reason})`));
  console.log("============================================================");
}

if (require.main === module) {
  main().catch((err) => {
    console.error("Role setup failed:", err.message);
    process.exit(1);
  });
}

module.exports = {
  setupRoles,
  isLocalNetwork,
};

