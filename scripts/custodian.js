/**
 * ChronoSeal Custodian Daemon Runner
 *
 * Usage:
 *   node scripts/custodian.js --config <path> [--once]
 */

const fs = require("fs");
const path = require("path");
const hre = require("hardhat");
const { CustodianService } = require("../lib/custodian/service");

async function main() {
  const args = process.argv.slice(2);
  let configPath = null;
  let runOnce = false;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--config" && args[i + 1]) {
      configPath = path.resolve(args[i + 1]);
      i++;
    } else if (args[i] === "--once") {
      runOnce = true;
    }
  }

  if (!configPath || !fs.existsSync(configPath)) {
    console.error("Usage: node scripts/custodian.js --config <config.json> [--once]");
    process.exit(1);
  }

  const rawConfig = JSON.parse(fs.readFileSync(configPath, "utf8"));

  // Resolve Ethereum signer
  const privateKey =
    process.env.CUSTODIAN_PRIVATE_KEY ||
    (rawConfig.privateKeyFile ? fs.readFileSync(path.resolve(rawConfig.privateKeyFile), "utf8").trim() : null);

  let signer;
  if (privateKey) {
    signer = new hre.ethers.Wallet(privateKey, hre.ethers.provider);
  } else {
    // Local Hardhat default signer fallback
    signer = (await hre.ethers.getSigners())[rawConfig.signerIndex || 0];
  }

  // Resolve RSA private key
  const rsaKeyPath = path.resolve(rawConfig.rsaPrivateKeyPath);
  if (!fs.existsSync(rsaKeyPath)) {
    throw new Error(`RSA private key file not found: ${rsaKeyPath}`);
  }
  const rsaPrivateKeyPem = fs.readFileSync(rsaKeyPath, "utf8");

  // Resolve ChronoSeal contract
  const contractAddress = rawConfig.contractAddress;
  if (!contractAddress) {
    throw new Error("Missing contractAddress in config");
  }
  const contract = await hre.ethers.getContractAt("ChronoSeal", contractAddress, signer);

  const packageDir = path.resolve(rawConfig.packageDir);

  const service = new CustodianService({
    signer,
    rsaPrivateKeyPem,
    contract,
    packageDir,
    stateFilePath: rawConfig.stateFilePath ? path.resolve(rawConfig.stateFilePath) : undefined,
    pollIntervalMs: rawConfig.pollIntervalMs,
    minConfirmations: rawConfig.minConfirmations,
    retryIntervalMs: rawConfig.retryIntervalMs,
    retryWindowMs: rawConfig.retryWindowMs,
    perCenterTimeoutMs: rawConfig.perCenterTimeoutMs,
    maxResponseBytes: rawConfig.maxResponseBytes,
    concurrency: rawConfig.concurrency,
    allowPrivateNetworks: rawConfig.allowPrivateNetworks,
    allowHttp: rawConfig.allowHttp,
  });

  console.log("Initializing Custodian Service...");
  const initInfo = await service.init();
  console.log(`Custodian Address: ${initInfo.custodianAddress}`);
  console.log(`Tracked Papers: ${initInfo.trackedPapers.length}`);

  if (runOnce) {
    console.log("Executing single tick...");
    const res = await service.tick();
    console.log("Tick result:", JSON.stringify(res, null, 2));
    process.exit(0);
  }

  // Graceful shutdown handling
  const shutdown = async () => {
    console.log("\nShutting down Custodian Service cleanly...");
    await service.stop();
    console.log("Shutdown complete.");
    process.exit(0);
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);

  console.log(`Starting continuous polling loop (interval: ${service.pollIntervalMs} ms)...`);
  service.start();
}

if (require.main === module) {
  main().catch((err) => {
    console.error("Custodian daemon error:", err);
    process.exit(1);
  });
}

module.exports = {
  main,
};

