/**
 * ChronoSeal Exam Center Daemon Runner
 *
 * Usage:
 *   node scripts/center.js --config <path> [--port <port>] [--reconstruct <paperId> --out <path>]
 */

const fs = require("fs");
const path = require("path");
const hre = require("hardhat");
const { CenterService } = require("../lib/center/service");
const { MockIpfsAdapter } = require("../lib/ipfs/mock");
const { KuboIpfsAdapter } = require("../lib/ipfs/kubo");

async function main() {
  const args = process.argv.slice(2);
  let configPath = null;
  let customPort = null;
  let reconstructPaperId = null;
  let reconstructOutPath = null;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--config" && args[i + 1]) {
      configPath = path.resolve(args[i + 1]);
      i++;
    } else if (args[i] === "--port" && args[i + 1]) {
      customPort = parseInt(args[i + 1], 10);
      i++;
    } else if (args[i] === "--reconstruct" && args[i + 1]) {
      reconstructPaperId = args[i + 1];
      i++;
    } else if (args[i] === "--out" && args[i + 1]) {
      reconstructOutPath = path.resolve(args[i + 1]);
      i++;
    }
  }

  if (!configPath || !fs.existsSync(configPath)) {
    console.error("Usage: node scripts/center.js --config <config.json> [--port <port>] [--reconstruct <paperId> --out <path>]");
    process.exit(1);
  }

  const rawConfig = JSON.parse(fs.readFileSync(configPath, "utf8"));

  // Resolve center address
  const centerAddress = rawConfig.centerAddress;
  if (!centerAddress) {
    throw new Error("Missing centerAddress in config");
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
  const contract = await hre.ethers.getContractAt("ChronoSeal", contractAddress);

  // Resolve center K1 package (if provided)
  let centerK1Package = null;
  if (rawConfig.k1PackagePath && fs.existsSync(path.resolve(rawConfig.k1PackagePath))) {
    centerK1Package = JSON.parse(fs.readFileSync(path.resolve(rawConfig.k1PackagePath), "utf8"));
  }

  // Resolve IPFS adapter
  let ipfs = null;
  if (rawConfig.ipfs && rawConfig.ipfs.type === "kubo") {
    ipfs = new KuboIpfsAdapter(rawConfig.ipfs.url || "http://127.0.0.1:5001");
  } else if (rawConfig.ipfs && rawConfig.ipfs.type === "mock") {
    ipfs = new MockIpfsAdapter(path.resolve(rawConfig.ipfs.storageDir || "./cache/mock-ipfs"));
  }

  const service = new CenterService({
    centerAddress,
    rsaPrivateKeyPem,
    contract,
    stateFilePath: path.resolve(rawConfig.stateFilePath || "./cache/center-state.json"),
    adminToken: rawConfig.adminToken,
    centerK1Package,
    ipfs,
    maxBodyBytes: rawConfig.maxBodyBytes,
    rateLimitWindowMs: rawConfig.rateLimitWindowMs,
    maxRequestsPerWindow: rawConfig.maxRequestsPerWindow
  });

  console.log("Initializing Exam Center Service...");
  await service.init();
  console.log(`Center Address: ${service.centerAddress}`);

  if (reconstructPaperId) {
    console.log(`Executing manual reconstruction for paper: ${reconstructPaperId}...`);
    const result = await service.triggerReconstruction(reconstructPaperId, reconstructOutPath);
    console.log("Reconstruction successful!");
    console.log(`Output written to: ${result.outFilePath}`);
    process.exit(0);
  }

  const port = customPort || rawConfig.port || 3000;
  const boundPort = await service.start(port, rawConfig.host || "127.0.0.1");
  console.log(`Exam Center Service listening on http://127.0.0.1:${boundPort}`);

  const shutdown = async () => {
    console.log("\nShutting down Exam Center Service...");
    await service.stop();
    console.log("Shutdown complete.");
    process.exit(0);
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

if (require.main === module) {
  main().catch((err) => {
    console.error("Exam Center Service fatal error:", err);
    process.exit(1);
  });
}

module.exports = { main };

