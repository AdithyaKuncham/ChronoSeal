/**
 * ChronoSeal Evaluation Environment Facts Collector
 *
 * Gathers system, compiler, EVM hardfork, git commits, clock resolution,
 * and runtime metadata for official benchmark reproducibility.
 */

const os = require("os");
const path = require("path");
const fs = require("fs");
const { execSync } = require("child_process");
const { measureClockResolution } = require("./timer");

function getGitHead(dirPath) {
  try {
    const headFile = path.join(dirPath, ".git", "HEAD");
    if (!fs.existsSync(headFile)) return "UNKNOWN";
    const ref = fs.readFileSync(headFile, "utf8").trim();
    if (ref.startsWith("ref: ")) {
      const refPath = path.join(dirPath, ".git", ref.substring(5).trim());
      if (fs.existsSync(refPath)) {
        return fs.readFileSync(refPath, "utf8").trim();
      }
    }
    return ref;
  } catch {
    return "UNKNOWN";
  }
}

async function gatherEnvironmentFacts(options = {}) {
  const rootDir = path.resolve(__dirname, "../..");
  const pkg = require("../../package.json");
  const hardhatPkg = require("hardhat/package.json");

  // System & Hardware
  const cpus = os.cpus();
  const cpuModel = cpus.length > 0 ? cpus[0].model : "Unknown CPU";
  const logicalCores = cpus.length;
  const totalRamGb = Number((os.totalmem() / (1024 ** 3)).toFixed(2));
  const freeRamGb = Number((os.freemem() / (1024 ** 3)).toFixed(2));

  // Solidity & EVM Config from hardhat
  let solcVersion = "0.8.28";
  let optimizerEnabled = true;
  let optimizerRuns = 200;
  let compilerEvmVersion = "paris";
  let nodeHardfork = "osaka";
  let blockGasLimit = 30000000;

  try {
    const hre = require("hardhat");
    const solcConfig = hre.config.solidity.compilers[0];
    if (solcConfig) {
      solcVersion = solcConfig.version;
      if (solcConfig.settings) {
        optimizerEnabled = solcConfig.settings.optimizer?.enabled ?? true;
        optimizerRuns = solcConfig.settings.optimizer?.runs ?? 200;
        compilerEvmVersion = solcConfig.settings.evmVersion || "paris";
      }
    }
    if (hre.config.networks?.hardhat?.hardfork) {
      nodeHardfork = hre.config.networks.hardhat.hardfork;
    }
    if (hre.ethers && hre.ethers.provider) {
      try {
        const blk = await hre.ethers.provider.getBlock("latest");
        if (blk && blk.gasLimit) {
          blockGasLimit = Number(blk.gasLimit);
        }
      } catch {}
    }
  } catch {}

  // Clock Resolution
  const clockResolution = measureClockResolution();

  // Kubo IPFS Probe
  let kuboReachable = false;
  let kuboVersion = "NOT RUN IN SANDBOX (Daemon unreachable or socket restricted)";
  const kuboApiUrl = options.kuboApiUrl || "http://127.0.0.1:5001";
  try {
    const http = require("http");
    const probeRes = await new Promise((resolve) => {
      const req = http.request(kuboApiUrl + "/api/v0/version", { method: "POST", timeout: 1000 }, (res) => {
        let body = "";
        res.on("data", d => body += d);
        res.on("end", () => resolve({ ok: true, body }));
      });
      req.on("error", () => resolve({ ok: false }));
      req.on("timeout", () => { req.destroy(); resolve({ ok: false }); });
      req.end();
    });
    if (probeRes.ok) {
      kuboReachable = true;
      const parsed = JSON.parse(probeRes.body);
      kuboVersion = parsed.Version || "kibo-rpc-client-detected";
    }
  } catch {}

  return {
    isoTimestamp: new Date().toISOString(),
    commandLine: process.argv.join(" "),
    gitHeads: {
      outerRepo: getGitHead(rootDir)
    },
    system: {
      operatingSystem: os.type(),
      platform: os.platform(),
      release: os.release(),
      architecture: os.arch(),
      cpuModel,
      logicalCores,
      totalRamGb,
      freeRamGb,
      nodeVersion: process.version
    },
    evm: {
      hardhatVersion: hardhatPkg.version,
      solcVersion,
      optimizer: {
        enabled: optimizerEnabled,
        runs: optimizerRuns
      },
      compilerEvmVersion,
      nodeHardfork,
      blockGasLimit
    },
    ipfs: {
      kuboApiUrl,
      kuboReachable,
      kuboVersion
    },
    timing: {
      clockResolution,
      notes: "Machine load is not controlled: record that."
    },
    dependencies: {
      openzeppelinContracts: pkg.dependencies["@openzeppelin/contracts"],
      secretsJs: pkg.dependencies["secrets.js-grempe"],
      kuboRpcClient: pkg.dependencies["kubo-rpc-client"],
      express: pkg.dependencies["express"]
    }
  };
}

module.exports = {
  gatherEnvironmentFacts
};
