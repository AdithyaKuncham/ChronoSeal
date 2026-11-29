/**
 * ChronoSeal E2E Multi-Process Harness
 *
 * Manages:
 * 1. Standalone Hardhat node process and JSON-RPC time-travel / interval mining
 * 2. Key generation, role setup, and configuration generation in cache/e2e/
 * 3. Spawning and supervision of real OS processes (owner.js, custodian.js, center.js)
 * 4. Process tree teardown (taskkill on Windows) and assertion of zero surviving orphans
 */

const fs = require("fs");
const path = require("path");
const net = require("net");
const http = require("http");
const crypto = require("crypto");
const { spawn, spawnSync, execSync } = require("child_process");
const { ethers } = require("ethers");

const HARDHAT_CLI = require.resolve("hardhat/internal/cli/cli.js");
const CHRONOSEAL_ARTIFACT = require("../../artifacts/contracts/ChronoSeal.sol/ChronoSeal.json");

// Pre-funded private keys from Hardhat's default mnemonic
const HARDHAT_PREFUNDED_KEYS = [
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80", // 0: 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d", // 1: 0x70997970C51812dc3A010C7d01b50e0d17dc79C8
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a", // 2: 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC
  "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6", // 3: 0x90F79bf6EB2c4f870365E785982E1f101E93b906
  "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a", // 4: 0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65
  "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba", // 5: 0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc
  "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e", // 6: 0x976EA74026E726554dB657fA54763abd0C3a0aa9
  "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356", // 7: 0x14dC79964da2C08b23698B3D3cc7Ca32193d9955
  "0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97", // 8: 0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f
  "0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6", // 9: 0xa0Ee7A142d267C1f36714E4a8F75612F20a79720
];

/**
 * Check if the current execution environment allows loopback TCP sockets
 */
async function checkSandboxNetwork() {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      const client = net.createConnection({ port, host: "127.0.0.1" }, () => {
        client.destroy();
        server.close(() => resolve({ blocked: false }));
      });
      client.on("error", (err) => {
        server.close(() => resolve({ blocked: true, reason: `TCP connect blocked: ${err.message}` }));
      });
    });
    server.on("error", (err) => {
      resolve({ blocked: true, reason: `TCP listen blocked: ${err.message}` });
    });
  });
}

/**
 * Find an available ephemeral port
 */
async function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

/**
 * Kill process and its child tree safely across platforms
 */
function killProcessTree(pid) {
  if (!pid) return;
  try {
    if (process.platform === "win32") {
      execSync(`taskkill /pid ${pid} /T /F`, { stdio: "ignore" });
    } else {
      process.kill(-pid, "SIGKILL");
    }
  } catch (err) {
    // Process already exited
  }
}

/**
 * Check if a PID is still alive
 */
function isPidAlive(pid) {
  if (!pid) return false;
  try {
    if (process.platform === "win32") {
      const out = execSync(`tasklist /FI "PID eq ${pid}" /NH`, { encoding: "utf8" });
      return out.includes(String(pid));
    } else {
      process.kill(pid, 0);
      return true;
    }
  } catch (err) {
    return false;
  }
}

/**
 * Poll until condition is met or timeout
 */
async function pollUntil(fn, timeoutMs = 15000, intervalMs = 100) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fn();
      if (res) return res;
    } catch (err) {
      // Continue polling
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timeout waiting for condition after ${timeoutMs}ms`);
}

/**
 * Start a standalone Hardhat node process
 */
async function startStandaloneNode(options = {}) {
  const port = options.port || 8545;
  const scratchDir = options.scratchDir || path.resolve(__dirname, "../../cache/e2e/node");
  fs.mkdirSync(scratchDir, { recursive: true });

  const nodeLogPath = path.join(scratchDir, "node.log");
  const logStream = fs.createWriteStream(nodeLogPath, { flags: "w" });

  const env = {
    ...process.env,
    LOCALAPPDATA: path.resolve(scratchDir, "localappdata"),
    HARDHAT_DISABLE_TELEMETRY: "true",
  };

  const proc = spawn(
    process.execPath,
    [HARDHAT_CLI, "node", "--port", String(port), "--hostname", "127.0.0.1"],
    { env, stdio: ["ignore", "pipe", "pipe"] }
  );

  proc.stdout.pipe(logStream);
  proc.stderr.pipe(logStream);

  const rpcUrl = `http://127.0.0.1:${port}`;
  const provider = new ethers.JsonRpcProvider(rpcUrl);

  // Wait for node to be responsive
  await pollUntil(async () => {
    try {
      const bn = await provider.getBlockNumber();
      return typeof bn === "number";
    } catch {
      return false;
    }
  }, 20000, 200);

  // Attaches helper methods to node controller
  return {
    proc,
    pid: proc.pid,
    port,
    rpcUrl,
    provider,
    nodeLogPath,

    async setAutomine(auto) {
      await provider.send("evm_setAutomine", [auto]);
    },

    async setIntervalMining(intervalMs) {
      await provider.send("evm_setIntervalMining", [intervalMs]);
    },

    async setNextBlockTimestamp(timestamp) {
      await provider.send("evm_setNextBlockTimestamp", [Number(timestamp)]);
    },

    async mine(blocks = 1) {
      await provider.send("hardhat_mine", [blocks ? "0x" + Number(blocks).toString(16) : "0x1"]);
    },

    async getTimestamp() {
      const b = await provider.getBlock("latest");
      return b.timestamp;
    },

    async increaseTimeTo(targetTimestamp) {
      await provider.send("evm_setNextBlockTimestamp", [Number(targetTimestamp)]);
      await provider.send("hardhat_mine", ["0x1"]);
    },

    async stop() {
      if (proc && proc.pid) {
        killProcessTree(proc.pid);
        logStream.end();
      }
    },
  };
}

/**
 * Generate RSA 2048 keypair
 */
function generateRsaKeyPair() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

/**
 * Setup E2E cluster topology and configs
 */
async function setupE2ETopology(node, options = {}) {
  const n = options.n || 5;
  const k = options.k || 3;
  const C = options.C || 3;
  const paperIdString = options.paperIdString || `PAPER-E2E-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
  const canaryToken = options.canaryToken || `CONFIDENTIAL_EXAM_CANARY_${crypto.randomBytes(16).toString("hex")}`;
  const releaseLeadSeconds = options.releaseLeadSeconds || 3600;
  // "mock" (default, unchanged Phase 6 behaviour) or "kubo" (real IPFS daemon)
  const ipfsMode = options.ipfsMode || "mock";
  const kuboApiUrl = options.kuboApiUrl || "http://127.0.0.1:5001";
  const custodianConfigOverrides = options.custodianConfigOverrides || {};

  const runId = `run_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`;
  const runDir = path.resolve(__dirname, "../../cache/e2e", runId);
  const keysDir = path.join(runDir, "keys");
  const logsDir = path.join(runDir, "logs");
  const statesDir = path.join(runDir, "states");
  const outDir = path.join(runDir, "out");

  fs.mkdirSync(keysDir, { recursive: true });
  fs.mkdirSync(logsDir, { recursive: true });
  fs.mkdirSync(statesDir, { recursive: true });
  fs.mkdirSync(outDir, { recursive: true });

  const deployerWallet = new ethers.Wallet(HARDHAT_PREFUNDED_KEYS[0], node.provider);
  const deployerAddress = deployerWallet.address;

  // 1. Deploy ChronoSeal contract
  const factory = new ethers.ContractFactory(CHRONOSEAL_ARTIFACT.abi, CHRONOSEAL_ARTIFACT.bytecode, deployerWallet);
  const contract = await factory.deploy();
  await contract.waitForDeployment();
  const contractAddress = await contract.getAddress();

  // 2. Generate Custodians
  const custodians = [];
  for (let i = 0; i < n; i++) {
    const prefunded = HARDHAT_PREFUNDED_KEYS[i + 1];
    const privKey = prefunded || ethers.Wallet.createRandom().privateKey;
    const wallet = new ethers.Wallet(privKey, node.provider);
    if (!prefunded) {
      // Custodians send recordShareDelivery transactions, so non-prefunded wallets need gas funds
      const fundTx = await deployerWallet.sendTransaction({ to: wallet.address, value: ethers.parseEther("10") });
      await fundTx.wait();
    }
    const rsa = generateRsaKeyPair();
    const rsaPrivPath = path.join(keysDir, `custodian_${i}_priv.pem`);
    const rsaPubPath = path.join(keysDir, `custodian_${i}_pub.pem`);
    fs.writeFileSync(rsaPrivPath, rsa.privateKey, "utf8");
    fs.writeFileSync(rsaPubPath, rsa.publicKey, "utf8");

    custodians.push({
      index: i,
      wallet,
      address: wallet.address,
      rsaPrivPath,
      rsaPubPath,
      rsaPublicKeyPem: rsa.publicKey,
      rsaPrivateKeyPem: rsa.privateKey,
    });
  }

  // 3. Generate Centers
  const centers = [];
  for (let j = 0; j < C; j++) {
    const privKey = HARDHAT_PREFUNDED_KEYS[n + 1 + j] || ethers.Wallet.createRandom().privateKey;
    const wallet = new ethers.Wallet(privKey, node.provider);
    const rsa = generateRsaKeyPair();
    const rsaPrivPath = path.join(keysDir, `center_${j}_priv.pem`);
    const rsaPubPath = path.join(keysDir, `center_${j}_pub.pem`);
    fs.writeFileSync(rsaPrivPath, rsa.privateKey, "utf8");
    fs.writeFileSync(rsaPubPath, rsa.publicKey, "utf8");
    const port = await getFreePort();

    centers.push({
      index: j,
      wallet,
      address: wallet.address,
      port,
      endpoint: `http://127.0.0.1:${port}/receive-share`,
      rsaPrivPath,
      rsaPubPath,
      rsaPublicKeyPem: rsa.publicKey,
      rsaPrivateKeyPem: rsa.privateKey,
      adminToken: `admin-token-center-${j}`,
    });
  }

  // 4. Grant roles using the real scripts/setup_roles.js CLI
  const setupConfig = {
    contractAddress,
    deployIfMissing: false,
    roles: {
      owners: [deployerAddress],
      custodians: custodians.map((c) => c.address),
      centers: centers.map((c) => c.address),
      auditors: [],
    },
  };
  const setupConfigPath = path.join(runDir, "setup.config.json");
  fs.writeFileSync(setupConfigPath, JSON.stringify(setupConfig, null, 2), "utf8");

  const setupProc = spawnSync(
    process.execPath,
    [path.resolve(__dirname, "../../scripts/setup_roles.js"), "--config", setupConfigPath],
    {
      env: {
        ...process.env,
        HARDHAT_NETWORK: "localhost",
        LOCAL_RPC_URL: node.rpcUrl,
        LOCALAPPDATA: path.resolve(runDir, "localappdata"),
        HARDHAT_DISABLE_TELEMETRY: "true",
      },
      encoding: "utf8",
    }
  );
  if (setupProc.status !== 0) {
    throw new Error(`scripts/setup_roles.js failed (code ${setupProc.status}): ${setupProc.stderr || setupProc.stdout}`);
  }

  // 5. Create sample paper file
  const paperContent = `--- CHRONOSEAL CONFIDENTIAL QUESTION PAPER ---\nPaper ID: ${paperIdString}\nCanary: ${canaryToken}\nInstructions: Read all questions carefully.\nQ1: Explain Shamir secret sharing (k of n) security properties.\n`;
  const paperFilePath = path.join(runDir, "sample_paper.txt");
  fs.writeFileSync(paperFilePath, paperContent, "utf8");

  // 6. Generate owner config
  const ownerConfig = {
    paperPath: paperFilePath,
    paperIdString,
    releaseTime: `+${releaseLeadSeconds}`,
    minLeadSeconds: 10,
    maxPaperSizeBytes: 10485760,
    threshold: k,
    contractAddress,
    outDir,
    custodians: custodians.map((c) => ({
      address: c.address,
      publicKeyPemPath: c.rsaPubPath,
    })),
    centers: centers.map((c) => ({
      address: c.address,
      publicKeyPemPath: c.rsaPubPath,
      endpoint: c.endpoint,
    })),
  };
  const ownerConfigPath = path.join(runDir, "owner.config.json");
  fs.writeFileSync(ownerConfigPath, JSON.stringify(ownerConfig, null, 2), "utf8");

  // 7. Run scripts/owner.js
  const ownerProc = spawn(
    process.execPath,
    [path.resolve(__dirname, "../../scripts/owner.js"), "--config", ownerConfigPath, ipfsMode === "kubo" ? "--kubo" : "--mock"],
    {
      env: {
        ...process.env,
        KUBO_RPC_URL: kuboApiUrl,
        HARDHAT_NETWORK: "localhost",
        LOCAL_RPC_URL: node.rpcUrl,
        LOCALAPPDATA: path.resolve(runDir, "localappdata"),
        HARDHAT_DISABLE_TELEMETRY: "true",
      },
      stdio: ["ignore", "pipe", "pipe"],
    }
  );

  let ownerStdout = "";
  let ownerStderr = "";
  ownerProc.stdout.on("data", (d) => (ownerStdout += d.toString()));
  ownerProc.stderr.on("data", (d) => (ownerStderr += d.toString()));

  await new Promise((resolve, reject) => {
    ownerProc.on("exit", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`owner.js exited with code ${code}: ${ownerStderr || ownerStdout}`));
    });
  });

  // Read manifest generated by owner
  const paperIdBytes32 = ethers.keccak256(ethers.toUtf8Bytes(paperIdString));
  const paperIdHex = paperIdBytes32.slice(2).toLowerCase();
  const globalOutDir = path.resolve(__dirname, "../../out");
  const manifestPath = path.join(globalOutDir, paperIdHex, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  // 8. Prepare custodian configs
  for (const c of custodians) {
    const privKeyPath = path.join(keysDir, `custodian_${c.index}_eth_priv.key`);
    fs.writeFileSync(privKeyPath, c.wallet.privateKey, "utf8");

    const custConfig = {
      signerIndex: c.index + 1,
      privateKeyFile: privKeyPath,
      rsaPrivateKeyPath: c.rsaPrivPath,
      contractAddress,
      packageDir: path.join(globalOutDir, paperIdHex, "custodian-packages"),
      stateFilePath: path.join(statesDir, `custodian_${c.index}_state.json`),
      pollIntervalMs: 250,
      minConfirmations: 0,
      retryIntervalMs: 500,
      retryWindowMs: 30000,
      perCenterTimeoutMs: 3000,
      allowPrivateNetworks: true,
      allowHttp: true,
      ...custodianConfigOverrides,
    };
    c.configPath = path.join(runDir, `custodian_${c.index}.config.json`);
    fs.writeFileSync(c.configPath, JSON.stringify(custConfig, null, 2), "utf8");
    c.logPath = path.join(logsDir, `custodian_${c.index}.log`);
    c.statePath = custConfig.stateFilePath;
  }

  // 9. Prepare center configs
  for (const ctr of centers) {
    const centerK1Path = path.join(
      globalOutDir,
      paperIdHex,
      "center-packages",
      `center-${ctr.address.toLowerCase()}.json`
    );
    const centerStatePath = path.join(statesDir, `center_${ctr.index}_state.json`);
    const ctrConfig = {
      centerAddress: ctr.address,
      rsaPrivateKeyPath: ctr.rsaPrivPath,
      contractAddress,
      k1PackagePath: centerK1Path,
      stateFilePath: centerStatePath,
      port: ctr.port,
      adminToken: ctr.adminToken,
      ipfs:
        ipfsMode === "kubo"
          ? { type: "kubo", url: kuboApiUrl }
          : { type: "mock", storageDir: path.resolve(__dirname, "../../out/mock-ipfs") },
    };
    ctr.configPath = path.join(runDir, `center_${ctr.index}.config.json`);
    fs.writeFileSync(ctr.configPath, JSON.stringify(ctrConfig, null, 2), "utf8");
    ctr.k1PackagePath = centerK1Path;
    ctr.statePath = centerStatePath;
    ctr.logPath = path.join(logsDir, `center_${ctr.index}.log`);
    ctr.outDir = path.join(runDir, `center_${ctr.index}_out`);
    fs.mkdirSync(ctr.outDir, { recursive: true });
  }

  // Create fresh deployer wallet and contract instance so nonces stay in sync with chain
  const freshDeployerWallet = new ethers.Wallet(HARDHAT_PREFUNDED_KEYS[0], node.provider);
  const connectedContract = new ethers.Contract(contractAddress, CHRONOSEAL_ARTIFACT.abi, freshDeployerWallet);

  return {
    runId,
    runDir,
    logsDir,
    statesDir,
    keysDir,
    outDir,
    node,
    contract: connectedContract,
    contractAddress,
    deployerWallet: freshDeployerWallet,
    paperIdString,
    paperIdBytes32,
    paperIdHex,
    canaryToken,
    paperContent,
    paperFilePath,
    manifest,
    releaseTime: manifest.releaseTime,
    ipfsMode,
    kuboApiUrl,
    custodians,
    centers,
    n,
    k,
    C,
  };
}

/**
 * Spawn all center and custodian processes
 */
async function spawnE2EProcesses(topology, options = {}) {
  const spawnedPids = [];
  const centerProcs = [];
  const custodianProcs = [];

  const env = {
    ...process.env,
    HARDHAT_NETWORK: "localhost",
    LOCAL_RPC_URL: topology.node.rpcUrl,
    LOCALAPPDATA: path.resolve(topology.runDir, "localappdata"),
    HARDHAT_DISABLE_TELEMETRY: "true",
  };

  // 1. Spawn Centers (unless skipCenters option is set)
  if (!options.skipCenters) {
    for (const ctr of topology.centers) {
      const logStream = fs.createWriteStream(ctr.logPath, { flags: "a" });
      const proc = spawn(
        process.execPath,
        [path.resolve(__dirname, "../../scripts/center.js"), "--config", ctr.configPath, "--port", String(ctr.port)],
        { env, stdio: ["ignore", "pipe", "pipe"] }
      );
      proc.stdout.pipe(logStream);
      proc.stderr.pipe(logStream);
      spawnedPids.push(proc.pid);
      ctr.proc = proc;
      centerProcs.push(proc);
    }

    // 2. Wait for all centers to be healthy
    await pollUntil(async () => {
      for (const ctr of topology.centers) {
        const ok = await new Promise((res) => {
          const req = http.get(`http://127.0.0.1:${ctr.port}/health`, { agent: false }, (resp) => {
            resp.resume();
            res(resp.statusCode === 200);
          });
          req.on("error", () => res(false));
        });
        if (!ok) return false;
      }
      return true;
    }, 15000, 200);
  }

  // 3. Spawn Custodians (unless skipCustodians option is set)
  if (!options.skipCustodians) {
    for (const c of topology.custodians) {
      const logStream = fs.createWriteStream(c.logPath, { flags: "a" });
      const proc = spawn(
        process.execPath,
        [path.resolve(__dirname, "../../scripts/custodian.js"), "--config", c.configPath],
        { env, stdio: ["ignore", "pipe", "pipe"] }
      );
      proc.stdout.pipe(logStream);
      proc.stderr.pipe(logStream);
      spawnedPids.push(proc.pid);
      c.proc = proc;
      custodianProcs.push(proc);
    }

    // Wait for custodians to start polling
    await pollUntil(async () => {
      for (const c of topology.custodians) {
        if (!fs.existsSync(c.logPath)) return false;
        const txt = fs.readFileSync(c.logPath, "utf8");
        if (!txt.includes("Starting continuous polling loop")) return false;
      }
      return true;
    }, 15000, 200);
  }

  return {
    centerProcs,
    custodianProcs,
    spawnedPids,

    stopCenter(index) {
      const ctr = topology.centers[index];
      if (ctr && ctr.proc) {
        killProcessTree(ctr.proc.pid);
        ctr.proc = null;
      }
    },

    stopCustodian(index) {
      const c = topology.custodians[index];
      if (c && c.proc) {
        killProcessTree(c.proc.pid);
        c.proc = null;
      }
    },

    restartCustodian(index) {
      const c = topology.custodians[index];
      const logStream = fs.createWriteStream(c.logPath, { flags: "a" });
      const proc = spawn(
        process.execPath,
        [path.resolve(__dirname, "../../scripts/custodian.js"), "--config", c.configPath],
        { env, stdio: ["ignore", "pipe", "pipe"] }
      );
      proc.stdout.pipe(logStream);
      proc.stderr.pipe(logStream);
      spawnedPids.push(proc.pid);
      c.proc = proc;
      return proc;
    },

    restartCenter(index) {
      const ctr = topology.centers[index];
      const logStream = fs.createWriteStream(ctr.logPath, { flags: "a" });
      const proc = spawn(
        process.execPath,
        [path.resolve(__dirname, "../../scripts/center.js"), "--config", ctr.configPath, "--port", String(ctr.port)],
        { env, stdio: ["ignore", "pipe", "pipe"] }
      );
      proc.stdout.pipe(logStream);
      proc.stderr.pipe(logStream);
      spawnedPids.push(proc.pid);
      ctr.proc = proc;
      return proc;
    },

    stopAll() {
      for (const pid of spawnedPids) {
        killProcessTree(pid);
      }
    },
  };
}

/**
 * Trigger paper reconstruction using real scripts/center.js CLI
 */
function reconstructViaCenterCli(centerConfigPath, paperId, outFilePath, rpcUrl, runDir) {
  const res = spawnSync(
    process.execPath,
    [
      path.resolve(__dirname, "../../scripts/center.js"),
      "--config",
      centerConfigPath,
      "--reconstruct",
      paperId,
      "--out",
      outFilePath,
    ],
    {
      env: {
        ...process.env,
        HARDHAT_NETWORK: "localhost",
        LOCAL_RPC_URL: rpcUrl,
        LOCALAPPDATA: path.resolve(runDir, "localappdata"),
        HARDHAT_DISABLE_TELEMETRY: "true",
      },
      encoding: "utf8",
    }
  );
  return res;
}

module.exports = {
  checkSandboxNetwork,
  getFreePort,
  killProcessTree,
  isPidAlive,
  pollUntil,
  startStandaloneNode,
  generateRsaKeyPair,
  setupE2ETopology,
  spawnE2EProcesses,
  reconstructViaCenterCli,
  HARDHAT_PREFUNDED_KEYS,
};
