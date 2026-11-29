/**
 * ChronoSeal Phase 4 Preliminary Benchmark Script
 * 
 * Measures:
 * 1. Detection delay: wall-clock time from block reaching T until first push initiated.
 * 2. Push latency per center: HTTP round trip from request start to 200 response.
 * 3. Total delivery time: from T until all authorized centers receive shares (1, 10, 50 stub centers).
 * 4. Gas consumption: recordShareDelivery on-chain call.
 * 
 * Label: "Phase 4 preliminary, local, stub center, config: Node <version>, Paris EVM"
 */

const fs = require("fs");
const path = require("path");
const http = require("http");
const crypto = require("crypto");
const hre = require("hardhat");
const { time } = require("@nomicfoundation/hardhat-network-helpers");

const { CustodianService } = require("../lib/custodian/service");
const { runOwnerFlow } = require("../lib/owner/flow");
const { MockIpfsAdapter } = require("../lib/ipfs/mock");

function generateRsaKeyPair() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" }
  });
}

class BenchmarkStubServer {
  constructor() {
    this.server = null;
    this.port = 0;
    this.requestTimestamps = [];
  }

  async start() {
    return new Promise((resolve) => {
      this.server = http.createServer((req, res) => {
        const startReq = Date.now();
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          this.requestTimestamps.push(Date.now());
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ status: "stored" }));
        });
      });
      this.server.listen(0, "127.0.0.1", () => {
        this.port = this.server.address().port;
        resolve(this.port);
      });
    });
  }

  async stop() {
    if (this.server) {
      await new Promise((r) => this.server.close(r));
      this.server = null;
    }
  }

  clear() {
    this.requestTimestamps = [];
  }
}

async function runBenchmarks() {
  console.log("=================================================================");
  console.log("          ChronoSeal Phase 4 Preliminary Benchmarks              ");
  console.log("=================================================================");

  const nodeVersion = process.version;
  const evmVersion = hre.config.solidity?.compilers?.[0]?.settings?.evmVersion || "paris";
  const outputLines = [];

  const addLine = (line) => {
    console.log(line);
    outputLines.push(line);
  };

  addLine(`Phase 4 preliminary, local, stub center, config: Node ${nodeVersion}, Paris EVM`);
  addLine(`Timestamp: ${new Date().toISOString()}`);
  addLine(`Environment: Windows Local Test Hardhat Network`);
  addLine("-----------------------------------------------------------------");

  const stubServer = new BenchmarkStubServer();
  await stubServer.start();

  const scratchDir = path.join(__dirname, "..", "cache", "benchmarks_phase4");
  if (fs.existsSync(scratchDir)) {
    fs.rmSync(scratchDir, { recursive: true, force: true });
  }
  fs.mkdirSync(scratchDir, { recursive: true });

  const signers = await hre.ethers.getSigners();
  const deployer = signers[0];
  const owner = signers[1];
  const custodianSigner = signers[2];
  const custodianKey = generateRsaKeyPair();

  // Deploy ChronoSeal contract
  const ChronoSeal = await hre.ethers.getContractFactory("ChronoSeal", deployer);
  const chronoSeal = await ChronoSeal.deploy();
  await chronoSeal.waitForDeployment();

  const OWNER_ROLE = await chronoSeal.OWNER_ROLE();
  const CUSTODIAN_ROLE = await chronoSeal.CUSTODIAN_ROLE();
  const CENTER_ROLE = await chronoSeal.CENTER_ROLE();

  await chronoSeal.grantRole(OWNER_ROLE, owner.address);
  await chronoSeal.grantRole(CUSTODIAN_ROLE, custodianSigner.address);
  await chronoSeal.grantRole(CUSTODIAN_ROLE, signers[3].address);

  // -------------------------------------------------------------------------
  // Benchmark 1 & 2: Detection delay and single center push latency
  // -------------------------------------------------------------------------
  addLine("[1] Measuring Detection Delay and Per-Center HTTP Push Latency...");

  const centerWallet1 = hre.ethers.Wallet.createRandom(hre.ethers.provider);
  await chronoSeal.grantRole(CENTER_ROLE, centerWallet1.address);
  const centerKey1 = generateRsaKeyPair();

  const block1 = await hre.ethers.provider.getBlock("latest");
  const releaseTime1 = block1.timestamp + 20;
  const paperId1 = "0x" + crypto.randomBytes(32).toString("hex");
  const paperPlaintext = Buffer.from("ChronoSeal Benchmark Exam Paper 2026");
  const outDir1 = path.join(scratchDir, `bench_1`);
  const mockIpfs = new MockIpfsAdapter(path.join(scratchDir, "mock-ipfs"));

  await runOwnerFlow({
    config: {
      paperIdString: paperId1,
      paperContent: paperPlaintext,
      releaseTime: releaseTime1,
      minLeadSeconds: 0,
      threshold: 2,
      custodians: [
        { address: custodianSigner.address, publicKeyPem: custodianKey.publicKey },
        { address: signers[3].address, publicKeyPem: generateRsaKeyPair().publicKey }
      ],
      centers: [
        {
          address: centerWallet1.address,
          publicKeyPem: centerKey1.publicKey,
          endpoint: `http://127.0.0.1:${stubServer.port}/center/0`
        }
      ]
    },
    signer: owner,
    contract: chronoSeal,
    ipfs: mockIpfs,
    outDir: outDir1
  });

  const service1 = new CustodianService({
    signer: custodianSigner,
    rsaPrivateKeyPem: custodianKey.privateKey,
    contract: chronoSeal,
    packageDir: outDir1,
    stateFilePath: path.join(outDir1, "state.json"),
    allowHttp: true,
    allowPrivateNetworks: true
  });
  await service1.init();

  // Fast-forward chain to T
  await time.increaseTo(releaseTime1);
  const wallClockAtT = Date.now();

  stubServer.clear();
  const startTick = Date.now();
  await service1.tick();
  const finishTick = Date.now();

  const firstPushReceived = stubServer.requestTimestamps[0] || finishTick;
  const detectionDelayMs = firstPushReceived - wallClockAtT;
  const perCenterLatencyMs = finishTick - startTick;

  addLine(`  - Detection Delay (chain at T to first push): ${Math.max(0, detectionDelayMs)} ms`);
  addLine(`  - Push Latency per Center (round trip): ${perCenterLatencyMs} ms`);

  // -------------------------------------------------------------------------
  // Benchmark 3: Total Delivery Time to 1, 10, 50 Centers
  // -------------------------------------------------------------------------
  addLine("\n[2] Measuring Total Delivery Time Across Center Counts (1, 10, 50)...");

  async function testScale(count) {
    const scaleSigners = [];
    const scaleKeys = [];
    for (let i = 0; i < count; i++) {
      const w = hre.ethers.Wallet.createRandom(hre.ethers.provider);
      await chronoSeal.grantRole(CENTER_ROLE, w.address);
      scaleSigners.push(w);
      scaleKeys.push(generateRsaKeyPair());
    }

    const blk = await hre.ethers.provider.getBlock("latest");
    const rTime = blk.timestamp + (count * 5) + 120;
    const pId = "0x" + crypto.randomBytes(32).toString("hex");
    const oDir = path.join(scratchDir, `bench_scale_${count}`);

    await runOwnerFlow({
      config: {
        paperIdString: pId,
        paperContent: paperPlaintext,
        releaseTime: rTime,
        minLeadSeconds: 0,
        threshold: 2,
        custodians: [
          { address: custodianSigner.address, publicKeyPem: custodianKey.publicKey },
          { address: signers[3].address, publicKeyPem: generateRsaKeyPair().publicKey }
        ],
        centers: scaleSigners.map((w, idx) => ({
          address: w.address,
          publicKeyPem: scaleKeys[idx].publicKey,
          endpoint: `http://127.0.0.1:${stubServer.port}/center/${count}/${idx}`
        }))
      },
      signer: owner,
      contract: chronoSeal,
      ipfs: mockIpfs,
      outDir: oDir
    });

    const svc = new CustodianService({
      signer: custodianSigner,
      rsaPrivateKeyPem: custodianKey.privateKey,
      contract: chronoSeal,
      packageDir: oDir,
      stateFilePath: path.join(oDir, "state.json"),
      concurrency: 10,
      allowHttp: true,
      allowPrivateNetworks: true
    });
    await svc.init();

    await time.increaseTo(rTime);
    stubServer.clear();
    const tStart = Date.now();
    await svc.tick();
    const tEnd = Date.now();
    const elapsedMs = tEnd - tStart;
    addLine(`  - Centers: ${count.toString().padStart(2, " ")} | Total Delivery Time: ${elapsedMs} ms | Received: ${stubServer.requestTimestamps.length}`);
    return elapsedMs;
  }

  await testScale(1);
  await testScale(10);
  await testScale(50);

  // -------------------------------------------------------------------------
  // Benchmark 4: Gas Consumption of recordShareDelivery
  // -------------------------------------------------------------------------
  addLine("\n[3] Measuring Gas Consumption for recordShareDelivery...");

  const gasPaperId = "0x" + crypto.randomBytes(32).toString("hex");
  const blkG = await hre.ethers.provider.getBlock("latest");
  const rTimeG = blkG.timestamp + 10;
  await chronoSeal.connect(owner).registerPaper(
    gasPaperId,
    "QmXoypizjW3WknFiJnKLwHCnL72vedxjQkDDP1mXWo6uco",
    "0x" + "22".repeat(32),
    rTimeG,
    2,
    [custodianSigner.address, signers[3].address]
  );

  const gasCenter = hre.ethers.Wallet.createRandom();
  await chronoSeal.grantRole(CENTER_ROLE, gasCenter.address);
  await chronoSeal.connect(owner).authorizeCenter(
    gasPaperId,
    gasCenter.address,
    "TEST_RSA_PUBLIC_KEY_PEM",
    "http://127.0.0.1:8080/center"
  );

  await time.increaseTo(rTimeG);

  // Custodian calls recordShareDelivery directly
  const txInitial = await chronoSeal.connect(custodianSigner).recordShareDelivery(gasPaperId, gasCenter.address, true);
  const rcptInitial = await txInitial.wait();
  addLine(`  - Initial recordShareDelivery (new storage slot write): ${rcptInitial.gasUsed.toString()} gas`);

  // Attempt second call (contract reverts with 'delivery already recorded')
  let secondCallReverted = false;
  try {
    await chronoSeal.connect(custodianSigner).recordShareDelivery(gasPaperId, gasCenter.address, true);
  } catch (err) {
    secondCallReverted = true;
    addLine(`  - Duplicate recordShareDelivery reverted as expected: 'ChronoSeal: delivery already recorded'`);
  }

  addLine("-----------------------------------------------------------------");
  addLine("Notice: All figures above are preliminary local benchmark estimates.");
  addLine("Formal paper results tables remain 'NOT MEASURED' until physical testbed runs.");
  addLine("=================================================================");

  await stubServer.stop();

  const outputPath = path.join(__dirname, "..", "cache", "raw-results", "phase4_preliminary_metrics.txt");
  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, outputLines.join("\n"), "utf8");
  console.log(`\nPreliminary metrics written to: ${outputPath}`);
}

if (require.main === module) {
  runBenchmarks()
    .then(() => process.exit(0))
    .catch((err) => {
      console.error(err);
      process.exit(1);
    });
}

module.exports = { runBenchmarks };
