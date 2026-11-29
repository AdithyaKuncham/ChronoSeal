const { expect } = require("chai");
const { getPublicNetworkConfig } = require("../hardhat.config");

describe("Phase 0 - Negative: Network Configuration Validation", function () {
  const originalEnv = { ...process.env };

  afterEach(function () {
    process.env = { ...originalEnv };
  });

  it("P0-T05a: should throw a clear error when targeting a public network with missing RPC_URL", function () {
    delete process.env.RPC_URL;
    process.env.PRIVATE_KEY = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

    expect(() => getPublicNetworkConfig("sepolia")).to.throw(
      /Configuration error: Missing or invalid RPC_URL for public network 'sepolia'/
    );
  });

  it("P0-T05b: should throw a clear error when RPC_URL has placeholder Infura ID", function () {
    process.env.RPC_URL = "https://sepolia.infura.io/v3/YOUR_INFURA_PROJECT_ID";
    process.env.PRIVATE_KEY = "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

    expect(() => getPublicNetworkConfig("sepolia")).to.throw(
      /Configuration error: Missing or invalid RPC_URL for public network 'sepolia'/
    );
  });

  it("P0-T05c: should throw a clear error when targeting a public network with missing PRIVATE_KEY", function () {
    process.env.RPC_URL = "https://sepolia.infura.io/v3/real-project-id";
    delete process.env.PRIVATE_KEY;

    expect(() => getPublicNetworkConfig("sepolia")).to.throw(
      /Configuration error: Missing or invalid PRIVATE_KEY for public network 'sepolia'/
    );
  });

  it("P0-T05d: should throw a clear error when PRIVATE_KEY contains placeholder text", function () {
    process.env.RPC_URL = "https://sepolia.infura.io/v3/real-project-id";
    process.env.PRIVATE_KEY = "YOUR_TEST_WALLET_PRIVATE_KEY_HEX";

    expect(() => getPublicNetworkConfig("sepolia")).to.throw(
      /Configuration error: Missing or invalid PRIVATE_KEY for public network 'sepolia'/
    );
  });
});
