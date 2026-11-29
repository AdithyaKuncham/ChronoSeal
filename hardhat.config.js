require("@nomicfoundation/hardhat-toolbox");
require("dotenv").config();

function getPublicNetworkConfig(networkName) {
  const rpcUrl = process.env.RPC_URL;
  const privateKey = process.env.PRIVATE_KEY;

  if (!rpcUrl || rpcUrl.includes("YOUR_INFURA_PROJECT_ID")) {
    throw new Error(
      `Configuration error: Missing or invalid RPC_URL for public network '${networkName}'. Configure a valid RPC_URL in .env.`
    );
  }

  if (
    !privateKey ||
    privateKey === "YOUR_TEST_WALLET_PRIVATE_KEY_HEX" ||
    privateKey.includes("PLACEHOLDER")
  ) {
    throw new Error(
      `Configuration error: Missing or invalid PRIVATE_KEY for public network '${networkName}'. Configure a valid test wallet PRIVATE_KEY in .env.`
    );
  }

  return {
    url: rpcUrl,
    accounts: [privateKey.startsWith("0x") ? privateKey : `0x${privateKey}`],
  };
}

// Inspect CLI args or env to check if a public network is being targeted
const cliArgs = process.argv;
const networkArgIndex = cliArgs.indexOf("--network");
const activeNetwork =
  process.env.HARDHAT_NETWORK ||
  (networkArgIndex !== -1 && networkArgIndex < cliArgs.length - 1
    ? cliArgs[networkArgIndex + 1]
    : undefined);

const networks = {
  hardhat: {
    chainId: 31337,
  },
  localhost: {
    url: "http://127.0.0.1:8545",
  },
};

if (activeNetwork === "sepolia") {
  networks.sepolia = getPublicNetworkConfig("sepolia");
} else {
  // Lazy or placeholder fallback if not actively targeted
  networks.sepolia = {
    url: process.env.RPC_URL || "https://sepolia.example.com",
    accounts: [],
  };
}

/** @type import('hardhat/config').HardhatUserConfig */
module.exports = {
  solidity: {
    version: "0.8.28",
    settings: {
      optimizer: {
        enabled: true,
        runs: 200,
      },
    },
  },
  networks,
  gasReporter: {
    enabled: process.env.REPORT_GAS === "true",
    currency: "USD",
  },
  getPublicNetworkConfig,
};
