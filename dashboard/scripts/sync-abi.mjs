// Copies the ChronoSeal ABI from the root Hardhat artifact into the dashboard.
// Run after `npx hardhat compile` in the repository root: npm run sync-abi
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const artifact = path.join(here, "..", "..", "artifacts", "contracts", "ChronoSeal.sol", "ChronoSeal.json");
const out = path.join(here, "..", "src", "abi", "ChronoSeal.abi.json");

if (!fs.existsSync(artifact)) {
  console.error(`Artifact not found: ${artifact}. Run "npx hardhat compile" in the repository root first.`);
  process.exit(1);
}
const { abi } = JSON.parse(fs.readFileSync(artifact, "utf8"));
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, JSON.stringify(abi, null, 2) + "\n", "utf8");
console.log(`Wrote ${abi.length} ABI entries to ${out}`);
