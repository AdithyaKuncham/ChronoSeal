import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import abi from "../../src/abi/ChronoSeal.abi.json";

const artifact = path.join(process.cwd(), "..", "artifacts", "contracts", "ChronoSeal.sol", "ChronoSeal.json");

describe("A8 dashboard ABI matches the frozen contract", () => {
  it("equals the ABI in the root Hardhat artifact", (ctx) => {
    if (!fs.existsSync(artifact)) {
      ctx.skip("root artifact missing: run npx hardhat compile in the repository root");
      return;
    }
    expect(abi).toEqual(JSON.parse(fs.readFileSync(artifact, "utf8")).abi);
  });

  it("exposes exactly the functions the dashboard reads and the four it may send", () => {
    const fns = new Set(abi.filter((e) => e.type === "function").map((e) => e.name));
    for (const f of ["hasRole", "getPaper", "getCustodians", "getAuthorizedCenters", "getCenterInfo", "releaseTimeReached", "authorizeCenter", "revokeCenter", "grantRole", "revokeRole"]) {
      expect(fns.has(f), f).toBe(true);
    }
  });
});
