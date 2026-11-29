import { describe, expect, it, vi } from "vitest";
import { id, ZeroHash } from "ethers";
import { detectRoles, rolesToTabs, roleName, ROLES } from "../../src/lib/roles.js";
import { OWNER } from "../helpers/fixtures.js";

describe("A1 role detection", () => {
  it("role ids match the contract constants (keccak256 of the name; admin = bytes32(0))", () => {
    expect(ROLES.find((r) => r.key === "admin").id).toBe(ZeroHash);
    for (const name of ["OWNER_ROLE", "CUSTODIAN_ROLE", "CENTER_ROLE", "AUDITOR_ROLE"]) {
      expect(ROLES.find((r) => r.name === name).id).toBe(id(name));
    }
  });

  it("calls hasRole once per role and maps the answers", async () => {
    const held = new Set([id("OWNER_ROLE"), id("AUDITOR_ROLE")]);
    const contract = { hasRole: vi.fn(async (role, acct) => acct === OWNER && held.has(role)) };
    const roles = await detectRoles(contract, OWNER);
    expect(contract.hasRole).toHaveBeenCalledTimes(5);
    expect(roles).toEqual({ admin: false, owner: true, custodian: false, center: false, auditor: true });
  });

  it("one tab per held role, in a fixed order; none for no roles", () => {
    expect(rolesToTabs({ auditor: true, admin: true }).map((t) => t.key)).toEqual(["admin", "auditor"]);
    expect(rolesToTabs({})).toEqual([]);
    expect(rolesToTabs(null)).toEqual([]);
  });

  it("names a role id and passes unknown ids through", () => {
    expect(roleName(id("CENTER_ROLE"))).toBe("CENTER_ROLE");
    expect(roleName(ZeroHash)).toBe("DEFAULT_ADMIN_ROLE");
    expect(roleName("0xabc")).toBe("0xabc");
  });
});
