import { id, ZeroHash } from "ethers";

/**
 * Role table. Ids match contracts/ChronoSeal.sol: DEFAULT_ADMIN_ROLE is bytes32(0) (OpenZeppelin),
 * the others are keccak256 of their names.
 */
export const ROLES = [
  { key: "admin", label: "Admin", name: "DEFAULT_ADMIN_ROLE", id: ZeroHash },
  { key: "owner", label: "Owner", name: "OWNER_ROLE", id: id("OWNER_ROLE") },
  { key: "custodian", label: "Custodian", name: "CUSTODIAN_ROLE", id: id("CUSTODIAN_ROLE") },
  { key: "center", label: "Exam center", name: "CENTER_ROLE", id: id("CENTER_ROLE") },
  { key: "auditor", label: "Auditor", name: "AUDITOR_ROLE", id: id("AUDITOR_ROLE") },
];

export const ROLE_BY_NAME = Object.fromEntries(ROLES.map((r) => [r.name, r]));

/** Calls hasRole for every role. Returns { admin, owner, custodian, center, auditor } booleans. */
export async function detectRoles(contract, account) {
  const entries = await Promise.all(
    ROLES.map(async (r) => [r.key, Boolean(await contract.hasRole(r.id, account))])
  );
  return Object.fromEntries(entries);
}

/** Ordered view tabs for the roles an account holds (one tab per role). */
export function rolesToTabs(roles) {
  return ROLES.filter((r) => roles && roles[r.key]).map((r) => ({ key: r.key, label: r.label }));
}

export function roleName(roleId) {
  const r = ROLES.find((x) => x.id.toLowerCase() === String(roleId).toLowerCase());
  return r ? r.name : roleId;
}
