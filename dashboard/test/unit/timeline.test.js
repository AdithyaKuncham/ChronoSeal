import { describe, expect, it } from "vitest";
import { id } from "ethers";
import { filterTimeline, reduceEvents } from "../../src/lib/timeline.js";
import { bytes32, OWNER, CUST_A, CENTER_A, OTHER } from "../helpers/fixtures.js";

const P1 = bytes32("p1");
const P2 = bytes32("p2");
const ev = (eventName, args, blockNumber, index, tx = `0xtx${blockNumber}${index}`) => ({ eventName, args, blockNumber, index, transactionHash: tx });

const raw = [
  ev("ShareDeliveryRecorded", { paperId: P1, custodian: CUST_A, center: CENTER_A, success: true, timestamp: 1700n }, 9, 0),
  ev("CenterAuthorized", { paperId: P1, center: CENTER_A, publicKey: "PEM", endpoint: "https://c.example.org" }, 5, 1),
  ev("PaperRegistered", { paperId: P1, owner: OWNER, cid: "Qm1", fileHash: P2, releaseTime: 1600n, threshold: 2, custodians: [CUST_A] }, 5, 0),
  ev("RoleGranted", { role: id("CENTER_ROLE"), account: CENTER_A, sender: OTHER }, 3, 0),
  ev("CenterRevoked", { paperId: P1, center: CENTER_A }, 7, 0),
];

describe("A4 event-to-timeline reducer", () => {
  const entries = reduceEvents(raw);

  it("orders by block then log index", () => {
    expect(entries.map((e) => `${e.blockNumber}:${e.logIndex}`)).toEqual(["3:0", "5:0", "5:1", "7:0", "9:0"]);
  });

  it("de-duplicates overlapping pages (same tx hash and log index)", () => {
    expect(reduceEvents([...raw, ...raw])).toHaveLength(5);
  });

  it("fills the paper owner as actor for center events and names roles", () => {
    const auth = entries.find((e) => e.kind === "CenterAuthorized");
    expect(auth.actor).toBe(OWNER);
    expect(auth.subject).toBe(CENTER_A);
    expect(entries.find((e) => e.kind === "RoleGranted").summary).toBe("Role granted: CENTER_ROLE");
  });

  it("labels delivery records as custodian self-reports", () => {
    const d = entries.find((e) => e.kind === "ShareDeliveryRecorded");
    expect(d.actor).toBe(CUST_A);
    expect(d.details).toEqual({ success: true, timestamp: 1700 });
    expect(d.summary).toMatch(/self-report/);
  });

  it("filters by paperId and by actor or subject, case-insensitively", () => {
    expect(filterTimeline(entries, { paperId: P1.toUpperCase() })).toHaveLength(4);
    expect(filterTimeline(entries, { actor: CENTER_A.toLowerCase() }).map((e) => e.kind)).toEqual([
      "RoleGranted",
      "CenterAuthorized",
      "CenterRevoked",
      "ShareDeliveryRecorded",
    ]);
    expect(filterTimeline(entries, { paperId: P2 })).toHaveLength(0);
    expect(filterTimeline(entries, {})).toHaveLength(5);
  });
});
