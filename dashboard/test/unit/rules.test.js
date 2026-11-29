import { describe, expect, it } from "vitest";
import { evaluateCenterManagement, releaseStatus, formatDuration, CLOSE_TO_T_MARGIN_SECONDS } from "../../src/lib/rules.js";
import { makePaper, OWNER, OTHER } from "../helpers/fixtures.js";

const T = 2_000_000_000;
const paper = makePaper({ releaseTime: T });

describe("A2 authorize/revoke enable rules (chain time only)", () => {
  it("well before T, paper owner: enabled, no warning", () => {
    const r = evaluateCenterManagement({ paper, account: OWNER, chainTimestamp: T - 3600 });
    expect(r.enabled).toBe(true);
    expect(r.warning).toBeNull();
  });

  it("at T - 1, paper owner: enabled, with a close-to-T warning (next block may be >= T)", () => {
    const r = evaluateCenterManagement({ paper, account: OWNER, chainTimestamp: T - 1 });
    expect(r.enabled).toBe(true);
    expect(r.warning).toMatch(/may land at or after T/);
  });

  it("at exactly T: disabled with an explanation", () => {
    const r = evaluateCenterManagement({ paper, account: OWNER, chainTimestamp: T });
    expect(r.enabled).toBe(false);
    expect(r.reason).toMatch(/Release time T has been reached/);
  });

  it("after T: disabled", () => {
    const r = evaluateCenterManagement({ paper, account: OWNER, chainTimestamp: T + 500 });
    expect(r.enabled).toBe(false);
  });

  it("wrong owner, before T: disabled and names the real owner", () => {
    const r = evaluateCenterManagement({ paper, account: OTHER, chainTimestamp: T - 3600 });
    expect(r.enabled).toBe(false);
    expect(r.reason).toContain(OWNER);
  });

  it("owner check is case-insensitive", () => {
    expect(evaluateCenterManagement({ paper, account: OWNER.toLowerCase(), chainTimestamp: T - 3600 }).enabled).toBe(true);
  });

  it("no wallet, no paper, or unknown chain time: disabled", () => {
    expect(evaluateCenterManagement({ paper, account: null, chainTimestamp: T - 10 }).enabled).toBe(false);
    expect(evaluateCenterManagement({ paper: null, account: OWNER, chainTimestamp: T - 10 }).enabled).toBe(false);
    expect(evaluateCenterManagement({ paper, account: OWNER, chainTimestamp: null }).enabled).toBe(false);
  });

  it("uses the chain timestamp, not the browser clock: an old T with chain time just before it stays enabled", () => {
    // The browser clock (Date.now) is far past this T; only the chain timestamp may decide.
    const oldPaper = makePaper({ releaseTime: 1000 });
    const r = evaluateCenterManagement({ paper: oldPaper, account: OWNER, chainTimestamp: 999 - CLOSE_TO_T_MARGIN_SECONDS - 1 });
    expect(r.enabled).toBe(true);
  });
});

describe("A2b release status and durations", () => {
  it("reached from chain time; unknown without it", () => {
    expect(releaseStatus(100, 99)).toEqual({ reached: false, secondsLeft: 1 });
    expect(releaseStatus(100, 100)).toEqual({ reached: true, secondsLeft: 0 });
    expect(releaseStatus(100, null)).toEqual({ reached: null, secondsLeft: null });
  });
  it("formats durations", () => {
    expect(formatDuration(0)).toBe("00:00:00");
    expect(formatDuration(3661)).toBe("01:01:01");
    expect(formatDuration(90061)).toBe("1d 01:01:01");
    expect(formatDuration(null)).toBe("unknown");
  });
});
