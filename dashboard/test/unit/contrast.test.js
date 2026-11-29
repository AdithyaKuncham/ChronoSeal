import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { contrastRatio, evaluatePairs, parseColorTokens } from "../../src/lib/contrast.js";
import { USED_PAIRS, THRESHOLDS } from "../../src/lib/tokenPairs.js";

const tokensCss = fs.readFileSync(path.join(process.cwd(), "src", "styles", "tokens.css"), "utf8");
const tokens = parseColorTokens(tokensCss);

describe("A6 WCAG contrast of every token pair actually used", () => {
  const rows = evaluatePairs(tokens, USED_PAIRS);

  it("the formula reproduces the WCAG reference values", () => {
    expect(contrastRatio("#000000", "#ffffff")).toBeCloseTo(21, 5);
    expect(contrastRatio("#ffffff", "#ffffff")).toBeCloseTo(1, 5);
  });

  it("the two user-chosen tokens are unchanged", () => {
    expect(tokens.paper).toBe("#faf9f6");
    expect(tokens.action).toBe("#c8501a");
  });

  it("every used pair meets WCAG AA (4.5:1 normal text, 3:1 large text and UI components)", () => {
    const report = {
      generatedBy: "dashboard/test/unit/contrast.test.js",
      thresholds: THRESHOLDS,
      tokens,
      pairs: rows.map(({ fg, bg, kind, where, fgHex, bgHex, ratio, threshold, pass }) => ({ fg, bg, kind, where, fgHex, bgHex, ratio, threshold, pass })),
      failing: rows.filter((r) => !r.pass).length,
    };
    const dir = path.join(process.cwd(), "test-results");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "contrast.json"), JSON.stringify(report, null, 2), "utf8");
    const failing = rows.filter((r) => !r.pass).map((r) => `${r.fg} on ${r.bg} (${r.kind}) = ${r.ratio} < ${r.threshold}`);
    expect(failing, failing.join("; ")).toEqual([]);
  });

  it("negative control: a pair known to fail is reported as failing", () => {
    const [bad] = evaluatePairs({ ...tokens, x: "#e4dfd6", y: "#faf9f6" }, [{ fg: "x", bg: "y", kind: "normal", where: "control" }]);
    expect(bad.pass).toBe(false);
    expect(bad.ratio).toBeLessThan(THRESHOLDS.normal);
  });

  it("rejects an unknown token instead of silently passing", () => {
    expect(() => evaluatePairs(tokens, [{ fg: "missing", bg: "paper", kind: "normal" }])).toThrow(/Unknown token/);
  });
});
