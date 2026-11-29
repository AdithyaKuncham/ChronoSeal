import { describe, expect, it } from "vitest";
import { csvCell, toCsv, timelineToCsv } from "../../src/lib/csv.js";

describe("A5 CSV export", () => {
  it("quotes commas, quotes and newlines (RFC 4180)", () => {
    expect(csvCell("plain")).toBe("plain");
    expect(csvCell("a,b")).toBe('"a,b"');
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
    expect(csvCell("line1\nline2")).toBe('"line1\nline2"');
    expect(csvCell(" padded ")).toBe('" padded "');
    expect(csvCell(null)).toBe("");
    expect(csvCell(42)).toBe("42");
  });

  it.each(["=SUM(A1:A2)", "+cmd|' /C calc'!A0", "-2+3", "@HYPERLINK(\"https://x\")", "\tTAB", "\rCR"])(
    "guards formula injection for %j",
    (cell) => {
      const out = csvCell(cell);
      expect(out.replace(/^"/, "").startsWith("'")).toBe(true);
    }
  );

  it("guarded cells that also need quoting are both prefixed and quoted", () => {
    expect(csvCell("=1,2")).toBe("\"'=1,2\"");
  });

  it("builds a header and CRLF rows", () => {
    const csv = toCsv([{ a: 1, b: "x,y" }], [{ label: "a", key: "a" }, { label: "b", key: "b" }]);
    expect(csv).toBe('a,b\r\n1,"x,y"\r\n');
  });

  it("exports timeline entries with a malicious summary neutralised", () => {
    const csv = timelineToCsv([{ blockNumber: 1, logIndex: 0, kind: "CenterAuthorized", paperId: "0x01", actor: "0xa", subject: "0xb", summary: "=cmd()", txHash: "0xt" }]);
    expect(csv.split("\r\n")[1]).toContain("'=cmd()");
    expect(csv.split("\r\n")[0]).toBe("block,logIndex,event,paperId,actor,subject,summary,txHash");
  });
});
