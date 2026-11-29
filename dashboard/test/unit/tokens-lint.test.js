import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const SRC = path.join(process.cwd(), "src");
const COLOR_LITERAL = /#[0-9a-fA-F]{3,8}\b|\brgba?\s*\(|\bhsla?\s*\(|\b(?:red|blue|green|orange|black|white|gray|grey|yellow|purple)\b(?=\s*[;"'}])/;

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    return e.isDirectory() ? walk(p) : [p];
  });
}

/** Lines with a color literal, ignoring comments. */
export function colorLiterals(text) {
  return text
    .split(/\r?\n/)
    .map((line, i) => ({ line: line.replace(/\/\*.*?\*\/|\/\/.*$/g, ""), n: i + 1 }))
    .filter(({ line }) => COLOR_LITERAL.test(line));
}

describe("A7 design-token lint: no hard-coded colors outside tokens.css", () => {
  const files = walk(SRC).filter((f) => /\.(jsx?|css)$/.test(f) && !f.endsWith(path.join("styles", "tokens.css")));

  it("scans the component, view and style sources", () => {
    expect(files.some((f) => f.endsWith("StatusBadge.jsx"))).toBe(true);
    expect(files.some((f) => f.endsWith("app.css"))).toBe(true);
  });

  it("finds no color literal in any of them", () => {
    const hits = files.flatMap((f) => colorLiterals(fs.readFileSync(f, "utf8")).map((h) => `${path.relative(SRC, f)}:${h.n}`));
    expect(hits, hits.join(", ")).toEqual([]);
  });

  it("negative control: a planted hard-coded color is detected", () => {
    expect(colorLiterals('<span style={{ color: "#ff0000" }}>x</span>')).toHaveLength(1);
    expect(colorLiterals(".x { background: rgb(1, 2, 3); }")).toHaveLength(1);
  });

  it("app.css uses only var(--color-*) for color properties", () => {
    const css = fs.readFileSync(path.join(SRC, "styles", "app.css"), "utf8");
    const decls = [...css.matchAll(/(?:^|[;{\s])(color|background|background-color|border(?:-[a-z]+)?|outline)\s*:\s*([^;]+);/g)];
    const bad = decls.filter(([, , value]) => /#|rgb|hsl/.test(value));
    expect(bad.map((m) => m[0].trim())).toEqual([]);
  });
});
