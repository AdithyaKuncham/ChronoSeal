/** WCAG 2.x relative luminance and contrast ratio (https://www.w3.org/TR/WCAG22/#dfn-contrast-ratio). */
import { THRESHOLDS } from "./tokenPairs.js";

export function hexToRgb(hex) {
  const m = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(String(hex).trim());
  if (!m) throw new Error(`Not a hex color: ${hex}`);
  let h = m[1];
  if (h.length === 3) h = h.split("").map((c) => c + c).join("");
  return [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16));
}

function channel(c8) {
  const c = c8 / 255;
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
}

export function relativeLuminance(hex) {
  const [r, g, b] = hexToRgb(hex).map(channel);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function contrastRatio(hexA, hexB) {
  const a = relativeLuminance(hexA);
  const b = relativeLuminance(hexB);
  const [hi, lo] = a > b ? [a, b] : [b, a];
  return (hi + 0.05) / (lo + 0.05);
}

/** Parses `--color-name: #hex;` declarations from the tokens stylesheet. */
export function parseColorTokens(cssText) {
  const tokens = {};
  for (const m of cssText.matchAll(/--color-([a-z-]+)\s*:\s*(#[0-9a-fA-F]{3,6})\s*;/g)) {
    tokens[m[1]] = m[2].toLowerCase();
  }
  return tokens;
}

/** Evaluates each pair; returns rows with the ratio (2 decimals, rounded down so a pass is never overstated). */
export function evaluatePairs(tokens, pairs, thresholds = THRESHOLDS) {
  return pairs.map((p) => {
    const fgHex = tokens[p.fg];
    const bgHex = tokens[p.bg];
    if (!fgHex || !bgHex) throw new Error(`Unknown token in pair ${p.fg} on ${p.bg}`);
    const ratio = Math.floor(contrastRatio(fgHex, bgHex) * 100) / 100;
    const threshold = thresholds[p.kind];
    return { ...p, fgHex, bgHex, ratio, threshold, pass: ratio >= threshold };
  });
}
