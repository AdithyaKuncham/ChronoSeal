/**
 * Every foreground/background token pair actually used by the dashboard styles.
 * kind: "normal" text (AA 4.5:1), "large" text >= 18.66px bold or 24px (AA 3:1),
 * "ui" component boundary / focus indicator (WCAG 1.4.11, 3:1).
 * Keep in sync with src/styles/app.css; the contrast test evaluates exactly this list.
 */
export const USED_PAIRS = [
  { fg: "text", bg: "paper", kind: "normal", where: "body text on the page" },
  { fg: "text", bg: "surface", kind: "normal", where: "text in cards, tables, dialogs" },
  { fg: "text-muted", bg: "paper", kind: "normal", where: "secondary text on the page" },
  { fg: "text-muted", bg: "surface", kind: "normal", where: "secondary text in cards" },
  { fg: "surface", bg: "action", kind: "normal", where: "primary button label (weight 600)" },
  { fg: "surface", bg: "action-hover", kind: "normal", where: "primary button label, hover" },
  { fg: "surface", bg: "action-pressed", kind: "normal", where: "primary button label, pressed" },
  { fg: "action-hover", bg: "paper", kind: "normal", where: "orange text below 18px (links, tab labels)" },
  { fg: "action-hover", bg: "surface", kind: "normal", where: "orange text below 18px in cards" },
  { fg: "action", bg: "paper", kind: "ui", where: "focus ring and active tab underline on the page" },
  { fg: "action", bg: "surface", kind: "ui", where: "focus ring in cards" },
  { fg: "text-muted", bg: "surface", kind: "ui", where: "input and secondary-button borders" },
  { fg: "success", bg: "surface", kind: "normal", where: "success status label" },
  { fg: "success", bg: "paper", kind: "normal", where: "success status label on the page" },
  { fg: "warning", bg: "surface", kind: "normal", where: "warning status label" },
  { fg: "warning", bg: "paper", kind: "normal", where: "warning status label on the page" },
  { fg: "error", bg: "surface", kind: "normal", where: "error status label and error messages" },
  { fg: "error", bg: "paper", kind: "normal", where: "error status label on the page" },
  { fg: "info", bg: "surface", kind: "normal", where: "info status label" },
  { fg: "info", bg: "paper", kind: "normal", where: "info status label on the page" },
  { fg: "disabled-text", bg: "disabled-bg", kind: "normal", where: "disabled button label" },
];

export const THRESHOLDS = { normal: 4.5, large: 3, ui: 3 };
