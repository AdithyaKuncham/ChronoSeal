/**
 * CSV export (RFC 4180 quoting) with spreadsheet formula-injection guarding:
 * cells starting with = + - @ (or tab / carriage return) are prefixed with a single quote.
 */
export function csvCell(value) {
  let s = value === null || value === undefined ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  if (/[",\r\n]/.test(s) || /^\s|\s$/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
  return s;
}

export function toCsv(rows, columns) {
  const header = columns.map((c) => csvCell(c.label)).join(",");
  const lines = rows.map((r) => columns.map((c) => csvCell(typeof c.get === "function" ? c.get(r) : r[c.key])).join(","));
  return [header, ...lines].join("\r\n") + "\r\n";
}

export const TIMELINE_COLUMNS = [
  { label: "block", key: "blockNumber" },
  { label: "logIndex", key: "logIndex" },
  { label: "event", key: "kind" },
  { label: "paperId", key: "paperId" },
  { label: "actor", key: "actor" },
  { label: "subject", key: "subject" },
  { label: "summary", key: "summary" },
  { label: "txHash", key: "txHash" },
];

export function timelineToCsv(entries) {
  return toCsv(entries, TIMELINE_COLUMNS);
}
