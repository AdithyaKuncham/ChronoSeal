/** Status is never conveyed by color alone: every badge has an icon and a text label. */
const ICONS = { success: "✓", error: "✕", warning: "!", info: "i", neutral: "•" };

export function StatusBadge({ tone = "neutral", label }) {
  const icon = ICONS[tone] || ICONS.neutral;
  return (
    <span className={`badge tone-${tone}`} data-tone={tone}>
      <span className="badge-icon" aria-hidden="true">{icon}</span>
      <span>{label}</span>
    </span>
  );
}

export function Notice({ tone = "info", title, children }) {
  const icon = ICONS[tone] || ICONS.info;
  return (
    <div className={`notice tone-${tone}`} role={tone === "error" ? "alert" : "note"}>
      <div className={`notice-title tone-${tone}`}>
        <span className="badge-icon" aria-hidden="true">{icon}</span>
        <span>{title}</span>
      </div>
      {children ? <div className="notice-body">{children}</div> : null}
    </div>
  );
}

/** Untrusted chain string rendered as inert text (React escapes it). */
export function ChainText({ value, className = "mono" }) {
  return <code className={className}>{value === null || value === undefined ? "" : String(value)}</code>;
}

/** Only https URLs become links, always with rel="noopener noreferrer". Everything else is text. */
export function SafeLink({ href }) {
  let ok = false;
  try {
    ok = new URL(String(href)).protocol === "https:";
  } catch {
    ok = false;
  }
  if (!ok) return <ChainText value={href} />;
  return (
    <a className="link mono" href={String(href)} target="_blank" rel="noopener noreferrer">
      {String(href)}
    </a>
  );
}
