import type { Severity } from "../lib/api";

/*
  The flame ramp, in order.

  Two tokens per step, not one: the dot is the saturated colour and the label is
  a readable variant of it. They differ — and they differ *between themes*, so
  neither can be a literal. A hardcoded #8a6200 for "medium" was legible on the
  old cream background and invisible on black.
*/
const SEVERITY_STYLES: Record<Severity, { bg: string; fg: string; dot: string; label: string }> = {
  critical: { bg: "bg-sev-critical/12", fg: "text-sev-critical-ink", dot: "bg-sev-critical", label: "Critical" },
  high: { bg: "bg-sev-high/12", fg: "text-sev-high-ink", dot: "bg-sev-high", label: "High" },
  medium: { bg: "bg-sev-medium/12", fg: "text-sev-medium-ink", dot: "bg-sev-medium", label: "Medium" },
  low: { bg: "bg-sev-low/12", fg: "text-sev-low-ink", dot: "bg-sev-low", label: "Low" },
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = SEVERITY_STYLES[severity];
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-medium ${s.bg} ${s.fg}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${s.dot}`} />
      {s.label}
    </span>
  );
}

export function ModeBadge({ mode }: { mode: "live" | "demo" }) {
  const isLive = mode === "live";
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold tracking-wide ${
        isLive ? "border-good/40 bg-good/10 text-good" : "border-hairline bg-ink/5 text-ink-secondary"
      }`}
    >
      {isLive ? "LIVE" : "SANDBOX"}
    </span>
  );
}

const STATUS_STYLES: Record<string, { bg: string; fg: string; label: string }> = {
  open: { bg: "bg-sev-critical/12", fg: "text-sev-critical-ink", label: "Open" },
  acknowledged: { bg: "bg-sev-medium/12", fg: "text-sev-medium-ink", label: "Acknowledged" },
  remediated: { bg: "bg-good/12", fg: "text-good", label: "Remediated" },
};

export function StatusPill({ status }: { status: string }) {
  const s = STATUS_STYLES[status] ?? { bg: "bg-ink/5", fg: "text-ink-secondary", label: status };
  return (
    <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ${s.bg} ${s.fg}`}>
      {s.label}
    </span>
  );
}
