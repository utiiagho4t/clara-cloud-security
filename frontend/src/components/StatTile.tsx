import type { LucideIcon } from "lucide-react";
import { Card } from "./Card";
import { CountUp } from "./CountUp";

export function StatTile({
  label,
  value,
  suffix = "",
  icon: Icon,
  tone = "default",
  delay = 0,
}: {
  label: string;
  value: number;
  suffix?: string;
  icon: LucideIcon;
  tone?: "default" | "critical" | "good" | "warning";
  delay?: number;
}) {
  const toneStyles: Record<string, { icon: string; iconBg: string }> = {
    default: { icon: "text-brand-600", iconBg: "bg-brand-100" },
    critical: { icon: "text-critical", iconBg: "bg-critical/10" },
    good: { icon: "text-good", iconBg: "bg-good/10" },
    warning: { icon: "text-sev-medium-ink", iconBg: "bg-sev-medium/12" },
  };
  const t = toneStyles[tone];

  return (
    <Card hover delay={delay}>
      <div className="flex items-start justify-between">
        <span className="text-sm font-medium text-ink-secondary">{label}</span>
        <div className={`flex h-8 w-8 items-center justify-center rounded-lg ${t.iconBg}`}>
          <Icon size={15} className={t.icon} strokeWidth={2} />
        </div>
      </div>
      <CountUp value={value} suffix={suffix} className="mt-3 block font-display text-3xl font-semibold text-ink" />
    </Card>
  );
}
