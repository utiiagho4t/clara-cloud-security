import { motion } from "motion/react";
import type { Severity } from "../lib/api";

const ORDER: { key: Severity; label: string; color: string }[] = [
  { key: "critical", label: "Critical", color: "var(--color-critical)" },
  { key: "high", label: "High", color: "var(--color-serious)" },
  { key: "medium", label: "Medium", color: "var(--color-warning)" },
  { key: "low", label: "Low", color: "var(--color-good)" },
];

export function SeverityBars({ counts }: { counts: Record<Severity, number> }) {
  const max = Math.max(...Object.values(counts), 1);

  return (
    <div className="flex flex-col gap-3.5">
      {ORDER.map((row, i) => {
        const value = counts[row.key];
        const pct = (value / max) * 100;
        return (
          <div key={row.key} className="flex items-center gap-3">
            <span className="w-16 shrink-0 text-xs font-medium text-ink-secondary">{row.label}</span>
            <div className="h-2 flex-1 overflow-hidden rounded-full bg-page">
              <motion.div
                className="h-full rounded-full"
                style={{ backgroundColor: row.color }}
                initial={{ width: 0 }}
                animate={{ width: `${pct}%` }}
                transition={{ duration: 0.7, delay: 0.1 + i * 0.08, ease: [0.16, 1, 0.3, 1] }}
              />
            </div>
            <span className="w-6 shrink-0 text-right font-display tabular text-sm font-semibold text-ink">{value}</span>
          </div>
        );
      })}
    </div>
  );
}
