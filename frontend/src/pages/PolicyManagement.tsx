import { useMemo, useState } from "react";
import { motion } from "motion/react";
import { Topbar } from "../components/Topbar";
import { Card } from "../components/Card";
import { ErrorPanel, LoadingPanel } from "../components/States";
import { api } from "../lib/api";
import type { Severity } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { fadeIn } from "../lib/motion";

const RISK_ORDER: Severity[] = ["critical", "high", "medium", "low"];
const RISK_STYLES: Record<Severity, string> = {
  critical: "bg-sev-critical/12 text-sev-critical-ink",
  high: "bg-sev-high/12 text-sev-high-ink",
  medium: "bg-sev-medium/12 text-sev-medium-ink",
  low: "bg-sev-low/12 text-sev-low-ink",
};

export default function PolicyManagement() {
  const [filter, setFilter] = useState<Severity | "all">("all");
  const { data, error, loading, reload } = useAsync(() => api.policyMappings());

  const mappings = useMemo(() => data?.mappings ?? [], [data]);
  const rows = useMemo(
    () => (filter === "all" ? mappings : mappings.filter((m) => m.risk_level === filter)),
    [filter, mappings],
  );

  return (
    <>
      <Topbar
        title="Policy comparison"
        subtitle="The curated AWS ↔ Azure ↔ GCP mapping CLARA compares permissions through. It is deliberately small and hand-checked rather than an attempt to generalise all of IAM."
      />

      <div className="flex flex-col gap-4 px-8 py-6">
        {loading && <LoadingPanel rows={6} label="Loading mappings" />}
        {error && <ErrorPanel error={error} onRetry={reload} />}

        {!loading && !error && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <FilterChip active={filter === "all"} onClick={() => setFilter("all")}>
                All ({mappings.length})
              </FilterChip>
              {RISK_ORDER.map((r) => (
                <FilterChip key={r} active={filter === r} onClick={() => setFilter(r)}>
                  {r[0].toUpperCase() + r.slice(1)} ({mappings.filter((m) => m.risk_level === r).length})
                </FilterChip>
              ))}
            </div>

            <Card className="overflow-hidden p-0">
              <div className="overflow-x-auto">
                <table className="w-full min-w-[860px] text-sm">
                  <thead>
                    <tr className="border-b border-hairline bg-page text-left text-xs font-medium uppercase tracking-wide text-ink-muted">
                      <th className="px-5 py-3">AWS action</th>
                      <th className="px-5 py-3">Azure equivalent</th>
                      <th className="px-5 py-3">GCP equivalent</th>
                      <th className="px-5 py-3">Capability</th>
                      <th className="px-5 py-3">Risk</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((m, i) => (
                      <motion.tr
                        key={m.aws_action}
                        variants={fadeIn}
                        initial="hidden"
                        animate="show"
                        transition={{ delay: Math.min(i * 0.02, 0.3) }}
                        className="border-b border-hairline last:border-0 hover:bg-page/60"
                      >
                        <td className="px-5 py-3 font-mono text-xs text-ink">{m.aws_action}</td>
                        <td className="px-5 py-3 font-mono text-xs text-ink-secondary">{m.azure_action}</td>
                        <td className="px-5 py-3 font-mono text-xs text-ink-secondary">{m.gcp_action}</td>
                        <td className="px-5 py-3 capitalize text-ink-secondary">{m.category.replace(/_/g, " ")}</td>
                        <td className="px-5 py-3">
                          <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium capitalize ${RISK_STYLES[m.risk_level]}`}>
                            {m.risk_level}
                          </span>
                        </td>
                      </motion.tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </>
        )}
      </div>
    </>
  );
}

function FilterChip({ active, onClick, children }: { active: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      onClick={onClick}
      className={`rounded-full border px-3 py-1.5 text-xs font-medium transition-colors ${
        active
          ? "border-ink bg-ink text-page"
          : "border-hairline bg-surface-raised text-ink-secondary hover:bg-page"
      }`}
    >
      {children}
    </button>
  );
}
