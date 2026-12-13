import { motion } from "motion/react";
import { ScrollText } from "lucide-react";
import { Topbar } from "../components/Topbar";
import { Card } from "../components/Card";
import { EmptyPanel, ErrorPanel, LoadingPanel } from "../components/States";
import { api } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { timeAgo } from "../lib/format";
import { fadeIn } from "../lib/motion";

/** Colour carries the outcome, so a failure is visible without reading. */
const OUTCOME_STYLES: Record<string, string> = {
  success: "bg-good/10 text-good",
  simulated: "bg-brand-100/60 text-brand-700",
  failure: "bg-critical/10 text-critical",
};

export default function AuditTrail() {
  const { data, error, loading, reload } = useAsync(() => api.audit());
  const entries = data?.entries ?? [];

  return (
    <>
      <Topbar
        title="Audit trail"
        subtitle="Every action taken in CLARA, with the person who took it. Append-only — nothing here can be edited or removed."
      />

      <div className="flex flex-col gap-4 px-8 py-6">
        {loading && <LoadingPanel rows={7} label="Loading the audit trail" />}
        {error && <ErrorPanel error={error} onRetry={reload} />}

        {!loading && !error && entries.length === 0 && (
          <EmptyPanel
            icon={<ScrollText size={20} />}
            title="Nothing recorded yet"
            description="Sign-ins, scans, and every approved remediation will appear here as they happen."
          />
        )}

        {!loading && !error && entries.length > 0 && (
          <Card className="overflow-hidden p-0">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[760px] text-sm">
                <thead>
                  <tr className="border-b border-hairline bg-page text-left text-xs font-medium uppercase tracking-wide text-ink-muted">
                    <th className="px-5 py-3">When</th>
                    <th className="px-5 py-3">Who</th>
                    <th className="px-5 py-3">Action</th>
                    <th className="px-5 py-3">Target</th>
                    <th className="px-5 py-3">Outcome</th>
                    <th className="px-5 py-3">Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {entries.map((e, i) => (
                    <motion.tr
                      key={e.id}
                      variants={fadeIn}
                      initial="hidden"
                      animate="show"
                      transition={{ delay: Math.min(i * 0.02, 0.3) }}
                      className="border-b border-hairline last:border-0 hover:bg-page/60"
                    >
                      <td className="whitespace-nowrap px-5 py-3 text-xs text-ink-muted">{timeAgo(e.created_at)}</td>
                      <td className="px-5 py-3 text-[13px] text-ink">{e.actor}</td>
                      <td className="px-5 py-3 font-mono text-xs text-ink-secondary">{e.action}</td>
                      <td className="max-w-[200px] truncate px-5 py-3 text-[13px] text-ink-secondary">
                        {e.target ?? "—"}
                      </td>
                      <td className="px-5 py-3">
                        <span
                          className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-[11px] font-medium capitalize ${
                            OUTCOME_STYLES[e.outcome] ?? "bg-ink/5 text-ink-secondary"
                          }`}
                        >
                          {e.outcome}
                        </span>
                      </td>
                      <td className="max-w-[280px] truncate px-5 py-3 text-xs text-ink-muted">{e.detail ?? "—"}</td>
                    </motion.tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </div>
    </>
  );
}
