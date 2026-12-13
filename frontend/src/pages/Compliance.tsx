import { motion } from "motion/react";
import { Check, X, Info } from "lucide-react";
import { Topbar } from "../components/Topbar";
import { Card } from "../components/Card";
import { ErrorPanel, LoadingPanel } from "../components/States";
import { api } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { EASE_OUT, fadeUp, staggerContainer } from "../lib/motion";

export default function Compliance() {
  const { data, error, loading, reload } = useAsync(() => api.compliance());

  return (
    <>
      <Topbar
        title="Compliance"
        subtitle="How the connected accounts score against the controls CLARA can test automatically."
      />

      <div className="flex flex-col gap-4 px-8 py-6">
        {loading && <LoadingPanel rows={5} label="Loading compliance results" />}
        {error && <ErrorPanel error={error} onRetry={reload} />}

        {!loading && !error && data && (
          <>
            {/* Said up front rather than in a footnote: a score over a subset of
                controls is easy to misread as a score over the whole framework. */}
            <div className="flex items-start gap-2.5 rounded-xl border border-hairline bg-brand-100/30 px-4 py-3">
              <Info size={15} className="mt-0.5 shrink-0 text-brand-600" />
              <p className="text-xs leading-relaxed text-brand-700">{data.coverage_note}</p>
            </div>

            <motion.div variants={staggerContainer(0.08)} initial="hidden" animate="show" className="flex flex-col gap-4">
              {data.frameworks.map((framework) => (
                <motion.div key={framework.key} variants={fadeUp}>
                  <Card className="p-0">
                    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-hairline px-5 py-4">
                      <div>
                        <h3 className="font-display text-sm font-semibold text-ink">{framework.name}</h3>
                        <p className="mt-0.5 text-xs text-ink-muted">
                          {framework.passed} of {framework.passed + framework.failed} controls fully clean
                        </p>
                      </div>
                      <div className="flex items-center gap-3">
                        <div className="h-1.5 w-28 overflow-hidden rounded-full bg-hairline">
                          <motion.div
                            className="h-full rounded-full"
                            style={{ backgroundColor: barColor(framework.score) }}
                            initial={{ width: 0 }}
                            animate={{ width: `${framework.score}%` }}
                            transition={{ duration: 0.7, ease: EASE_OUT }}
                          />
                        </div>
                        <span className="font-display text-lg font-semibold tabular-nums text-ink">
                          {framework.score}%
                        </span>
                      </div>
                    </div>

                    <ul className="flex flex-col">
                      {framework.checks.map((check) => (
                        <li
                          key={check.id}
                          className="flex items-center gap-3 border-b border-hairline px-5 py-3 last:border-0"
                        >
                          <span
                            className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-full ${
                              check.passed ? "bg-good text-page" : "bg-critical/10 text-critical"
                            }`}
                          >
                            {check.passed ? <Check size={11} strokeWidth={3} /> : <X size={11} strokeWidth={3} />}
                          </span>
                          <span className="min-w-0 flex-1">
                            <span className="block text-[13px] text-ink">{check.name}</span>
                            <span className="mt-0.5 block font-mono text-[10.5px] text-ink-muted">{check.id}</span>
                          </span>
                          {/* Coverage, not just pass/fail: "3 of 5" tells the analyst
                              how far from clean this control actually is. */}
                          <span className="shrink-0 text-xs tabular-nums text-ink-secondary">
                            {check.passed_assets}/{check.total_assets}
                            <span className="ml-1 text-ink-muted">
                              {check.total_assets === 1 ? "asset" : "assets"}
                            </span>
                          </span>
                        </li>
                      ))}
                    </ul>
                  </Card>
                </motion.div>
              ))}
            </motion.div>
          </>
        )}
      </div>
    </>
  );
}

function barColor(score: number) {
  if (score >= 80) return "var(--color-good)";
  if (score >= 50) return "var(--color-warning)";
  return "var(--color-critical)";
}
