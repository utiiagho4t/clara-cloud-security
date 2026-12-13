import { motion } from "motion/react";
import { FileBarChart, TrendingDown, TrendingUp, Minus } from "lucide-react";
import { Topbar } from "../components/Topbar";
import { Card } from "../components/Card";
import { CountUp } from "../components/CountUp";
import { ProviderMark } from "../components/icons/CloudIcons";
import { EmptyPanel, ErrorPanel, LoadingPanel } from "../components/States";
import { api } from "../lib/api";
import type { Provider } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { DUR, EASE_OUT, staggerContainer, fadeUp } from "../lib/motion";

/*
  The period report — "what changed while I was looking after this".

  A different question from the Command Center's "what is wrong right now", and
  it needs history rather than a snapshot. Which produces the one state worth
  designing carefully: after a single scan there is no period, because a period
  needs two points. The screen says so rather than drawing a flat line and
  calling it a trend.
*/

export default function Reports() {
  const { data, error, loading, reload } = useAsync(() => api.reports());

  return (
    <>
      <Topbar
        title="Reports"
        subtitle="What changed over the period — scans run, findings opened and closed, and where posture ended up."
      />

      <div className="flex flex-col gap-4 px-8 py-6">
        {loading && <LoadingPanel rows={4} label="Building the report" />}
        {error && <ErrorPanel error={error} onRetry={reload} />}

        {!loading && !error && data && data.scans_run === 0 && (
          <EmptyPanel
            icon={<FileBarChart size={20} />}
            title="Nothing to report yet"
            description="A report covers the period between scans. Run one from the Command Center and this fills in."
          />
        )}

        {!loading && !error && data && data.scans_run > 0 && <Report data={data} />}
      </div>
    </>
  );
}

function Report({ data }: { data: NonNullable<Awaited<ReturnType<typeof api.reports>>> }) {
  const delta = data.posture_end - data.posture_start;
  const singleScan = data.scans_run < 2;

  return (
    <motion.div variants={staggerContainer(0.07)} initial="hidden" animate="show" className="flex flex-col gap-4">
      {/* Posture movement — the headline of any period report */}
      <motion.div variants={fadeUp}>
        <Card className="flex flex-col gap-6 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-muted">
              Posture over the period
            </div>
            <div className="mt-3 flex items-baseline gap-4">
              <span className="font-display text-[2.6rem] font-semibold leading-none tabular-nums text-ink">
                <CountUp value={data.posture_end} />
              </span>
              <span className="text-sm text-ink-muted">/100</span>
              {!singleScan && <DeltaBadge delta={delta} />}
            </div>
            <p className="mt-3 max-w-md text-sm leading-relaxed text-ink-secondary">
              {singleScan
                ? "One scan so far. A report shows movement between scans, so this becomes a period once you have run a second one."
                : delta === 0
                  ? `Unchanged since the first scan of the period, which started at ${data.posture_start}.`
                  : delta > 0
                    ? `Up ${delta} from ${data.posture_start} at the start of the period.`
                    : `Down ${Math.abs(delta)} from ${data.posture_start} at the start of the period.`}
            </p>
          </div>

          <div className="flex shrink-0 gap-8">
            <Figure label="Scans run" value={data.scans_run} />
            <Figure label="Opened" value={data.findings_opened} tone="critical" />
            <Figure label="Remediated" value={data.findings_remediated} tone="good" />
          </div>
        </Card>
      </motion.div>

      {/* Per-provider split */}
      <motion.div variants={fadeUp}>
        <Card className="p-0">
          <div className="px-5 py-4">
            <h2 className="font-display text-[15px] font-semibold text-ink">By cloud</h2>
            <p className="mt-0.5 text-[13px] text-ink-secondary">
              Where the findings in this period came from.
            </p>
          </div>
          <div className="flex flex-col">
            {(Object.entries(data.by_provider) as [Provider, { opened: number; remediated: number }][]).map(
              ([provider, counts], i) => (
                <ProviderRow key={provider} provider={provider} counts={counts} index={i} />
              ),
            )}
            {Object.keys(data.by_provider).length === 0 && (
              <div className="px-5 pb-5 text-[13px] text-ink-muted">
                No findings were recorded in this period.
              </div>
            )}
          </div>
        </Card>
      </motion.div>

      <motion.p variants={fadeUp} className="px-1 text-[12.5px] leading-relaxed text-ink-muted">
        Period {data.period.from} to {data.period.to} · generated {new Date(data.generated_at).toLocaleString()}.
        Every figure here is counted from findings that exist; nothing on this page is estimated.
      </motion.p>
    </motion.div>
  );
}

function Figure({
  label,
  value,
  tone = "default",
}: {
  label: string;
  value: number;
  tone?: "default" | "good" | "critical";
}) {
  const color =
    tone === "good" ? "text-good" : tone === "critical" && value > 0 ? "text-sev-critical-ink" : "text-ink";
  return (
    <div className="flex flex-col gap-1">
      <span className="text-[11px] font-medium uppercase tracking-wider text-ink-muted">{label}</span>
      <span className={`font-display text-2xl font-semibold tabular-nums ${color}`}>
        <CountUp value={value} />
      </span>
    </div>
  );
}

function DeltaBadge({ delta }: { delta: number }) {
  // Up is good here — posture rising means fewer or less severe findings.
  const Icon = delta > 0 ? TrendingUp : delta < 0 ? TrendingDown : Minus;
  const tone = delta > 0 ? "text-good" : delta < 0 ? "text-sev-critical-ink" : "text-ink-muted";
  return (
    <motion.span
      initial={{ opacity: 0, x: -6 }}
      animate={{ opacity: 1, x: 0 }}
      transition={{ duration: DUR.base, ease: EASE_OUT, delay: 0.35 }}
      className={`flex items-center gap-1.5 text-sm font-medium ${tone}`}
    >
      <Icon size={15} />
      {delta > 0 ? "+" : ""}
      {delta}
    </motion.span>
  );
}

function ProviderRow({
  provider,
  counts,
  index,
}: {
  provider: Provider;
  counts: { opened: number; remediated: number };
  index: number;
}) {
  const total = counts.opened + counts.remediated;
  const closedShare = total ? (counts.remediated / total) * 100 : 0;

  return (
    <div className="flex items-center gap-4 border-t border-hairline px-5 py-4">
      <span className="shrink-0"><ProviderMark provider={provider} size={18} /></span>

      <div className="min-w-0 flex-1">
        <div className="text-sm font-medium text-ink">{provider.toUpperCase()}</div>
        <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-grid">
          {/* The share closed, not the raw count — a bar comparing two clouds
              with different estate sizes would be comparing nothing. */}
          <motion.div
            className="h-full rounded-full bg-good"
            initial={{ width: 0 }}
            animate={{ width: `${closedShare}%` }}
            transition={{ duration: DUR.slow, ease: EASE_OUT, delay: 0.15 + index * 0.08 }}
          />
        </div>
      </div>

      <div className="flex shrink-0 gap-6 text-right">
        <div>
          <div className="font-display text-sm font-semibold tabular-nums text-ink">{counts.opened}</div>
          <div className="text-[11px] text-ink-muted">open</div>
        </div>
        <div>
          <div className="font-display text-sm font-semibold tabular-nums text-good">{counts.remediated}</div>
          <div className="text-[11px] text-ink-muted">closed</div>
        </div>
      </div>
    </div>
  );
}
