import { useNavigate } from "react-router-dom";
import { motion } from "motion/react";
import {
  ShieldAlert, Boxes, RefreshCw, ArrowRight, Sparkles,
  TrendingDown, TrendingUp, Minus, ShieldCheck,
} from "lucide-react";
import { Card } from "../components/Card";
import { Button } from "../components/Button";
import { StatTile } from "../components/StatTile";
import { ComplianceMeter } from "../components/Meter";
import { SeverityBars } from "../components/SeverityBars";
import { TrendChart } from "../components/TrendChart";
import { SeverityBadge, ModeBadge } from "../components/Badges";
import { ProviderMark } from "../components/icons/CloudIcons";
import { ErrorPanel, LoadingPanel, Skeleton } from "../components/States";
import { useAskClara, SUGGESTED_PROMPTS } from "../components/AskClara";
import { useSession } from "../lib/session";
import { api } from "../lib/api";
import type { Severity } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { timeAgo } from "../lib/format";
import { fadeUp, staggerContainer, EASE_OUT } from "../lib/motion";

export default function CommandCenter() {
  const navigate = useNavigate();
  const { connections, startScan, user } = useSession();
  const { open: askClara } = useAskClara();
  const { data, error, loading, reload } = useAsync(() => api.dashboard());

  async function handleRescan() {
    void startScan();
    navigate("/scanning");
  }

  const header = (
    <div className="flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="font-display text-xl font-semibold tracking-tight text-ink">
          {greeting()}, {user?.full_name.split(" ")[0] ?? "there"}
        </h1>
        <p className="mt-0.5 text-sm text-ink-secondary">
          {data?.last_scan_at ? `Last scanned ${timeAgo(data.last_scan_at)}` : "Not scanned yet"}
          {" · "}
          {connections.length} account{connections.length === 1 ? "" : "s"} connected
        </p>
      </div>
      <Button
        variant="secondary"
        className="group"
        icon={<RefreshCw size={14} className="transition-transform duration-500 group-hover:rotate-180" />}
        onClick={handleRescan}
      >
        Re-scan
      </Button>
    </div>
  );

  if (loading) {
    return (
      <div className="flex flex-col gap-5 px-8 py-6">
        {header}
        <Card className="flex items-center gap-8">
          <div className="flex-1">
            <Skeleton className="h-3 w-28" />
            <Skeleton className="mt-4 h-7 w-3/5" />
            <Skeleton className="mt-3 h-3 w-4/5" />
          </div>
          <Skeleton className="h-[124px] w-[124px] rounded-full" />
        </Card>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Card key={i}>
              <Skeleton className="h-3 w-24" />
              <Skeleton className="mt-4 h-7 w-12" />
            </Card>
          ))}
        </div>
        <LoadingPanel rows={5} label="Loading findings" />
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="flex flex-col gap-5 px-8 py-6">
        {header}
        <ErrorPanel error={error!} onRetry={reload} />
      </div>
    );
  }

  const critical = data.severity_counts.critical ?? 0;
  const clean = data.open_findings === 0;
  const trend = data.trend.map((point) => ({
    day: point.date.slice(5),
    critical: point.open_findings,
    high: Math.round(point.score / 5),
  }));

  return (
    <div className="flex flex-col gap-5 px-8 py-6">
      {header}

      {/* The answer to the question the analyst walked in with */}
      <motion.div initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.5, ease: EASE_OUT }}>
        <Card className="flex flex-col gap-6 sm:flex-row sm:items-center sm:gap-8">
          <div className="min-w-0 flex-1">
            {clean ? (
              <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-good">
                <ShieldCheck size={14} />
                All clear
              </div>
            ) : (
              <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-critical">
                <span className="relative flex h-2 w-2">
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-critical opacity-60" />
                  <span className="relative inline-flex h-2 w-2 rounded-full bg-critical" />
                </span>
                Needs attention
              </div>
            )}

            <h2 className="mt-2.5 font-display text-[1.6rem] font-semibold leading-tight tracking-tight text-ink">
              {clean
                ? "Nothing needs your decision right now"
                : critical > 0
                  ? `${critical} critical ${critical === 1 ? "issue needs" : "issues need"} your decision`
                  : `${data.open_findings} open ${data.open_findings === 1 ? "finding" : "findings"} to review`}
            </h2>
            <p className="mt-2 max-w-lg text-sm leading-relaxed text-ink-secondary">
              {clean
                ? `CLARA is watching ${data.resources_monitored} resources across ${connections.length} accounts and found nothing it can detect.`
                : `${data.open_findings} findings are open across ${connections.length} accounts, covering ${data.resources_monitored} resources.`}
            </p>

            <div className="mt-5 flex flex-wrap gap-2">
              <Button
                variant="primary"
                className="group"
                iconTrailing={<ArrowRight size={14} className="transition-transform duration-200 group-hover:translate-x-0.5" />}
                onClick={() => navigate("/investigate")}
              >
                {clean ? "Browse findings" : "Review findings"}
              </Button>
              <Button variant="secondary" icon={<Sparkles size={14} />} onClick={() => askClara(SUGGESTED_PROMPTS[0])}>
                Ask CLARA why
              </Button>
            </div>
          </div>

          <div className="flex shrink-0 flex-col items-center gap-2">
            <ComplianceMeter value={data.posture_score} />
            <Delta value={data.posture_delta} />
          </div>
        </Card>
      </motion.div>

      {/* Stat row */}
      <motion.div
        variants={staggerContainer(0.06)}
        initial="hidden"
        animate="show"
        className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4"
      >
        <StatTile label="Open findings" value={data.open_findings} icon={ShieldAlert} tone="default" delay={0} />
        <StatTile label="Critical" value={critical} icon={ShieldAlert} tone={critical ? "critical" : "good"} delay={0.05} />
        <StatTile label="Resources monitored" value={data.resources_monitored} icon={Boxes} tone="good" delay={0.1} />
        <StatTile label="Posture score" value={data.posture_score} suffix="/100" icon={ShieldCheck} tone={data.posture_score >= 70 ? "good" : "warning"} delay={0.15} />
      </motion.div>

      {/* Findings + context */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.75fr)_minmax(0,1fr)]">
        <Card className="flex flex-col p-0">
          <div className="flex items-center justify-between border-b border-hairline px-5 py-4">
            <div>
              <h3 className="font-display text-sm font-semibold text-ink">Needs attention now</h3>
              <p className="mt-0.5 text-xs text-ink-muted">Ordered by severity, then recency</p>
            </div>
            <button
              onClick={() => navigate("/investigate")}
              className="flex items-center gap-1 text-xs font-medium text-brand-600 transition-colors hover:text-brand-700"
            >
              All {data.open_findings}
              <ArrowRight size={12} />
            </button>
          </div>

          {data.top_findings.length === 0 ? (
            <div className="flex flex-col items-center gap-2 px-5 py-14 text-center">
              <ShieldCheck size={20} className="text-good" />
              <span className="text-sm text-ink-secondary">Nothing open. Re-scan to check again.</span>
            </div>
          ) : (
            <motion.ul variants={staggerContainer(0.06, 0.1)} initial="hidden" animate="show" className="flex flex-col">
              {data.top_findings.map((f) => (
                <motion.li key={f.id} variants={fadeUp}>
                  <button
                    onClick={() => navigate(`/investigate?finding=${f.id}`)}
                    className="group flex w-full items-start gap-3.5 border-b border-hairline px-5 py-3.5 text-left transition-colors last:border-0 hover:bg-page/70"
                  >
                    <span className="mt-1.5 shrink-0">
                      <ProviderMark provider={f.provider} size={17} />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-medium text-ink">{f.title}</span>
                      <span className="mt-0.5 block truncate font-mono text-[11px] text-ink-muted">{f.resource_id}</span>
                    </span>
                    <span className="flex shrink-0 items-center gap-2">
                      <span className="hidden text-[11px] text-ink-muted sm:inline">{timeAgo(f.created_at)}</span>
                      <SeverityBadge severity={f.severity} />
                      <ArrowRight size={14} className="text-ink-muted opacity-0 transition-all duration-200 group-hover:translate-x-0.5 group-hover:opacity-100" />
                    </span>
                  </button>
                </motion.li>
              ))}
            </motion.ul>
          )}
        </Card>

        <div className="flex flex-col gap-4">
          <Card>
            <h3 className="font-display text-sm font-semibold text-ink">By severity</h3>
            <div className="mt-4">
              <SeverityBars counts={data.severity_counts as Record<Severity, number>} />
            </div>
          </Card>

          <Card>
            <h3 className="font-display text-sm font-semibold text-ink">Coverage</h3>
            <ul className="mt-3.5 flex flex-col gap-3">
              {connections.map((c) => (
                <li key={c.id} className="flex items-center gap-2.5">
                  <ProviderMark provider={c.provider} size={18} />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[13px] font-medium text-ink">{c.display_name}</span>
                    <span className="block text-[11px] text-ink-muted">
                      {c.resource_count} resources · {data.provider_counts[c.provider] ?? 0} open
                    </span>
                  </span>
                  <ModeBadge mode={c.mode} />
                </li>
              ))}
            </ul>
            <Button
              variant="ghost"
              size="sm"
              className="mt-4 w-full border border-dashed border-hairline hover:border-baseline"
              onClick={() => navigate("/settings/connections")}
            >
              Connect another account
            </Button>
          </Card>
        </div>
      </div>

      {/* Trend */}
      {trend.length > 1 && (
        <Card>
          <div className="flex items-baseline justify-between">
            <div>
              <h3 className="font-display text-sm font-semibold text-ink">Open findings over time</h3>
              <p className="mt-0.5 text-xs text-ink-muted">One point per scan</p>
            </div>
          </div>
          <div className="mt-4">
            <TrendChart data={trend} />
          </div>
        </Card>
      )}
    </div>
  );
}

function Delta({ value }: { value: number }) {
  if (value === 0) {
    return (
      <div className="flex items-center gap-1 text-xs font-medium text-ink-muted">
        <Minus size={13} />
        No change
      </div>
    );
  }
  const better = value > 0;
  return (
    <div className={`flex items-center gap-1 text-xs font-medium ${better ? "text-good" : "text-critical"}`}>
      {better ? <TrendingUp size={13} /> : <TrendingDown size={13} />}
      {Math.abs(value)} since last scan
    </div>
  );
}

function greeting() {
  const h = new Date().getHours();
  if (h < 12) return "Good morning";
  if (h < 18) return "Good afternoon";
  return "Good evening";
}
