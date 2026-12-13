import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { AnimatePresence, motion } from "motion/react";
import { ChevronDown, Search, ShieldCheck, Sparkles, Check, Target } from "lucide-react";
import { Topbar } from "../components/Topbar";
import { Button } from "../components/Button";
import { SeverityBadge, ModeBadge } from "../components/Badges";
import { ProviderMark } from "../components/icons/CloudIcons";
import { EmptyPanel, ErrorPanel, LoadingPanel } from "../components/States";
import { useAskClara } from "../components/AskClara";
import { api } from "../lib/api";
import type { FindingDetail, Severity } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { timeAgo } from "../lib/format";
import { EASE_OUT, fadeUp, staggerContainer } from "../lib/motion";

const FILTERS: (Severity | "all")[] = ["all", "critical", "high", "medium", "low"];

export default function Investigate() {
  const [params, setParams] = useSearchParams();
  const [severity, setSeverity] = useState<Severity | "all">("all");
  const [query, setQuery] = useState("");
  const [debounced, setDebounced] = useState("");
  const [expanded, setExpanded] = useState<string | null>(params.get("finding"));
  const { open: askClara } = useAskClara();

  // Typing shouldn't fire a request per keystroke.
  useEffect(() => {
    const t = setTimeout(() => setDebounced(query.trim()), 250);
    return () => clearTimeout(t);
  }, [query]);

  const { data, error, loading, reload } = useAsync(
    () => api.findings({ severity: severity === "all" ? undefined : severity, q: debounced || undefined }),
    [severity, debounced],
  );

  const findings = data?.findings ?? [];

  function toggle(id: string) {
    const next = expanded === id ? null : id;
    setExpanded(next);
    setParams(next ? { finding: next } : {}, { replace: true });
  }

  return (
    <>
      <Topbar
        title="Findings"
        subtitle="Everything the agents flagged, most severe first. Open one to see the evidence behind it."
      />

      <div className="flex flex-col gap-4 px-8 py-6">
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1.5">
            {FILTERS.map((f) => (
              <button
                key={f}
                onClick={() => setSeverity(f)}
                className={`rounded-full border px-3 py-1.5 text-xs font-medium capitalize transition-colors ${
                  severity === f
                    ? "border-ink bg-ink text-page"
                    : "border-hairline bg-surface-raised text-ink-secondary hover:bg-page"
                }`}
              >
                {f}
              </button>
            ))}
          </div>

          <div className="ml-auto flex min-w-[220px] flex-1 items-center gap-2 rounded-lg surface-2 px-3 py-2 text-sm sm:max-w-xs sm:flex-none">
            <Search size={14} className="shrink-0 text-ink-muted" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search findings…"
              className="w-full bg-transparent text-ink outline-none placeholder:text-ink-muted"
            />
          </div>
        </div>

        {loading && <LoadingPanel rows={6} label="Loading findings" />}
        {error && <ErrorPanel error={error} onRetry={reload} />}

        {!loading && !error && findings.length === 0 && (
          <EmptyPanel
            icon={<ShieldCheck size={20} />}
            title={debounced || severity !== "all" ? "Nothing matches that filter" : "Nothing is open"}
            description={
              debounced || severity !== "all"
                ? "Try widening the severity filter or clearing your search."
                : "Every finding CLARA can detect has been resolved. Re-scan from the Command Center to check again."
            }
          />
        )}

        {!loading && !error && findings.length > 0 && (
          <motion.div variants={staggerContainer(0.05)} initial="hidden" animate="show" className="flex flex-col gap-2.5">
            {findings.map((f) => {
              const isOpen = expanded === f.id;
              return (
                <motion.div key={f.id} variants={fadeUp}>
                  <div className="overflow-hidden rounded-xl surface-2">
                    <button
                      onClick={() => toggle(f.id)}
                      aria-expanded={isOpen}
                      className="flex w-full items-start gap-3.5 px-5 py-4 text-left transition-colors hover:bg-page/60"
                    >
                      <span className="mt-0.5 shrink-0">
                        <ProviderMark provider={f.provider} size={18} />
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center gap-2">
                          <span className="text-sm font-medium text-ink">{f.title}</span>
                          {f.status === "acknowledged" && (
                            <span className="inline-flex items-center gap-1 rounded-full bg-brand-100/60 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-brand-700">
                              <Check size={9} strokeWidth={3} />
                              Acknowledged
                            </span>
                          )}
                        </span>
                        <span className="mt-1 block truncate font-mono text-[11px] text-ink-muted">
                          {f.resource_id} · {f.resource_type.replace(/_/g, " ")}
                        </span>
                      </span>
                      <span className="flex shrink-0 items-center gap-2.5">
                        <span className="hidden text-[11px] text-ink-muted md:inline">{timeAgo(f.created_at)}</span>
                        <ModeBadge mode={f.mode} />
                        <SeverityBadge severity={f.severity} />
                        <ChevronDown size={15} className={`text-ink-muted transition-transform duration-300 ${isOpen ? "rotate-180" : ""}`} />
                      </span>
                    </button>

                    <AnimatePresence initial={false}>
                      {isOpen && (
                        <motion.div
                          initial={{ height: 0, opacity: 0 }}
                          animate={{ height: "auto", opacity: 1 }}
                          exit={{ height: 0, opacity: 0 }}
                          transition={{ duration: 0.3, ease: EASE_OUT }}
                          className="overflow-hidden"
                        >
                          <Detail
                            findingId={f.id}
                            acknowledged={f.status === "acknowledged"}
                            onAsk={() => askClara(`Explain "${f.title}" and what happens if I fix it.`)}
                            onChanged={reload}
                          />
                        </motion.div>
                      )}
                    </AnimatePresence>
                  </div>
                </motion.div>
              );
            })}
          </motion.div>
        )}
      </div>
    </>
  );
}

/** Evidence and blast radius come from a second request, so the list stays fast
 *  and the detail is only fetched for the one finding actually opened. */
function Detail({
  findingId,
  acknowledged,
  onAsk,
  onChanged,
}: {
  findingId: string;
  acknowledged: boolean;
  onAsk: () => void;
  onChanged: () => void;
}) {
  const { data, error, loading, reload } = useAsync<FindingDetail>(() => api.finding(findingId), [findingId]);
  const [busy, setBusy] = useState(false);

  async function acknowledge() {
    setBusy(true);
    try {
      await api.setFindingStatus(findingId, acknowledged ? "open" : "acknowledged");
      onChanged();
    } finally {
      setBusy(false);
    }
  }

  if (loading) {
    return (
      <div className="border-t border-hairline px-5 py-4">
        <LoadingPanel rows={2} label="Loading evidence" />
      </div>
    );
  }
  if (error || !data) {
    return (
      <div className="border-t border-hairline px-5 py-4">
        <ErrorPanel error={error!} onRetry={reload} />
      </div>
    );
  }

  const { finding, evidence, blast_radius } = data;

  return (
    <div className="border-t border-hairline px-5 py-4">
      <p className="text-sm leading-relaxed text-ink-secondary">{finding.description}</p>

      {evidence.length > 0 && (
        <dl className="mt-3.5 grid grid-cols-1 gap-2 sm:grid-cols-2">
          {evidence.map((e) => (
            <div key={e.label} className="rounded-lg surface-1 px-3 py-2">
              <dt className="text-[10px] font-semibold uppercase tracking-wider text-ink-muted">{e.label}</dt>
              <dd className="mt-0.5 break-words font-mono text-xs text-ink">{e.value}</dd>
            </div>
          ))}
        </dl>
      )}

      <div className="mt-3 flex items-start gap-2.5 rounded-lg surface-1 px-3.5 py-3">
        <Target size={14} className="mt-0.5 shrink-0 text-ink-muted" />
        <div>
          <div className="text-[10px] font-semibold uppercase tracking-wider text-ink-muted">Blast radius</div>
          <p className="mt-0.5 text-xs leading-relaxed text-ink-secondary">
            {blast_radius.notes}{" "}
            <span className="text-ink-muted">
              ({blast_radius.affected_resources} resources, {blast_radius.affected_identities} identities)
            </span>
          </p>
        </div>
      </div>

      <div className="mt-3.5 rounded-lg bg-brand-100/40 px-4 py-3">
        <div className="text-[10px] font-semibold uppercase tracking-wider text-brand-700">Recommended fix</div>
        <p className="mt-1 text-sm leading-relaxed text-brand-700">{finding.recommendation}</p>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button variant="primary" size="sm" icon={<Check size={13} />} loading={busy} onClick={acknowledge}>
          {acknowledged ? "Un-acknowledge" : "Acknowledge"}
        </Button>
        <Button variant="secondary" size="sm" icon={<Sparkles size={13} />} onClick={onAsk}>
          Ask CLARA about this
        </Button>
        <span className="ml-auto text-[11px] text-ink-muted">
          {data.remediation_available ? "A fix is queued in Act" : "No automatic fix available"}
        </span>
      </div>
    </div>
  );
}
