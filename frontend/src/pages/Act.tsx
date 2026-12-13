import { useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { ShieldCheck, Play, Check, X, RotateCcw, AlertTriangle } from "lucide-react";
import { Topbar } from "../components/Topbar";
import { Card } from "../components/Card";
import { Button } from "../components/Button";
import { SeverityBadge, ModeBadge } from "../components/Badges";
import { ProviderMark } from "../components/icons/CloudIcons";
import { EmptyPanel, ErrorPanel, LoadingPanel } from "../components/States";
import { ApiError, api } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { EASE_OUT, fadeUp, staggerContainer } from "../lib/motion";

/*
  The Act surface. Two things are load-bearing here and neither is decoration:

  Every fix is simulated first, and nothing runs until the analyst presses
  Apply. The API enforces that too — this screen cannot skip it.

  Whether a fix can be undone is shown before the decision, not after. Enabling
  encryption on an existing store usually means a rebuild, and an analyst
  deserves to know that while they still have the choice.
*/

export default function Act() {
  const { data, error, loading, reload } = useAsync(() => api.remediationActions());
  const [outcome, setOutcome] = useState<Record<string, { text: string; tone: "info" | "good" | "bad" }>>({});
  const [busy, setBusy] = useState<string | null>(null);
  // Which kind of work is running, so the card can say why it is taking a
  // while: an applied fix is followed by a re-scan of every account (about
  // 20 seconds with live AWS and Azure connected).
  const [busyMode, setBusyMode] = useState<"simulate" | "apply" | "decline" | null>(null);

  const actions = data?.actions ?? [];

  async function run(id: string, dryRun: boolean) {
    if (busy) return; // one change at a time: a second fix mid-rescan races the first
    setBusy(id);
    setBusyMode(dryRun ? "simulate" : "apply");
    try {
      const result = await api.approve(id, dryRun);
      setOutcome((prev) => ({ ...prev, [id]: { text: result.result, tone: dryRun ? "info" : "good" } }));
      if (!dryRun) await reload();
    } catch (err) {
      setOutcome((prev) => ({
        ...prev,
        [id]: {
          text: err instanceof ApiError ? err.message : "That didn't run.",
          tone: "bad",
        },
      }));
    } finally {
      setBusy(null);
      setBusyMode(null);
    }
  }

  async function dismiss(id: string) {
    if (busy) return;
    setBusy(id);
    setBusyMode("decline");
    try {
      await api.reject(id);
      setOutcome((prev) => ({ ...prev, [id]: { text: "Declined. It stays open in Findings.", tone: "info" } }));
    } finally {
      setBusy(null);
      setBusyMode(null);
    }
  }

  return (
    <>
      <Topbar
        title="Remediation queue"
        subtitle="Fixes CLARA proposes for open findings. Simulate one to see exactly what it would do; nothing runs until you apply it."
      />

      <div className="flex flex-col gap-4 px-8 py-6">
        {loading && <LoadingPanel rows={5} label="Loading proposed fixes" />}
        {error && <ErrorPanel error={error} onRetry={reload} />}

        {!loading && !error && actions.length === 0 && (
          <EmptyPanel
            icon={<ShieldCheck size={20} />}
            title="Nothing to fix"
            description="No open finding has a remediation plan attached. Re-scan from the Command Center to check again."
          />
        )}

        {!loading && !error && actions.length > 0 && (
          <motion.div variants={staggerContainer(0.05)} initial="hidden" animate="show" className="flex flex-col gap-3">
            {actions.map((a) => {
              const result = outcome[a.id];
              return (
                <motion.div key={a.id} variants={fadeUp}>
                  <Card className="flex flex-col gap-4">
                    <div className="flex items-start gap-3.5">
                      <span className="mt-0.5 shrink-0">
                        <ProviderMark provider={a.provider} size={18} />
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="text-sm font-medium text-ink">{a.title}</div>
                        <div className="mt-1.5 flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={a.risk} />
                          <ModeBadge mode={a.mode} />
                          <span
                            className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[11px] font-medium ${
                              a.reversible ? "bg-good/10 text-good" : "bg-sev-medium/12 text-sev-medium-ink"
                            }`}
                          >
                            <RotateCcw size={10} />
                            {a.reversible ? "Reversible" : "Not easily reversible"}
                          </span>
                        </div>
                      </div>
                    </div>

                    <ol className="flex flex-col gap-1.5 rounded-lg surface-1 px-4 py-3">
                      {a.plan.map((step, i) => (
                        <li key={step} className="flex gap-2.5 text-xs leading-relaxed text-ink-secondary">
                          <span className="shrink-0 font-mono text-[10px] text-ink-muted">{i + 1}</span>
                          {step}
                        </li>
                      ))}
                    </ol>

                    <AnimatePresence>
                      {result && (
                        <motion.div
                          initial={{ opacity: 0, height: 0 }}
                          animate={{ opacity: 1, height: "auto" }}
                          exit={{ opacity: 0, height: 0 }}
                          transition={{ duration: 0.28, ease: EASE_OUT }}
                          role="status"
                          className={`overflow-hidden rounded-lg px-4 py-3 text-xs leading-relaxed ${
                            result.tone === "good"
                              ? "bg-good/10 text-good"
                              : result.tone === "bad"
                                ? "bg-critical/5 text-critical"
                                : "bg-brand-100/40 text-brand-700"
                          }`}
                        >
                          <span className="flex items-start gap-2">
                            {result.tone === "bad" && <AlertTriangle size={13} className="mt-0.5 shrink-0" />}
                            {result.text}
                          </span>
                        </motion.div>
                      )}
                    </AnimatePresence>

                    <div className="flex flex-wrap items-center gap-2">
                      <Button
                        variant="secondary"
                        size="sm"
                        icon={<Play size={13} />}
                        disabled={busy !== null}
                        loading={busy === a.id && busyMode === "simulate"}
                        onClick={() => void run(a.id, true)}
                      >
                        Simulate
                      </Button>
                      <Button
                        variant="primary"
                        size="sm"
                        icon={<Check size={13} />}
                        disabled={busy !== null && busy !== a.id}
                        loading={busy === a.id && busyMode === "apply"}
                        onClick={() => void run(a.id, false)}
                      >
                        Apply
                      </Button>
                      <Button
                        variant="ghost"
                        size="sm"
                        icon={<X size={13} />}
                        disabled={busy !== null}
                        onClick={() => void dismiss(a.id)}
                        className="ml-auto"
                      >
                        Decline
                      </Button>
                    </div>
                    {busy === a.id && busyMode === "apply" && (
                      <p className="text-xs text-ink-muted" role="status">
                        Applying the fix, then re-scanning every connected account to confirm it. This takes about
                        20 seconds with live accounts connected.
                      </p>
                    )}
                  </Card>
                </motion.div>
              );
            })}
          </motion.div>
        )}
      </div>
    </>
  );
}
