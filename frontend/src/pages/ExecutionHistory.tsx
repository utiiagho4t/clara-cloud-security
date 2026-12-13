import { useState } from "react";
import { motion } from "motion/react";
import { History, RotateCcw, ShieldCheck } from "lucide-react";
import { Topbar } from "../components/Topbar";
import { Card } from "../components/Card";
import { Button } from "../components/Button";
import { EmptyPanel, ErrorPanel, LoadingPanel } from "../components/States";
import { api, ApiError } from "../lib/api";
import type { Execution } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { timeAgo } from "../lib/format";

/*
  Every change CLARA has made to a real account, and the button that undoes it.

  This screen only ever lists live executions. Sandbox-mode approvals are absent by
  design: they mutate a seeded estate, so presenting them here alongside real
  changes would blur the one distinction that matters when someone asks "what
  did this tool actually do to my infrastructure?".

  Rollback is a two-step confirm rather than a browser dialog — undoing a fix
  re-opens a real exposure, and that deserves a deliberate second click.
*/

export default function ExecutionHistory() {
  const { data, error, loading, reload } = useAsync(() => api.executions());
  const [confirming, setConfirming] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [failure, setFailure] = useState<string | null>(null);

  const executions = data?.executions ?? [];

  async function rollback(id: string) {
    setBusy(id);
    setFailure(null);
    try {
      await api.rollback(id);
      setConfirming(null);
      await reload();
    } catch (e) {
      setFailure(e instanceof ApiError ? e.message : "The change could not be undone.");
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <Topbar
        title="Execution history"
        subtitle="Changes CLARA made to live cloud accounts. Each one stored the configuration it replaced, so each one can be put back."
      />

      <div className="flex flex-col gap-4 px-8 py-6">
        {loading && <LoadingPanel rows={4} label="Loading executions" />}
        {error && <ErrorPanel error={error} onRetry={reload} />}

        {failure && (
          <div className="rounded-lg border border-critical/30 bg-critical/5 px-4 py-3 text-sm text-critical">
            {failure}
          </div>
        )}

        {!loading && !error && executions.length === 0 && (
          <EmptyPanel
            icon={<History size={20} />}
            title="No live changes yet"
            description="Approving a fix on a live connection records it here with the settings it replaced. Approvals against a sandbox account aren't listed — nothing real changed."
          />
        )}

        {!loading &&
          !error &&
          executions.map((x, i) => (
            <ExecutionRow
              key={x.id}
              execution={x}
              delay={Math.min(i * 0.04, 0.24)}
              confirming={confirming === x.id}
              busy={busy === x.id}
              onAskConfirm={() => {
                setFailure(null);
                setConfirming(x.id);
              }}
              onCancel={() => setConfirming(null)}
              onConfirm={() => rollback(x.id)}
            />
          ))}
      </div>
    </>
  );
}

function ExecutionRow({
  execution,
  delay,
  confirming,
  busy,
  onAskConfirm,
  onCancel,
  onConfirm,
}: {
  execution: Execution;
  delay: number;
  confirming: boolean;
  busy: boolean;
  onAskConfirm: () => void;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const undone = execution.rolled_back_at !== null;

  return (
    <Card delay={delay} className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h2 className="font-display text-[15px] font-semibold text-ink">{execution.title}</h2>
            <span
              className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                undone ? "bg-ink-muted/10 text-ink-muted" : "bg-good/10 text-good"
              }`}
            >
              {undone ? "rolled back" : "applied"}
            </span>
          </div>
          <p className="mt-1 text-[13px] text-ink-secondary">
            {execution.provider.toUpperCase()} account{" "}
            <span className="font-mono text-xs">{execution.account_ref}</span> · applied by{" "}
            {execution.applied_by} {timeAgo(execution.applied_at)}
            {undone && (
              <>
                {" "}
                · undone by {execution.rolled_back_by} {timeAgo(execution.rolled_back_at!)}
              </>
            )}
          </p>
        </div>

        {!undone &&
          (confirming ? (
            <div className="flex items-center gap-2">
              <span className="text-[13px] text-ink-secondary">Re-open this exposure?</span>
              <Button variant="danger" size="sm" loading={busy} onClick={onConfirm}>
                Yes, roll back
              </Button>
              <Button variant="ghost" size="sm" disabled={busy} onClick={onCancel}>
                Keep it
              </Button>
            </div>
          ) : (
            <Button variant="secondary" size="sm" icon={<RotateCcw size={14} />} onClick={onAskConfirm}>
              Roll back
            </Button>
          ))}
      </div>

      <div className="rounded-lg surface-1 px-4 py-3">
        <p className="mb-2 flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wide text-ink-muted">
          <ShieldCheck size={13} />
          Calls made
        </p>
        <ul className="flex flex-col gap-1.5">
          {execution.steps.map((s, i) => (
            <motion.li
              key={i}
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              transition={{ delay: 0.08 + i * 0.05 }}
              className="text-[13px] text-ink-secondary"
            >
              {s.service && s.operation ? (
                <>
                  <code className="font-mono text-xs text-ink">
                    {s.service}.{s.operation}
                  </code>
                  <span className="ml-2">{s.describes}</span>
                </>
              ) : (
                <span>{s.describes}</span>
              )}
            </motion.li>
          ))}
          {execution.steps.length === 0 && (
            <li className="text-[13px] text-ink-muted">No call detail was recorded for this change.</li>
          )}
        </ul>
      </div>
    </Card>
  );
}
