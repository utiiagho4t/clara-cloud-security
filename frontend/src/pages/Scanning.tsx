import { useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { motion, AnimatePresence } from "motion/react";
import { Check, ArrowRight } from "lucide-react";
import { OnboardingShell } from "./OnboardingShell";
import { Button } from "../components/Button";
import { useSession } from "../lib/session";
import { EASE_OUT } from "../lib/motion";

export default function Scanning() {
  const navigate = useNavigate();
  const { scan, connections } = useSession();

  // Nothing to watch — the analyst got here directly.
  useEffect(() => {
    if (!scan) navigate("/connect", { replace: true });
  }, [scan, navigate]);

  // The journey continues on its own; the button is for anyone who reads faster.
  useEffect(() => {
    if (scan?.status !== "complete") return;  // a failed scan waits for the analyst
    const t = setTimeout(() => navigate("/", { replace: true }), 2200);
    return () => clearTimeout(t);
  }, [scan?.status, navigate]);

  if (!scan) return null;

  const complete = scan.status === "complete";
  const failed = scan.status === "error";
  const pct = Math.round(scan.progress * 100);

  return (
    <OnboardingShell current={complete ? "review" : "scan"}>
      <div className="mx-auto max-w-xl">
        <AnimatePresence mode="wait">
          <motion.div
            key={complete ? "done" : "running"}
            initial={{ opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -8 }}
            transition={{ duration: 0.35, ease: EASE_OUT }}
          >
            <h1 className="font-display text-[1.75rem] font-semibold leading-tight tracking-tight text-ink">
              {failed ? "The scan didn't finish" : complete ? "Scan complete" : "Scanning your accounts"}
            </h1>
            <p className="mt-2.5 text-sm leading-relaxed text-ink-secondary">
              {failed
                ? scan.current_step
                : complete
                  ? `CLARA analysed ${connections.reduce((n, c) => n + c.resource_count, 0)} resources across ${connections.length} account${connections.length === 1 ? "" : "s"} and found ${scan.findings_count} ${scan.findings_count === 1 ? "issue" : "issues"} worth your attention.`
                  : "The agents are working through your resources. This usually takes a few seconds."}
            </p>
            {complete && scan.errors && scan.errors.length > 0 && (
              <div role="alert" className="mt-4 rounded-lg border border-sev-medium/30 bg-sev-medium/10 px-4 py-3 text-sm text-sev-medium-ink">
                Some accounts couldn't be reached, so their resources aren't included:
                <ul className="mt-1.5 list-disc pl-5">
                  {scan.errors.map((e) => <li key={e}>{e}</li>)}
                </ul>
              </div>
            )}
          </motion.div>
        </AnimatePresence>

        {/* Progress */}
        <div className="mt-9">
          <div className="flex items-baseline justify-between">
            <span className="text-xs font-medium text-ink-secondary">{scan.current_step}</span>
            <span className="font-display text-sm font-semibold tabular-nums text-ink">{pct}%</span>
          </div>
          <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-grid">
            <motion.div
              className="relative h-full overflow-hidden rounded-full"
              style={{ backgroundColor: complete ? "var(--color-good)" : "var(--color-brand-500)" }}
              initial={{ width: 0 }}
              animate={{ width: `${pct}%` }}
              transition={{ duration: 0.6, ease: EASE_OUT }}
            >
              {/* A light pass along the filled portion while work is in flight.
                  It stops the moment the scan completes — a bar that keeps
                  shimmering after it is done reads as still running. */}
              {!complete && (
                <span
                  aria-hidden
                  className="animate-sheen absolute inset-y-0 w-1/3"
                  style={{
                    background:
                      "linear-gradient(90deg, transparent, rgba(255,255,255,0.45), transparent)",
                  }}
                />
              )}
            </motion.div>
          </div>
        </div>

        {/* Steps */}
        <ul className="mt-7 flex flex-col">
          {scan.steps.map((step) => (
            <li
              key={step.key}
              className="flex items-center gap-3 border-b border-hairline py-3.5 last:border-0"
            >
              <StepMark status={step.status} />
              <span
                className={`flex-1 text-sm transition-colors ${
                  step.status === "pending"
                    ? "text-ink-muted"
                    : step.status === "running"
                      ? "font-medium text-ink"
                      : "text-ink-secondary"
                }`}
              >
                {step.label}
              </span>
              {step.status === "complete" && (
                <motion.span
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  className="text-xs font-medium text-good"
                >
                  Done
                </motion.span>
              )}
            </li>
          ))}
        </ul>

        {/* Live finding counter */}
        <div className="mt-7 flex items-center justify-between rounded-xl surface-2 px-5 py-4">
          <span className="text-sm text-ink-secondary">{complete ? "Findings" : "Counting findings…"}</span>
          {complete ? (
            <motion.span
              initial={{ scale: 1.25, color: "var(--color-brand-500)" }}
              animate={{ scale: 1, color: "var(--color-ink)" }}
              transition={{ duration: 0.4, ease: EASE_OUT }}
              className="font-display text-2xl font-semibold tabular-nums"
            >
              {scan.findings_count}
            </motion.span>
          ) : (
            /* Nothing has been counted yet, so nothing is shown. A number
               ticking up before the agents have reported would be invented. */
            <motion.span
              animate={{ opacity: [0.35, 1, 0.35] }}
              transition={{ repeat: Infinity, duration: 1.4 }}
              className="font-display text-2xl font-semibold text-ink-muted"
            >
              —
            </motion.span>
          )}
        </div>

        {failed && (
          <div className="mt-8 flex justify-end gap-2">
            <Button variant="secondary" onClick={() => navigate("/settings/connections")}>
              Check connections
            </Button>
            <Button variant="primary" onClick={() => navigate("/", { replace: true })}>
              Continue anyway
            </Button>
          </div>
        )}

        <AnimatePresence>
          {complete && (
            <motion.div
              initial={{ opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.4, ease: EASE_OUT }}
              className="mt-8 flex justify-end"
            >
              <Button
                variant="primary"
                className="group"
                iconTrailing={<ArrowRight size={15} className="transition-transform duration-200 group-hover:translate-x-0.5" />}
                onClick={() => navigate("/", { replace: true })}
              >
                Open Command Center
              </Button>
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    </OnboardingShell>
  );
}

function StepMark({ status }: { status: "pending" | "running" | "complete" | "error" }) {
  if (status === "complete") {
    return (
      <motion.span
        initial={{ scale: 0.5, opacity: 0 }}
        animate={{ scale: 1, opacity: 1 }}
        transition={{ type: "spring", stiffness: 500, damping: 26 }}
        className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-good text-page"
      >
        <Check size={12} strokeWidth={3} />
      </motion.span>
    );
  }
  if (status === "running") {
    return (
      <motion.span
        className="h-5 w-5 shrink-0 rounded-full border-2 border-brand-100 border-t-brand-500"
        animate={{ rotate: 360 }}
        transition={{ repeat: Infinity, duration: 0.8, ease: "linear" }}
      />
    );
  }
  return <span className="h-5 w-5 shrink-0 rounded-full border border-hairline bg-surface-raised" />;
}
