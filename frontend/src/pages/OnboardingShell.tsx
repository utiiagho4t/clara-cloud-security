import type { ReactNode } from "react";
import { motion } from "motion/react";
import { Check } from "lucide-react";
import { LogoMark } from "../components/Logo";
import { EASE_OUT } from "../lib/motion";

const STEPS = [
  { key: "connect", label: "Connect" },
  { key: "scan", label: "Scan" },
  { key: "review", label: "Command Center" },
];

/** Chrome shared by the first-run screens. Deliberately has no sidebar — there
 *  is nothing to navigate to until a cloud account has been connected. */
export function OnboardingShell({
  current,
  children,
}: {
  current: "connect" | "scan" | "review";
  children: ReactNode;
}) {
  const currentIndex = STEPS.findIndex((s) => s.key === current);

  return (
    <div className="flex min-h-screen flex-col bg-page">
      <header className="flex items-center justify-between border-b border-hairline bg-surface px-6 py-4 sm:px-10">
        <div className="flex items-center gap-2.5">
          <LogoMark size={26} />
          <span className="font-display text-[15px] font-semibold tracking-tight text-ink">CLARA</span>
        </div>

        <ol className="flex items-center gap-1.5 sm:gap-3">
          {STEPS.map((step, i) => {
            const done = i < currentIndex;
            const active = i === currentIndex;
            return (
              <li key={step.key} className="flex items-center gap-1.5 sm:gap-3">
                <div className="flex items-center gap-2">
                  <span
                    className={`flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[10px] font-semibold transition-colors ${
                      done
                        ? "bg-good text-page"
                        : active
                          ? "bg-ink text-page"
                          : "border border-hairline bg-surface-raised text-ink-muted"
                    }`}
                  >
                    {done ? <Check size={11} strokeWidth={3} /> : i + 1}
                  </span>
                  <span
                    className={`hidden text-xs font-medium sm:inline ${
                      active ? "text-ink" : "text-ink-muted"
                    }`}
                  >
                    {step.label}
                  </span>
                </div>
                {i < STEPS.length - 1 && <span className="h-px w-4 bg-hairline sm:w-8" />}
              </li>
            );
          })}
        </ol>
      </header>

      <motion.main
        initial={{ opacity: 0, y: 10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.45, ease: EASE_OUT }}
        className="mx-auto w-full max-w-3xl flex-1 px-6 py-12 sm:px-8"
      >
        {children}
      </motion.main>
    </div>
  );
}
