import { motion } from "motion/react";
import { useInView } from "motion/react";
import { useRef } from "react";
import { CountUp } from "./CountUp";

/** Ratio-against-a-limit meter — a ring, per dataviz guidance (not a 2-slice pie). */
export function ComplianceMeter({ value }: { value: number }) {
  const ref = useRef<HTMLDivElement>(null);
  const inView = useInView(ref, { once: true, margin: "-10%" });

  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (value / 100) * circumference;

  // A posture score is a severity reading, so it uses the same ramp as the
  // findings underneath it rather than a scale of its own.
  const arcColor =
    value >= 80
      ? "var(--c-good)"
      : value >= 65
        ? "var(--c-sev-low)"
        : value >= 45
          ? "var(--c-sev-high)"
          : "var(--c-sev-critical)";

  return (
    <div ref={ref} className="relative flex h-[124px] w-[124px] items-center justify-center">
      <svg width="124" height="124" viewBox="0 0 104 104" className="-rotate-90">
        <circle cx="52" cy="52" r={radius} fill="none" stroke="var(--c-grid)" strokeWidth="9" />
        <motion.circle
          cx="52"
          cy="52"
          r={radius}
          fill="none"
          stroke={arcColor}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={circumference}
          initial={{ strokeDashoffset: circumference }}
          animate={inView ? { strokeDashoffset: offset } : {}}
          transition={{ duration: 1.1, ease: [0.16, 1, 0.3, 1], delay: 0.15 }}
        />
      </svg>
      <div className="absolute flex flex-col items-center">
        <CountUp value={value} decimals={0} suffix="%" className="font-display text-2xl font-semibold text-ink" />
        <span className="text-[10px] uppercase tracking-wide text-ink-muted">Compliant</span>
      </div>
    </div>
  );
}
