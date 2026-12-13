import { motion } from "motion/react";
import type { ReactNode } from "react";
import { DUR, EASE_OUT, TRAVEL, VIEWPORT, stagger } from "../lib/motion";

/*
  One scroll reveal, used everywhere.

  Before this, every section repeated the same six props — `initial`,
  `whileInView`, `viewport`, `transition`, and a hand-written delay — and they
  had already drifted apart: some used 12px of travel, some 14, one had a
  viewport margin nobody else had. Motion that varies slightly from section to
  section doesn't read as variety, it reads as sloppiness, so the vocabulary
  lives in lib/motion.ts and the mechanism lives here.

  `index` staggers an item within a group; the delay is capped in `stagger()`
  so a long list arrives as a wave rather than a queue.
*/
export function Reveal({
  children,
  index = 0,
  delay = 0,
  y = TRAVEL.reveal,
  className,
  as = "div",
}: {
  children: ReactNode;
  /** Position within a group, for staggering. */
  index?: number;
  /** Extra delay on top of the stagger, in seconds. */
  delay?: number;
  /** Override the travel distance. Rarely needed — two values is the point. */
  y?: number;
  className?: string;
  as?: "div" | "section" | "li" | "article";
}) {
  const Component = motion[as];

  return (
    <Component
      className={className}
      initial={{ opacity: 0, y }}
      whileInView={{ opacity: 1, y: 0 }}
      viewport={VIEWPORT}
      transition={{ duration: DUR.base, ease: EASE_OUT, delay: delay + stagger(index) }}
    >
      {children}
    </Component>
  );
}
