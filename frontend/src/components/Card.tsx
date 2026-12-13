import { motion } from "motion/react";
import type { ReactNode } from "react";
import { DUR, EASE_OUT } from "../lib/motion";

/*
  A panel, defined by elevation rather than by a box around it.

  Two earlier versions of this component got the same thing wrong in different
  ways: a blurred drop shadow (invisible on a dark ground — there is nothing
  darker to cast onto) and then a hard border on every side (which turns a
  screen of eight cards into a screen of eight boxes). What actually reads as
  raised on dark is being lighter than what's underneath, plus a single-pixel
  highlight along the top edge where light would catch a real object.

  Hover moves it one more step up the ladder. `flat` opts out for a card that
  sits inside another panel, where a second elevation step would be noise.
*/
export function Card({
  children,
  className = "",
  hover = false,
  flat = false,
  delay = 0,
}: {
  children: ReactNode;
  className?: string;
  hover?: boolean;
  flat?: boolean;
  delay?: number;
}) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: DUR.base, delay, ease: EASE_OUT }}
      whileHover={hover ? { y: -2 } : undefined}
      className={`rounded-xl p-5 ${flat ? "surface-1" : "surface-2"} ${
        hover ? "lift" : ""
      } ${className}`}
    >
      {children}
    </motion.div>
  );
}
