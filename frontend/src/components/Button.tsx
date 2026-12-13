import { cloneElement, forwardRef, isValidElement } from "react";
import type { ButtonHTMLAttributes, ReactElement, ReactNode } from "react";
import { motion } from "motion/react";
import { Loader2 } from "lucide-react";
import { pressButton } from "../lib/motion";

/*
  The one shared button in the app.

  Seventeen files used to hand-roll their own className string for this, and
  they drifted — different padding, different weight, different disabled
  treatment. One primary action per screen is a white pill, black text,
  nothing else on the page competes with it. Everything with a lesser job is
  an outline or ghost, never a second colour: hierarchy is a treatment, not a
  hue. `danger` is the one deliberate exception, because "this deletes
  something" is itself a piece of data worth reusing the severity-critical
  colour for, not chrome for chrome's sake.
*/

type Variant = "primary" | "secondary" | "ghost" | "danger";
type Size = "sm" | "md";

const VARIANT_CLASSES: Record<Variant, string> = {
  primary: "bg-brand-500 text-[#0a0a0a] hover:bg-brand-600 active:bg-brand-700",
  secondary:
    "border border-hairline bg-transparent text-ink hover:border-baseline hover:bg-surface-raised active:bg-overlay",
  ghost:
    "border border-transparent bg-transparent text-ink-secondary hover:bg-surface hover:text-ink active:bg-surface-raised",
  danger:
    "border border-sev-critical/40 bg-transparent text-sev-critical-ink hover:bg-sev-critical/10 hover:border-sev-critical/60 active:bg-sev-critical/15",
};

const SIZE_CLASSES: Record<Size, string> = {
  md: "h-9 gap-2 rounded-lg px-4 text-sm",
  sm: "h-7 gap-1.5 rounded-md px-3 text-xs",
};

type NativeButtonProps = Omit<
  ButtonHTMLAttributes<HTMLButtonElement>,
  "onDrag" | "onDragStart" | "onDragEnd" | "onAnimationStart" | "onAnimationEnd" | "onAnimationIteration"
>;

interface ButtonProps extends NativeButtonProps {
  variant?: Variant;
  size?: Size;
  loading?: boolean;
  icon?: ReactNode;
  iconTrailing?: ReactNode;
  /** Render the button's look on a single child element (a router `Link`,
   *  say) instead of a `<button>` — for a CTA that has to be a real anchor. */
  asChild?: boolean;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = "primary", size = "md", loading = false, icon, iconTrailing, disabled, asChild = false, className = "", children, ...rest },
  ref,
) {
  const classes = `relative inline-flex shrink-0 items-center justify-center gap-2 whitespace-nowrap font-medium transition-colors active:translate-y-px disabled:cursor-not-allowed disabled:opacity-50 ${VARIANT_CLASSES[variant]} ${SIZE_CLASSES[size]} ${className}`;

  if (asChild && isValidElement(children)) {
    const child = children as ReactElement<{ className?: string }>;
    return cloneElement(child, {
      className: `${classes} ${child.props.className ?? ""}`,
    });
  }

  return (
    <motion.button
      ref={ref}
      {...pressButton}
      disabled={disabled || loading}
      className={classes}
      {...rest}
    >
      <span className={`inline-flex items-center gap-2 ${loading ? "opacity-0" : ""}`}>
        {icon}
        {children}
        {iconTrailing}
      </span>
      {loading && (
        <Loader2
          size={size === "sm" ? 13 : 15}
          className="absolute animate-spin"
          strokeWidth={2.25}
        />
      )}
    </motion.button>
  );
});
