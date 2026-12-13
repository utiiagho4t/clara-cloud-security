import type { Variants, Transition } from "motion/react";

/*
  CLARA's motion vocabulary.

  Motion is a design token like colour, and the same rule applies: it is
  declared once here so a component never invents a duration. The reference is
  mistral.ai — restrained, confident, one orchestrated moment per screen rather
  than a scattering of micro-interactions. Nothing overshoots, nothing bounces.

  Two conventions worth knowing before adding to this file:

  **One ease.** Everything that enters uses EASE_OUT, a curve that starts fast
  and settles long. Mixing eases across a page is what makes an interface feel
  like it was assembled by several people who never spoke.

  **Short travel.** Reveals move 14px, micro-interactions 6px. Long travel is
  the most common way motion reads as cheap — an element sliding half the
  viewport draws attention to the animation instead of to the content.
*/

/** The house curve. Fast out of the gate, long settle — reads as decisive. */
export const EASE_OUT: Transition["ease"] = [0.16, 1, 0.3, 1];

/** For anything that loops or returns, where a one-way curve would jerk. */
export const EASE_IN_OUT: Transition["ease"] = [0.65, 0, 0.35, 1];

/** Springs are for things a person drags or toggles, not for reveals. */
export const EASE_SPRING: Transition = { type: "spring", stiffness: 340, damping: 30, mass: 0.9 };

/** Named durations. A component needing one that isn't here needs a reason. */
export const DUR = {
  /** Hover, focus, colour. Below this it looks broken; above it, laggy. */
  instant: 0.16,
  /** Press, small state flips. */
  quick: 0.26,
  /** The default entrance. */
  base: 0.5,
  /** Hero-scale reveals, bars filling. */
  slow: 0.75,
} as const;

/** Reveal distance in px. Two values, deliberately. */
export const TRAVEL = { micro: 6, reveal: 14 } as const;

/** Viewport settings for scroll reveals — once, and slightly early, so the
 *  element has settled by the time it is comfortably in frame. */
export const VIEWPORT = { once: true, margin: "-12% 0px -8% 0px" } as const;

export const fadeUp: Variants = {
  hidden: { opacity: 0, y: TRAVEL.reveal },
  show: { opacity: 1, y: 0, transition: { duration: DUR.base, ease: EASE_OUT } },
};

export const fadeIn: Variants = {
  hidden: { opacity: 0 },
  show: { opacity: 1, transition: { duration: DUR.base, ease: EASE_OUT } },
};

export const scaleIn: Variants = {
  hidden: { opacity: 0, scale: 0.96 },
  show: { opacity: 1, scale: 1, transition: { duration: DUR.quick, ease: EASE_OUT } },
};

export const staggerContainer = (stagger = 0.07, delay = 0): Variants => ({
  hidden: {},
  show: { transition: { staggerChildren: stagger, delayChildren: delay } },
});

/*
  A line of display type rising out of its own baseline.

  The parent clips (`overflow: hidden`), the child slides up from beneath it, so
  the text appears to rise out of the page rather than fade onto it. This is the
  one piece of theatre in the system and it is reserved for a hero headline —
  used on three things at once it stops reading as emphasis and starts reading
  as a template.
*/
export const clipReveal: Variants = {
  hidden: { y: "110%" },
  show: { y: "0%", transition: { duration: 0.85, ease: EASE_OUT } },
};

export const pageTransition: Variants = {
  initial: { opacity: 0, y: TRAVEL.micro },
  animate: { opacity: 1, y: 0, transition: { duration: 0.32, ease: EASE_OUT } },
  // Leaving is faster than arriving. The outgoing screen is already stale, and
  // waiting for it to finish is the main reason page transitions feel slow.
  exit: { opacity: 0, y: -TRAVEL.micro, transition: { duration: 0.18, ease: EASE_OUT } },
};

/** Hover and press for anything clickable that isn't plain text. */
export const pressable = {
  whileHover: { y: -1 },
  whileTap: { scale: 0.985 },
  transition: { duration: DUR.instant, ease: EASE_OUT },
} as const;

/** Cards lift slightly on hover. On a near-black canvas a shadow is invisible,
 *  so the border carries the state change and the lift only supports it. */
export const cardHover = {
  whileHover: { y: -2 },
  transition: { duration: DUR.instant, ease: EASE_OUT },
} as const;

/** A button being pressed, not compressed: 1px of physical travel, no scale.
 *  Pairs with a background-darken in CSS for the "pressed key" feel — never
 *  an inset shadow, which would spend the app's one shadow exception twice. */
export const pressButton = {
  whileTap: { y: 1 },
  transition: { duration: DUR.instant, ease: EASE_OUT },
} as const;

/**
 * Stagger delay for an item in a list, capped.
 *
 * Uncapped, a 26-finding list takes over a second to finish arriving and the
 * last rows land after the reader has started on the first. The cap turns a
 * long list into a wave rather than a queue.
 */
export const stagger = (index: number, step = 0.045, cap = 0.32): number =>
  Math.min(index * step, cap);
