/*
  The mark is the severity ramp, clipped to a shield.

  Four bars — low, medium, high, critical — in the same order they appear on
  every finding in the product, so the logo doubles as a legend for the palette
  rather than being decoration. It also nods at the stacked-bar identity of the
  site this design borrows from, without copying it.
*/
export function LogoMark({ size = 32 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      role="img"
      aria-label="CLARA"
    >
      <defs>
        <clipPath id="clara-shield">
          <path d="M16 2.5 27.5 6.4v9.1c0 6.6-4.5 11.9-11.5 14.5C9 27.4 4.5 22.1 4.5 15.5V6.4L16 2.5Z" />
        </clipPath>
      </defs>
      <g clipPath="url(#clara-shield)">
        <rect x="0" y="0" width="32" height="8" fill="var(--c-sev-low)" />
        <rect x="0" y="8" width="32" height="8" fill="var(--c-sev-medium)" />
        <rect x="0" y="16" width="32" height="8" fill="var(--c-sev-high)" />
        <rect x="0" y="24" width="32" height="8" fill="var(--c-sev-critical)" />
      </g>
      <path
        d="M11.4 16.6 14.6 19.8 21 12.9"
        stroke="var(--c-page)"
        strokeWidth="2.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/** Mark plus wordmark, for the places that have room for both. */
export function Logo({ size = 28 }: { size?: number }) {
  return (
    <span className="flex items-center gap-2.5">
      <LogoMark size={size} />
      <span className="font-display text-[17px] font-semibold tracking-tight text-ink">CLARA</span>
    </span>
  );
}
