/*
  The one diagonal gradient band in the whole app.

  Raycast's rule: a saturated background gradient appears once per page, in
  the hero, and nowhere else — not as ambient decoration behind a login panel
  or a scanning screen. This used to be three independently-animated,
  severity-coloured blobs plus a grid overlay; that's the generic-SaaS-
  template look this redesign exists to remove. One shape, one gradient, one
  slow drift. Only `Landing.tsx`'s hero may render this.
*/
export function Aurora() {
  return (
    <div className="pointer-events-none absolute inset-0 overflow-hidden">
      <div
        className="animate-aurora absolute -left-1/3 -top-1/3 h-[90%] w-[90%] rounded-full opacity-35 blur-[120px]"
        style={{ background: "var(--c-hero-gradient)" }}
      />
    </div>
  );
}
