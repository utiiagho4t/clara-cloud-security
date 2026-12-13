import type { ReactNode } from "react";
import { ModeBadge } from "./Badges";
import { useSession } from "../lib/session";

export function Topbar({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  // "Live" means a live connection is actually in play, not just configured —
  // a disconnected one shouldn't keep claiming the badge after it's been
  // removed or has failed.
  const { connections } = useSession();
  const isLive = connections.some((c) => c.mode === "live" && c.status !== "disconnected");

  return (
    <header className="sticky top-0 z-20 flex items-start justify-between gap-6 border-b border-hairline bg-surface/85 px-8 py-4 backdrop-blur-sm">
      <div className="min-w-0">
        <h1 className="font-display text-xl font-semibold tracking-tight text-ink">{title}</h1>
        {subtitle && <p className="mt-0.5 max-w-2xl text-sm text-ink-secondary">{subtitle}</p>}
      </div>

      <div className="flex shrink-0 items-center gap-3">
        {actions}
        <ModeBadge mode={isLive ? "live" : "demo"} />
      </div>
    </header>
  );
}
