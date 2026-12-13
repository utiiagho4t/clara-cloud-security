import { motion } from "motion/react";
import { AlertTriangle, RefreshCw } from "lucide-react";
import type { ReactNode } from "react";
import { Card } from "./Card";
import { Button } from "./Button";
import type { ApiError } from "../lib/api";

/** A skeleton, not a spinner: the page keeps its shape while data arrives, so
 *  nothing jumps when it lands. */
export function Skeleton({ className = "" }: { className?: string }) {
  return (
    <div
      className={`animate-pulse rounded-lg bg-hairline/60 ${className}`}
      aria-hidden="true"
    />
  );
}

export function LoadingPanel({ rows = 3, label }: { rows?: number; label?: string }) {
  return (
    <Card className="flex flex-col gap-3" aria-busy="true">
      {label && <span className="sr-only">{label}</span>}
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="flex items-center gap-3">
          <Skeleton className="h-8 w-8 shrink-0 rounded-lg" />
          <div className="flex-1">
            <Skeleton className="h-3 w-2/5" />
            <Skeleton className="mt-2 h-2.5 w-1/4" />
          </div>
        </div>
      ))}
    </Card>
  );
}

/** Errors say what went wrong and offer the one action that might fix it. */
export function ErrorPanel({ error, onRetry }: { error: ApiError; onRetry?: () => void }) {
  return (
    <Card className="flex flex-col items-center gap-3 py-12 text-center">
      <motion.div
        initial={{ scale: 0.9, opacity: 0 }}
        animate={{ scale: 1, opacity: 1 }}
        className="flex h-11 w-11 items-center justify-center rounded-xl bg-critical/10 text-critical"
      >
        <AlertTriangle size={20} />
      </motion.div>
      <div>
        <div className="font-display text-sm font-semibold text-ink">
          {error.code === "unreachable" ? "The API isn't responding" : "That didn't load"}
        </div>
        <p className="mx-auto mt-1.5 max-w-sm text-sm text-ink-secondary">{error.message}</p>
      </div>
      {onRetry && (
        <Button variant="secondary" size="sm" icon={<RefreshCw size={14} />} onClick={onRetry} className="mt-1">
          Try again
        </Button>
      )}
    </Card>
  );
}

export function EmptyPanel({
  icon,
  title,
  description,
  action,
}: {
  icon: ReactNode;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <Card className="flex flex-col items-center gap-3 py-16 text-center">
      <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-good/10 text-good">
        {icon}
      </div>
      <div>
        <div className="font-display text-sm font-semibold text-ink">{title}</div>
        <p className="mx-auto mt-1.5 max-w-sm text-sm text-ink-secondary">{description}</p>
      </div>
      {action}
    </Card>
  );
}
