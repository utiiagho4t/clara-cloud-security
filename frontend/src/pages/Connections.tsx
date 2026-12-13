import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { motion, AnimatePresence } from "motion/react";
import { Plus, Trash2, RefreshCw, RotateCcw } from "lucide-react";
import { Topbar } from "../components/Topbar";
import { Card } from "../components/Card";
import { Button } from "../components/Button";
import { ModeBadge } from "../components/Badges";
import { ProviderMark } from "../components/icons/CloudIcons";
import { useSession } from "../lib/session";
import { api, ApiError } from "../lib/api";
import { timeAgo } from "../lib/format";
import { EASE_OUT } from "../lib/motion";

export default function Connections() {
  const navigate = useNavigate();
  const { connections, removeConnection, startScan, refreshConnections } = useSession();
  // Two clicks, so a stray one in the middle of a demo can't undo the story.
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [resetNote, setResetNote] = useState<string | null>(null);
  const hasSandbox = connections.some((c) => c.mode === "demo");

  async function handleReset() {
    if (!confirmReset) {
      setConfirmReset(true);
      setResetNote(null);
      return;
    }
    setResetting(true);
    try {
      const r = await api.resetSandbox();
      await refreshConnections();
      setResetNote(
        r.changes_cleared
          ? `Sandbox restored: ${r.changes_cleared} fix${r.changes_cleared === 1 ? "" : "es"} undone, ${r.findings_count} findings open, posture ${r.posture_score}.`
          : `The sandbox was already as seeded. ${r.findings_count} findings open.`,
      );
    } catch (err) {
      setResetNote(err instanceof ApiError ? err.message : "The sandbox couldn't be reset.");
    } finally {
      setResetting(false);
      setConfirmReset(false);
    }
  }

  return (
    <>
      <Topbar
        title="Cloud connections"
        subtitle="The accounts CLARA can see. Removing one removes its findings from every other surface."
      />

      <div className="flex flex-col gap-4 px-8 py-6">
        <div className="flex items-center justify-between">
          <p className="text-sm text-ink-secondary">
            {connections.length} account{connections.length === 1 ? "" : "s"} connected
          </p>
          <div className="flex gap-2">
            {hasSandbox && (
              <Button
                variant="secondary"
                icon={<RotateCcw size={14} />}
                loading={resetting}
                onClick={() => void handleReset()}
                onBlur={() => setConfirmReset(false)}
                title="Undo every fix applied to sandbox accounts and re-scan. Live accounts are not touched."
              >
                {confirmReset ? "Click again to reset" : "Reset sandbox"}
              </Button>
            )}
            <Button
              variant="secondary"
              className="group"
              icon={<RefreshCw size={14} className="transition-transform duration-500 group-hover:rotate-180" />}
              onClick={() => { void startScan(); navigate("/scanning"); }}
            >
              Re-scan all
            </Button>
            <Button variant="primary" icon={<Plus size={14} />} onClick={() => navigate("/connect")}>
              Add account
            </Button>
          </div>
        </div>

        {resetNote && (
          <p className="rounded-lg bg-page px-4 py-2.5 text-[13px] text-ink-secondary" role="status">
            {resetNote}
          </p>
        )}

        <Card className="p-0">
          <ul className="flex flex-col">
            <AnimatePresence initial={false}>
              {connections.map((c) => (
                <motion.li
                  key={c.id}
                  layout
                  exit={{ opacity: 0, x: -12 }}
                  transition={{ duration: 0.28, ease: EASE_OUT }}
                  className="flex items-center gap-3.5 border-b border-hairline px-5 py-4 last:border-0"
                >
                  <ProviderMark provider={c.provider} size={20} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm font-medium text-ink">{c.display_name}</div>
                    <div className="mt-0.5 truncate font-mono text-[11px] text-ink-muted">{c.account_ref}</div>
                  </div>
                  <span className="hidden text-xs text-ink-secondary sm:inline">{c.resource_count} resources</span>
                  <span className="hidden text-xs text-ink-muted md:inline">
                    {c.last_scan_at ? `Scanned ${timeAgo(c.last_scan_at)}` : "Never scanned"}
                  </span>
                  <ModeBadge mode={c.mode} />
                  <Button
                    variant="danger"
                    size="sm"
                    onClick={() => void removeConnection(c.id)}
                    aria-label={`Remove ${c.display_name}`}
                    className="!h-7 !w-7 !border-transparent !px-0"
                  >
                    <Trash2 size={14} />
                  </Button>
                </motion.li>
              ))}
            </AnimatePresence>
          </ul>
        </Card>
      </div>
    </>
  );
}
