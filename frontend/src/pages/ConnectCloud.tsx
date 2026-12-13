import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { AnimatePresence, motion } from "motion/react";
import { ArrowRight, Plus, Trash2, Info } from "lucide-react";
import { ProviderMark } from "../components/icons/CloudIcons";
import { ModeBadge } from "../components/Badges";
import { Button } from "../components/Button";
import { OnboardingShell } from "./OnboardingShell";
import { useSession } from "../lib/session";
import { ApiError } from "../lib/api";
import type { Mode } from "../lib/api";
import { EASE_OUT, fadeUp, staggerContainer } from "../lib/motion";

type Provider = "aws" | "azure" | "gcp";

/** GCP's own rule for project ids — the backend checks the same pattern. */
const GCP_PROJECT_ID = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;

const PROVIDERS: {
  key: Provider;
  name: string;
  full: string;
  refLabel: string;
  refPlaceholder: string;
  defaultName: string;
  liveNote: string;
}[] = [
  {
    key: "aws",
    name: "AWS",
    full: "Amazon Web Services",
    refLabel: "Account ID",
    refPlaceholder: "912-445-8810",
    defaultName: "Production (us-east-1)",
    liveNote: "A live connection uses a read-only cross-account IAM role. CLARA never stores long-lived keys.",
  },
  {
    key: "azure",
    name: "Azure",
    full: "Microsoft Azure",
    refLabel: "Subscription ID",
    refPlaceholder: "clara-prod-subscription",
    defaultName: "clara-prod-subscription",
    liveNote: "A live connection authenticates as this deployment's own Azure service principal (set in the backend's environment). CLARA never stores the secret per connection.",
  },
  {
    key: "gcp",
    name: "GCP",
    full: "Google Cloud",
    refLabel: "Project ID",
    refPlaceholder: "clara-prod-project",
    defaultName: "clara-prod-project",
    liveNote: "A live connection authenticates with this deployment's own Google credentials (GOOGLE_APPLICATION_CREDENTIALS in the backend's environment) and reads the project with a read-only role. CLARA never stores a key per connection.",
  },
];

export default function ConnectCloud() {
  const navigate = useNavigate();
  const { connections, addConnection, removeConnection, startScan } = useSession();
  const [open, setOpen] = useState<Provider | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  function handleScan() {
    void startScan();
    navigate("/scanning");
  }

  async function handleAdd(
    provider: Provider,
    values: { mode: Mode; display_name: string; account_ref: string; role_arn?: string; region?: string },
  ) {
    setBusy(true);
    setError(null);
    try {
      await addConnection({ provider, ...values });
      setOpen(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That account couldn't be connected.");
    } finally {
      setBusy(false);
    }
  }

  async function handleRemove(id: string) {
    setError(null);
    try {
      await removeConnection(id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That account couldn't be removed.");
    }
  }

  return (
    <OnboardingShell current="connect">
      <motion.div variants={staggerContainer(0.07)} initial="hidden" animate="show">
        <motion.h1 variants={fadeUp} className="font-display text-[1.75rem] font-semibold leading-tight tracking-tight text-ink">
          Connect a cloud account
        </motion.h1>
        <motion.p variants={fadeUp} className="mt-2.5 max-w-xl text-sm leading-relaxed text-ink-secondary">
          CLARA has nothing to show you until it can see something. Connect at least one
          account — in sandbox mode with seeded resources, or live against a real one — and the
          first scan will populate your Command Center.
        </motion.p>

        <motion.div variants={fadeUp} className="mt-8 grid grid-cols-1 gap-3 sm:grid-cols-3">
          {PROVIDERS.map((p) => (
            <button
              key={p.key}
              onClick={() => setOpen(open === p.key ? null : p.key)}
              aria-expanded={open === p.key}
              className={`group flex items-center gap-3 rounded-xl border p-4 text-left transition-all ${
                open === p.key
                  ? "border-brand-500 bg-brand-100/30 ring-4 ring-brand-100"
                  : "border-hairline bg-surface-raised hover:border-baseline hover:bg-surface"
              }`}
            >
              <ProviderMark provider={p.key} size={24} />
              <span className="min-w-0 flex-1">
                <span className="block truncate text-sm font-medium text-ink">{p.full}</span>
                <span className="mt-0.5 block text-xs text-ink-muted">
                  {connections.filter((c) => c.provider === p.key).length || "None"} connected
                </span>
              </span>
              <Plus
                size={16}
                className={`shrink-0 transition-transform duration-200 ${
                  open === p.key ? "rotate-45 text-brand-600" : "text-ink-muted group-hover:text-ink-secondary"
                }`}
              />
            </button>
          ))}
        </motion.div>

        <AnimatePresence mode="wait">
          {open && (
            <ConnectionForm
              key={open}
              provider={PROVIDERS.find((p) => p.key === open)!}
              busy={busy}
              onCancel={() => setOpen(null)}
              onSubmit={(values) => void handleAdd(open, values)}
            />
          )}
        </AnimatePresence>

        {connections.length > 0 && (
          <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="mt-8">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-ink-muted">Connected</h2>
            <ul className="mt-3 flex flex-col gap-2">
              <AnimatePresence initial={false}>
                {connections.map((c) => (
                  <motion.li
                    key={c.id}
                    layout
                    initial={{ opacity: 0, y: -6 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, x: -12 }}
                    transition={{ duration: 0.28, ease: EASE_OUT }}
                    className="flex items-center gap-3 rounded-lg border border-hairline bg-surface-raised px-4 py-3"
                  >
                    <ProviderMark provider={c.provider} size={19} />
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium text-ink">{c.display_name}</div>
                      <div className="mt-0.5 truncate font-mono text-[11px] text-ink-muted">{c.account_ref}</div>
                    </div>
                    <ModeBadge mode={c.mode} />
                    <span className="hidden text-xs text-ink-muted sm:inline">
                      {c.resource_count} resources
                    </span>
                    <Button
                      variant="danger"
                      size="sm"
                      onClick={() => void handleRemove(c.id)}
                      aria-label={`Remove ${c.display_name}`}
                      className="!h-7 !w-7 !border-transparent !px-0"
                    >
                      <Trash2 size={14} />
                    </Button>
                  </motion.li>
                ))}
              </AnimatePresence>
            </ul>
          </motion.div>
        )}

        {error && (
          <div
            role="alert"
            className="mt-6 rounded-lg border border-critical/25 bg-critical/5 px-4 py-3 text-sm text-critical"
          >
            {error}
          </div>
        )}

        <motion.div variants={fadeUp} className="mt-10 flex items-center justify-between gap-4 border-t border-hairline pt-6">
          <p className="text-xs text-ink-muted">
            {connections.length === 0
              ? "Connect at least one account to continue."
              : `${connections.length} account${connections.length > 1 ? "s" : ""} ready to scan.`}
          </p>
          <Button
            variant="primary"
            className="group shrink-0"
            disabled={connections.length === 0}
            iconTrailing={<ArrowRight size={15} className="transition-transform duration-200 group-hover:translate-x-0.5" />}
            onClick={handleScan}
          >
            Run first scan
          </Button>
        </motion.div>
      </motion.div>
    </OnboardingShell>
  );
}

function ConnectionForm({
  provider,
  onSubmit,
  onCancel,
  busy,
}: {
  provider: (typeof PROVIDERS)[number];
  onSubmit: (values: { mode: Mode; display_name: string; account_ref: string; role_arn?: string; region?: string }) => void;
  onCancel: () => void;
  busy: boolean;
}) {
  const [mode, setMode] = useState<Mode>("demo");
  const [displayName, setDisplayName] = useState(provider.defaultName);
  const [accountRef, setAccountRef] = useState(provider.refPlaceholder);
  const [roleArn, setRoleArn] = useState("");
  const [region, setRegion] = useState("us-east-1");

  // The role and region only exist for a live AWS connection. Showing them in
  // sandbox mode would imply sandbox needs credentials, which is the opposite
  // of the point.
  const needsRole = provider.key === "aws" && mode === "live";
  const arnLooksRight = /^arn:aws:iam::\d{12}:role\/.+/.test(roleArn.trim());
  // A live GCP scan is addressed by project id; a display name or project
  // number there would scan nothing and look like an empty project.
  const needsProjectId = provider.key === "gcp" && mode === "live";
  const projectIdLooksRight = GCP_PROJECT_ID.test(accountRef.trim());
  const blocked = (needsRole && !arnLooksRight) || (needsProjectId && !projectIdLooksRight);

  return (
    <motion.form
      initial={{ opacity: 0, height: 0 }}
      animate={{ opacity: 1, height: "auto" }}
      exit={{ opacity: 0, height: 0 }}
      transition={{ duration: 0.32, ease: EASE_OUT }}
      onSubmit={(e) => {
        e.preventDefault();
        if (!displayName.trim() || !accountRef.trim()) return;
        if (blocked) return;
        onSubmit({
          mode,
          display_name: displayName.trim(),
          account_ref: accountRef.trim(),
          ...(needsRole ? { role_arn: roleArn.trim(), region: region.trim() || "us-east-1" } : {}),
        });
      }}
      className="overflow-hidden"
    >
      <div className="mt-4 rounded-xl border border-hairline bg-surface-raised p-5">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <label className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-ink-secondary">Display name</span>
            <input
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              className="w-full rounded-lg border border-hairline bg-surface px-3 py-2 text-sm text-ink outline-none transition-all focus:border-brand-500 focus:ring-2 focus:ring-baseline"
            />
          </label>
          <label className="flex flex-col gap-1.5">
            <span className="text-xs font-medium text-ink-secondary">{provider.refLabel}</span>
            <input
              value={accountRef}
              onChange={(e) => setAccountRef(e.target.value)}
              spellCheck={false}
              className={`w-full rounded-lg border bg-surface px-3 py-2 font-mono text-sm text-ink outline-none transition-all focus:ring-2 focus:ring-baseline ${
                needsProjectId && accountRef.trim() && !projectIdLooksRight
                  ? "border-sev-critical/50 focus:border-sev-critical"
                  : "border-hairline focus:border-brand-500"
              }`}
            />
            {needsProjectId && accountRef.trim() && !projectIdLooksRight && (
              <span className="text-[11px] text-sev-critical-ink">
                Use the project ID (lowercase, e.g. my-project-123), not its name or number.
              </span>
            )}
          </label>
        </div>

        <fieldset className="mt-4">
          <legend className="text-xs font-medium text-ink-secondary">Mode</legend>
          <div className="mt-2 flex gap-2">
            {(["demo", "live"] as Mode[]).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setMode(m)}
                className={`rounded-lg border px-3.5 py-1.5 text-xs font-semibold uppercase tracking-wide transition-colors ${
                  mode === m
                    ? "border-ink bg-ink text-page"
                    : "border-hairline bg-surface text-ink-secondary hover:bg-page"
                }`}
              >
                {m === "demo" ? "Sandbox" : "Live"}
              </button>
            ))}
          </div>
        </fieldset>

        <AnimatePresence initial={false}>
          {needsRole && (
            <motion.div
              initial={{ opacity: 0, height: 0 }}
              animate={{ opacity: 1, height: "auto" }}
              exit={{ opacity: 0, height: 0 }}
              transition={{ duration: 0.28, ease: EASE_OUT }}
              className="overflow-hidden"
            >
              <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-[1fr_180px]">
                <label className="flex flex-col gap-1.5">
                  <span className="text-xs font-medium text-ink-secondary">Role ARN</span>
                  <input
                    value={roleArn}
                    onChange={(e) => setRoleArn(e.target.value)}
                    placeholder="arn:aws:iam::123456789012:role/CLARARole"
                    spellCheck={false}
                    className={`w-full rounded-lg border bg-surface px-3 py-2 font-mono text-sm text-ink outline-none transition-all placeholder:text-ink-muted focus:ring-2 focus:ring-baseline ${
                      roleArn.trim() && !arnLooksRight
                        ? "border-sev-critical/50 focus:border-sev-critical"
                        : "border-hairline focus:border-brand-500"
                    }`}
                  />
                  {roleArn.trim() && !arnLooksRight && (
                    <span className="text-[11px] text-sev-critical-ink">
                      That doesn&rsquo;t look like a role ARN — it should read
                      arn:aws:iam::&lt;12 digits&gt;:role/&lt;name&gt;.
                    </span>
                  )}
                </label>

                <label className="flex flex-col gap-1.5">
                  <span className="text-xs font-medium text-ink-secondary">Region</span>
                  <input
                    value={region}
                    onChange={(e) => setRegion(e.target.value)}
                    placeholder="us-east-1"
                    spellCheck={false}
                    className="w-full rounded-lg border border-hairline bg-surface px-3 py-2 font-mono text-sm text-ink outline-none transition-all placeholder:text-ink-muted focus:border-brand-500 focus:ring-2 focus:ring-baseline"
                  />
                  {/* The quietest way this goes wrong: a scan of the wrong
                      region returns nothing and looks like a clean account. */}
                  <span className="text-[11px] text-ink-muted">
                    Must match where your resources are.
                  </span>
                </label>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        <p className="mt-4 flex items-start gap-2 rounded-lg bg-page px-3 py-2.5 text-xs leading-relaxed text-ink-secondary">
          <Info size={13} className="mt-0.5 shrink-0 text-ink-muted" />
          {provider.liveNote}
        </p>

        <div className="mt-5 flex justify-end gap-2">
          <Button variant="secondary" type="button" onClick={onCancel}>
            Cancel
          </Button>
          <Button variant="primary" type="submit" loading={busy} disabled={blocked}>
            Add account
          </Button>
        </div>
      </div>
    </motion.form>
  );
}
