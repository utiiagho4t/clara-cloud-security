import { useMemo, useState } from "react";
import { motion } from "motion/react";
import { Search, ShieldCheck, ShieldAlert, KeyRound } from "lucide-react";
import { Topbar } from "../components/Topbar";
import { Card } from "../components/Card";
import { ModeBadge } from "../components/Badges";
import { ErrorPanel, LoadingPanel } from "../components/States";
import { api } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { fadeIn } from "../lib/motion";

export default function RBAC() {
  const [query, setQuery] = useState("");
  const { data, error, loading, reload } = useAsync(() => api.rbacEntities());

  const entities = useMemo(() => data?.entities ?? [], [data]);
  const rows = useMemo(
    () => entities.filter((e) => e.entity_name.toLowerCase().includes(query.toLowerCase())),
    [entities, query],
  );

  const overPrivileged = entities.filter((e) => e.over_privileged).length;
  // Only counts identities where MFA is a concept at all — a role has no MFA,
  // and counting it as "missing" would inflate the number with noise.
  const noMfa = entities.filter((e) => e.mfa_enabled === false).length;

  return (
    <>
      <Topbar
        title="Identities"
        subtitle="Least-privilege analysis across AWS IAM, Azure RBAC and GCP IAM."
      />

      <div className="flex flex-col gap-4 px-8 py-6">
        {loading && <LoadingPanel rows={6} label="Loading identities" />}
        {error && <ErrorPanel error={error} onRetry={reload} />}

        {!loading && !error && (
          <>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
              <SummaryPill icon={KeyRound} label="Identities scanned" value={entities.length} tone="default" />
              <SummaryPill icon={ShieldAlert} label="Over-privileged" value={overPrivileged} tone="critical" />
              <SummaryPill icon={ShieldCheck} label="Missing MFA" value={noMfa} tone="warning" />
            </div>

            <div className="flex items-center gap-2 rounded-lg surface-2 px-3 py-2 text-sm">
              <Search size={15} className="text-ink-muted" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search identities…"
                className="w-full bg-transparent text-ink outline-none placeholder:text-ink-muted"
              />
            </div>

            <Card className="overflow-hidden p-0">
              <div className="overflow-x-auto">
                <table className="w-full min-w-[720px] text-sm">
                  <thead>
                    <tr className="border-b border-hairline bg-page text-left text-xs font-medium uppercase tracking-wide text-ink-muted">
                      <th className="px-5 py-3">Identity</th>
                      <th className="px-5 py-3">Type</th>
                      <th className="px-5 py-3">Cloud</th>
                      <th className="px-5 py-3">Permissions</th>
                      <th className="px-5 py-3">Last used</th>
                      <th className="px-5 py-3">MFA</th>
                      <th className="px-5 py-3">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((e, i) => (
                      <motion.tr
                        key={e.id}
                        variants={fadeIn}
                        initial="hidden"
                        animate="show"
                        transition={{ delay: Math.min(i * 0.03, 0.3) }}
                        className="border-b border-hairline last:border-0 hover:bg-page/60"
                      >
                        <td className="px-5 py-3 font-medium text-ink">{e.entity_name}</td>
                        <td className="px-5 py-3 capitalize text-ink-secondary">{e.entity_type.replace("_", " ")}</td>
                        <td className="px-5 py-3">
                          <div className="flex items-center gap-1.5">
                            <span className="uppercase text-ink-secondary">{e.provider}</span>
                            <ModeBadge mode={e.mode} />
                          </div>
                        </td>
                        <td className="max-w-[240px] truncate px-5 py-3 font-mono text-xs text-ink-secondary">
                          {e.permissions.join(", ")}
                        </td>
                        <td className="px-5 py-3 tabular text-ink-secondary">
                          {/* null means the provider doesn't report it — not zero days. */}
                          {e.unused_days === null ? (
                            <span className="text-ink-muted">Not reported</span>
                          ) : (
                            `${e.unused_days}d ago`
                          )}
                        </td>
                        <td className="px-5 py-3 text-xs font-medium">
                          {e.mfa_enabled === null ? (
                            <span className="text-ink-muted">Not applicable</span>
                          ) : e.mfa_enabled ? (
                            <span className="text-good">Enabled</span>
                          ) : (
                            <span className="text-critical">Disabled</span>
                          )}
                        </td>
                        <td className="px-5 py-3">
                          {e.over_privileged ? (
                            <span className="inline-flex items-center rounded-full bg-critical/10 px-2.5 py-0.5 text-xs font-medium text-critical">
                              Over-privileged
                            </span>
                          ) : (
                            <span className="inline-flex items-center rounded-full bg-good/10 px-2.5 py-0.5 text-xs font-medium text-good">
                              Scoped
                            </span>
                          )}
                        </td>
                      </motion.tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          </>
        )}
      </div>
    </>
  );
}

function SummaryPill({
  icon: Icon,
  label,
  value,
  tone,
}: {
  icon: typeof KeyRound;
  label: string;
  value: number;
  tone: "default" | "critical" | "warning";
}) {
  const styles = {
    default: { icon: "text-brand-600", iconBg: "bg-brand-100" },
    critical: { icon: "text-critical", iconBg: "bg-critical/10" },
    warning: { icon: "text-sev-medium-ink", iconBg: "bg-sev-medium/12" },
  }[tone];

  return (
    <Card className="flex items-center gap-3">
      <div className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${styles.iconBg}`}>
        <Icon size={16} className={styles.icon} />
      </div>
      <div>
        <div className="text-xs text-ink-muted">{label}</div>
        <div className="font-display text-xl font-semibold text-ink">{value}</div>
      </div>
    </Card>
  );
}
