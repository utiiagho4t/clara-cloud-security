import { motion } from "motion/react";
import { Cloud, KeyRound, Database, Sparkles } from "lucide-react";
import { Link } from "react-router-dom";
import { Topbar } from "../components/Topbar";
import { Card } from "../components/Card";
import { ErrorPanel, LoadingPanel } from "../components/States";
import { api } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { staggerContainer, fadeUp } from "../lib/motion";

/*
  What this deployment is actually running.

  The screen exists to answer a question that comes up in every walkthrough — "is
  that the real thing or the sandbox estate, and is a model involved?" — from the
  server's own configuration rather than from what someone remembers setting.

  It shows no secret and cannot: `GET /api/settings` reports whether a key is
  present, never what it is, so there is no field on this page a credential
  could travel in even by mistake.
*/

export default function Organisation() {
  const { data, error, loading, reload } = useAsync(() => api.settings());

  return (
    <>
      <Topbar
        title="Organisation"
        subtitle="Who you are signed in as, and what this deployment has turned on."
      />

      <div className="flex flex-col gap-4 px-8 py-6">
        {loading && <LoadingPanel rows={4} label="Reading the deployment" />}
        {error && <ErrorPanel error={error} onRetry={reload} />}

        {!loading && !error && data && (
          <motion.div variants={staggerContainer(0.07)} initial="hidden" animate="show" className="flex flex-col gap-4">
            {/* Who */}
            <motion.div variants={fadeUp}>
              <Card className="flex flex-wrap items-center gap-5">
                <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-full bg-overlay text-sm font-semibold text-ink">
                  {data.user.full_name
                    .split(" ")
                    .map((p) => p[0])
                    .join("")
                    .slice(0, 2)}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="font-display text-[17px] font-semibold text-ink">{data.user.full_name}</div>
                  <div className="mt-0.5 text-sm text-ink-secondary">{data.user.email}</div>
                </div>
                <span className="rounded-full bg-ink/5 px-3 py-1 text-xs font-medium capitalize text-ink-secondary">
                  {data.user.role.replace("_", " ")}
                </span>
              </Card>
            </motion.div>

            {/* Connected accounts */}
            <motion.div variants={fadeUp}>
              <Card className="flex flex-col gap-4">
                <Head icon={Cloud} title="Connected accounts" />
                <div className="flex flex-wrap gap-8">
                  <Stat label="Total" value={data.connections.total} />
                  <Stat label="Live" value={data.connections.live} tone={data.connections.live ? "good" : "muted"} />
                  <Stat label="Sandbox" value={data.connections.demo} />
                </div>
                <p className="text-[13px] leading-relaxed text-ink-secondary">
                  {data.connections.live > 0
                    ? "A live connection reads a real cloud account through a role it assumes. CLARA stores the role ARN and no credential."
                    : "Everything connected is in sandbox mode, reading the seeded estate committed to the repository. Add a live connection to scan a real account."}{" "}
                  <Link to="/settings/connections" className="font-medium text-brand-500 hover:text-brand-600">
                    Manage connections
                  </Link>
                </p>
              </Card>
            </motion.div>

            {/* The phrasing layer */}
            <motion.div variants={fadeUp}>
              <Card className="flex flex-col gap-4">
                <Head icon={Sparkles} title="Language model" />
                <div className="flex flex-wrap items-center gap-3">
                  <span
                    className={`inline-flex items-center gap-2 rounded-full px-3 py-1 text-xs font-medium ${
                      data.deployment.phrasing.active
                        ? "bg-good/10 text-good"
                        : "bg-ink/5 text-ink-secondary"
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        data.deployment.phrasing.active ? "bg-good" : "bg-ink-muted"
                      }`}
                    />
                    {data.deployment.phrasing.active ? "Phrasing layer on" : "Fully deterministic"}
                  </span>
                  {data.deployment.phrasing.model && (
                    <code className="font-mono text-xs text-ink-muted">{data.deployment.phrasing.model}</code>
                  )}
                  {(data.deployment.phrasing.keys_configured ?? 0) > 1 && (
                    <span className="text-xs text-ink-muted">
                      {data.deployment.phrasing.keys_configured} keys, rotating
                      {data.deployment.phrasing.keys_resting
                        ? ` · ${data.deployment.phrasing.keys_resting} out of quota for now`
                        : ""}
                    </span>
                  )}
                </div>

                <p className="max-w-2xl text-[13px] leading-relaxed text-ink-secondary">
                  {data.deployment.phrasing.active
                    ? "A model rewrites the wording of replies the orchestrator has already computed. It never decides what a reply says, never sees the citations, and any rewrite that changes a number is discarded."
                    : provider(data.deployment.phrasing) === "misconfigured"
                      ? `${data.deployment.phrasing.provider} is selected but no API key is set, so replies stay deterministic. Set the key in backend/.env and restart.`
                      : "No model is configured. Every reply, number and citation is computed in Python — which is the default, because CLARA has to work with no model at all."}
                </p>
              </Card>
            </motion.div>

            {/* Deployment facts */}
            <motion.div variants={fadeUp}>
              <Card className="flex flex-col gap-4">
                <Head icon={Database} title="Deployment" />
                <dl className="grid gap-x-8 gap-y-4 sm:grid-cols-2 lg:grid-cols-3">
                  <Fact label="Database" value={data.deployment.database} />
                  <Fact label="Default AWS region" value={data.deployment.aws_region} />
                  <Fact label="Azure" value={`${data.deployment.azure_mode} only`} />
                  <Fact label="GCP" value={`${data.deployment.gcp_mode} only`} />
                </dl>
              </Card>
            </motion.div>

            {/* The standing promise, stated where someone can check it */}
            <motion.div variants={fadeUp}>
              <Card flat className="flex gap-3.5">
                <KeyRound size={16} className="mt-0.5 shrink-0 text-ink-muted" strokeWidth={1.8} />
                <p className="text-[13px] leading-relaxed text-ink-secondary">
                  <span className="font-medium text-ink">No credential is stored or shown anywhere in CLARA.</span>{" "}
                  A live AWS connection carries a role ARN; posting access keys to the API is rejected. This page
                  reports whether a model key is present, never what it is.
                </p>
              </Card>
            </motion.div>
          </motion.div>
        )}
      </div>
    </>
  );
}

/** A provider chosen with no key behind it is a distinct state from no provider
 *  at all — and it is the one that looks like the feature being broken. */
function provider(p: { provider: string; key_configured: boolean }): "off" | "misconfigured" | "on" {
  if (p.provider === "none") return "off";
  return p.key_configured ? "on" : "misconfigured";
}

function Head({ icon: Icon, title }: { icon: typeof Cloud; title: string }) {
  return (
    <div className="flex items-center gap-2.5">
      <Icon size={15} className="text-ink-muted" strokeWidth={1.9} />
      <h2 className="font-display text-[15px] font-semibold text-ink">{title}</h2>
    </div>
  );
}

function Stat({ label, value, tone = "default" }: { label: string; value: number; tone?: "default" | "good" | "muted" }) {
  return (
    <div className="flex flex-col gap-1">
      <span className="text-[11px] font-medium uppercase tracking-wider text-ink-muted">{label}</span>
      <span
        className={`font-display text-2xl font-semibold tabular-nums ${
          tone === "good" ? "text-good" : tone === "muted" ? "text-ink-muted" : "text-ink"
        }`}
      >
        {value}
      </span>
    </div>
  );
}

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-col gap-1">
      <dt className="text-[11px] font-medium uppercase tracking-wider text-ink-muted">{label}</dt>
      <dd className="font-mono text-[13px] text-ink">{value}</dd>
    </div>
  );
}

