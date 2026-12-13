import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { motion } from "motion/react";
import { LogoMark } from "../components/Logo";
import { Button } from "../components/Button";
import { ShieldCheck, Network, Wrench, ArrowRight } from "lucide-react";
import { EASE_OUT, fadeUp, staggerContainer } from "../lib/motion";
import { useSession } from "../lib/session";
import { ApiError } from "../lib/api";

export default function Login() {
  const [email, setEmail] = useState("analyst@clara.demo");
  const [password, setPassword] = useState("clara1234");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const navigate = useNavigate();
  const { signIn } = useSession();

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const user = await signIn(email, password);
      // The server tells us whether anything is connected — the client never guesses.
      navigate(user.has_connections ? "/" : "/connect");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Something went wrong signing in.");
      setSubmitting(false);
    }
  }

  return (
    <div className="grid min-h-screen grid-cols-1 lg:grid-cols-[minmax(0,480px)_1fr] bg-surface">
      {/* Brand panel */}
      <div className="bg-noise relative hidden flex-col justify-between overflow-hidden bg-nav-bg p-12 text-nav-ink lg:flex">
        <motion.div
          initial={{ opacity: 0, y: -8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, ease: EASE_OUT }}
          className="relative z-10"
        >
          <Link to="/welcome" className="flex w-fit items-center gap-2.5">
            <LogoMark />
            <span className="font-display text-lg font-semibold tracking-tight">CLARA</span>
          </Link>
        </motion.div>

        <motion.div
          variants={staggerContainer(0.09, 0.15)}
          initial="hidden"
          animate="show"
          className="relative z-10 max-w-sm"
        >
          <motion.h1
            variants={fadeUp}
            className="font-display text-[2.15rem] font-semibold leading-[1.15] tracking-tight"
          >
            AI security copilot for multi-cloud environments.
          </motion.h1>
          <motion.p variants={fadeUp} className="mt-4 text-sm leading-relaxed text-nav-ink-muted">
            Ask about your cloud posture in plain language. CLARA coordinates specialized
            agents to detect risk, check compliance, and recommend fixes across AWS, Azure and GCP.
          </motion.p>

          <div className="mt-10 flex flex-col gap-5">
            <Feature icon={ShieldCheck} title="Detect & explain risk" desc="Threat and RBAC agents flag misconfigurations in plain English." />
            <Feature icon={Network} title="Cross-cloud policy" desc="Normalized AWS ↔ Azure ↔ GCP comparisons via a curated mapping table." />
            <Feature icon={Wrench} title="Approval-gated remediation" desc="Simulate a fix, then apply it — and CLARA keeps what it replaced, so it can be undone." />
          </div>
        </motion.div>

        <motion.p
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          transition={{ delay: 0.6, duration: 0.6 }}
          className="relative z-10 text-xs text-nav-ink-muted"
        >
          © 2026 CLARA. Prototype build — not a certified security product.
        </motion.p>
      </div>

      {/* Form panel */}
      <div className="flex items-center justify-center p-6">
        <motion.div
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5, ease: EASE_OUT }}
          className="w-full max-w-sm"
        >
          <div className="mb-8 flex items-center gap-2.5 lg:hidden">
            <LogoMark />
            <span className="font-display text-lg font-semibold tracking-tight text-ink">CLARA</span>
          </div>

          <h2 className="font-display text-2xl font-semibold tracking-tight text-ink">Sign in</h2>
          <p className="mt-1.5 text-sm text-ink-secondary">Welcome back. Enter your credentials to continue.</p>

          <form onSubmit={handleSubmit} className="mt-8 flex flex-col gap-4">
            <Field label="Email address">
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="w-full rounded-lg border border-hairline bg-surface-raised px-3.5 py-2.5 text-sm text-ink outline-none transition-all duration-150 focus:border-brand-500 focus:ring-2 focus:ring-baseline"
              />
            </Field>
            <Field label="Password">
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full rounded-lg border border-hairline bg-surface-raised px-3.5 py-2.5 text-sm text-ink outline-none transition-all duration-150 focus:border-brand-500 focus:ring-2 focus:ring-baseline"
              />
            </Field>

            <div className="flex items-center justify-between text-sm">
              <label className="flex items-center gap-2 text-ink-secondary">
                <input type="checkbox" defaultChecked className="h-3.5 w-3.5 rounded border-hairline accent-sev-high" />
                Remember me
              </label>
              <a href="#" className="font-medium text-brand-600 transition-colors hover:text-brand-700">
                Forgot password?
              </a>
            </div>

            {error && (
              <div
                role="alert"
                className="rounded-lg border border-critical/25 bg-critical/5 px-3.5 py-2.5 text-sm text-critical"
              >
                {error}
              </div>
            )}

            <Button
              type="submit"
              loading={submitting}
              className="group mt-2 w-full"
              iconTrailing={<ArrowRight size={15} className="transition-transform duration-200 group-hover:translate-x-0.5" />}
            >
              Sign in
            </Button>
          </form>

          <p className="mt-6 text-center text-xs text-ink-muted">
            The sandbox analyst is pre-filled and already has two sandbox accounts connected.
            Register a new account to see the first-run flow instead.
          </p>
        </motion.div>
      </div>
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="flex flex-col gap-1.5">
      <span className="text-xs font-medium text-ink-secondary">{label}</span>
      {children}
    </label>
  );
}

function Feature({ icon: Icon, title, desc }: { icon: typeof ShieldCheck; title: string; desc: string }) {
  return (
    <motion.div variants={fadeUp} className="flex items-start gap-3">
      <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-nav-border bg-nav-bg-raised">
        <Icon size={16} className="text-brand-300" strokeWidth={2} />
      </div>
      <div>
        <div className="text-sm font-medium text-nav-ink">{title}</div>
        <div className="mt-0.5 text-xs text-nav-ink-muted">{desc}</div>
      </div>
    </motion.div>
  );
}
