import { Link } from "react-router-dom";
import { motion, useScroll, useTransform } from "motion/react";
import type { ReactNode } from "react";
import {
  ArrowRight, Gauge, ShieldAlert, Wrench, ClipboardCheck, MessageSquare,
  KeyRound, Undo2, FileCheck2,
} from "lucide-react";
import { Logo } from "../components/Logo";
import { Reveal } from "../components/Reveal";
import { CountUp } from "../components/CountUp";
import { Button } from "../components/Button";
import { DUR, EASE_OUT, VIEWPORT, cardHover, clipReveal, staggerContainer } from "../lib/motion";

/*
  The front door.

  Everything on this page is a claim the product can actually back up, and each
  one links to the screen that shows it. That constraint is why there are no
  customer logos and no testimonials here: CLARA has no customers, and inventing
  some would be the one thing on a security product's homepage that can't be
  forgiven.

  Structurally it follows the reference: a headline that states the thesis, the
  five surfaces as cards, the mechanism in three steps, deployment options, and
  a footer. The flame ramp is the only saturated colour, and it appears where it
  means something — the severity scale — rather than as decoration.
*/

const SURFACES = [
  {
    icon: Gauge,
    name: "Command Center",
    blurb:
      "Opens with a one-sentence answer to “is anything on fire”, then the posture score, the trend, and the findings that earned their place at the top.",
  },
  {
    icon: ShieldAlert,
    name: "Investigate",
    blurb:
      "Every finding carries its evidence, its blast radius, and the identities that can reach it. Cross-cloud policy comparison sits alongside it.",
  },
  {
    icon: Wrench,
    name: "Act",
    blurb:
      "Simulate the fix, see the exact API calls, approve it. CLARA stores the configuration it replaced, so every change has a way back.",
  },
  {
    icon: ClipboardCheck,
    name: "Prove",
    blurb:
      "CIS AWS, CIS Azure, CIS GCP and ISO 27001 scored per control over the assets in scope — “3 of 5 buckets deny public access”, not a green tick.",
  },
  {
    icon: MessageSquare,
    name: "Ask CLARA",
    blurb:
      "Ask in plain language on any screen. Every number in the answer is computed from findings that exist, and every claim links back to one.",
  },
];

const SEVERITIES = [
  { label: "Low", token: "bg-sev-low", note: "worth knowing" },
  { label: "Medium", token: "bg-sev-medium", note: "fix this sprint" },
  { label: "High", token: "bg-sev-high", note: "fix this week" },
  { label: "Critical", token: "bg-sev-critical", note: "fix today" },
];

const STEPS = [
  {
    icon: KeyRound,
    title: "Connect a role, not a key",
    body:
      "CLARA never takes an access key — a connection stores a role ARN and nothing else. The scanning policy is twenty-two actions, every one of them a read.",
  },
  {
    icon: ShieldAlert,
    title: "Six agents read the account",
    body:
      "Exposure, privilege, cross-cloud policy, compliance, remediation and reporting. Findings keep the same id across scans, so triage survives a re-scan.",
  },
  {
    icon: Undo2,
    title: "You approve, and it can be undone",
    body:
      "Nothing changes without a person. CLARA applies the two fixes that are safe to automate and refuses the five that aren’t — with the reason, not a code.",
  },
];

export default function Landing() {
  return (
    <div className="min-h-screen bg-page text-ink">
      <TopNav />
      <Hero />
      <Surfaces />
      <Ramp />
      <How />
      <Deploy />
      <Foot />
    </div>
  );
}

/* ------------------------------------------------------------------ nav */

function TopNav() {
  // The nav starts flush with the hero and grows a hairline once the page has
  // moved. A border that is there from the first frame divides a page nobody
  // has scrolled yet; one that arrives on scroll explains itself.
  const { scrollY } = useScroll();
  const borderOpacity = useTransform(scrollY, [0, 48], [0, 1]);

  return (
    <header className="sticky top-0 z-30 bg-page/85 backdrop-blur-md">
      <motion.div
        aria-hidden
        style={{ opacity: borderOpacity }}
        className="pointer-events-none absolute inset-x-0 bottom-0 h-px bg-hairline"
      />
      <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-6">
        <Logo />
        <nav className="hidden items-center gap-7 text-[13px] text-ink-secondary md:flex">
          <a href="#surfaces" className="transition-colors hover:text-ink">Product</a>
          <a href="#how" className="transition-colors hover:text-ink">How it works</a>
          <a href="#deploy" className="transition-colors hover:text-ink">Deployment</a>
        </nav>
        <div className="flex items-center gap-2.5">
          <Link
            to="/login"
            className="hidden rounded-md px-3 py-1.5 text-[13px] font-medium text-ink-secondary transition-colors hover:text-ink sm:block"
          >
            Sign in
          </Link>
          <Button variant="primary" size="sm" asChild>
            <Link to="/login">Start scanning</Link>
          </Button>
        </div>
      </div>
    </header>
  );
}

/* ----------------------------------------------------------------- hero */

function Hero() {
  // The ember drifts away and fades as the page scrolls, so the hero recedes
  // instead of sliding out rigidly attached to the text in front of it.
  const { scrollY } = useScroll();
  const emberY = useTransform(scrollY, [0, 600], [0, 120]);
  const emberOpacity = useTransform(scrollY, [0, 500], [1, 0]);

  return (
    <section className="relative overflow-hidden border-b border-hairline">
      {/* The one hero gradient in the app — Raycast's own hex pair, appearing
          exactly once on the page, never repeated as ambient decoration. */}
      <motion.div
        aria-hidden
        style={{
          y: emberY,
          opacity: emberOpacity,
          background: "var(--c-hero-gradient)",
        }}
        className="pointer-events-none absolute -top-44 left-1/2 h-[460px] w-[760px] -translate-x-1/2 animate-ember rounded-full opacity-35 blur-[130px]"
      />
      <div className="relative mx-auto max-w-6xl px-6 pb-20 pt-24 md:pb-28 md:pt-32">
        <motion.p
          initial={{ opacity: 0, y: 8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5 }}
          className="mb-6 inline-flex items-center gap-2 rounded-full border border-hairline bg-surface px-3 py-1 text-[12px] text-ink-secondary"
        >
          <span className="h-1.5 w-1.5 rounded-full bg-sev-high" />
          AWS, Azure and GCP, read by six agents
        </motion.p>

        {/*
          The one piece of theatre on the page: each line is clipped by its own
          wrapper and rises out of it, so the headline appears to come up out of
          the page rather than fade onto it. Two lines, 90ms apart — far enough
          to read as deliberate, close enough not to feel like waiting.

          The clip wrappers need vertical padding: descenders and the flame
          gradient's cap-height sit outside the line box, and without the slack
          the "g" in "language" is sliced off mid-animation.
        */}
        <h1 className="max-w-4xl font-display text-[clamp(38px,7.4vw,76px)] font-semibold leading-[1.02] tracking-[-0.03em]">
          {["Cloud security.", "In plain language."].map((line, i) => (
            <span key={line} className="block overflow-hidden py-[0.06em]">
              <motion.span
                variants={clipReveal}
                initial="hidden"
                animate="show"
                transition={{ duration: 0.85, ease: EASE_OUT, delay: 0.06 + i * 0.09 }}
                className={`block ${i === 1 ? "flame-text" : ""}`}
              >
                {line}
              </motion.span>
            </span>
          ))}
        </h1>

        {/* Everything after the headline arrives as one group, timed to start
            as the second line settles rather than racing it. */}
        <motion.div
          variants={staggerContainer(0.08, 0.5)}
          initial="hidden"
          animate="show"
        >
          <motion.p
            variants={{ hidden: { opacity: 0, y: 12 }, show: { opacity: 1, y: 0 } }}
            transition={{ duration: DUR.base, ease: EASE_OUT }}
            className="mt-7 max-w-xl text-[17px] leading-relaxed text-ink-secondary"
          >
            CLARA reads your AWS, Azure and GCP accounts, tells you what is exposed and who can
            reach it, and — once you approve — fixes it and remembers how to put it back.
          </motion.p>

          <motion.div
            variants={{ hidden: { opacity: 0, y: 12 }, show: { opacity: 1, y: 0 } }}
            transition={{ duration: DUR.base, ease: EASE_OUT }}
            className="mt-9 flex flex-wrap items-center gap-3"
          >
            <Button variant="primary" className="group" asChild>
              <Link to="/login">
                Start scanning
                <ArrowRight size={16} className="transition-transform group-hover:translate-x-0.5" />
              </Link>
            </Button>
            <Button variant="secondary" asChild>
              <a href="#how">See how it works</a>
            </Button>
          </motion.div>
        </motion.div>

        <motion.dl
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          transition={{ duration: 0.7, delay: 0.3 }}
          className="mt-16 grid max-w-3xl grid-cols-2 gap-px overflow-hidden rounded-lg border border-hairline bg-hairline sm:grid-cols-4"
        >
          {[
            [6, "agents per scan"],
            [2, "clouds, one vocabulary"],
            [3, "frameworks scored"],
            [0, "credentials stored"],
          ].map(([n, label]) => (
            <div key={label as string} className="bg-surface px-5 py-4">
              <dt className="font-display text-2xl font-semibold tabular-nums">
                {/* "0 credentials stored" is the most load-bearing number here,
                    and counting to zero is counting to nothing — so it stays a
                    literal while the others tick up. */}
                {n === 0 ? "0" : <CountUp value={n as number} />}
              </dt>
              <dd className="mt-0.5 text-[12.5px] text-ink-muted">{label as string}</dd>
            </div>
          ))}
        </motion.dl>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------- surfaces */

function Surfaces() {
  return (
    <Section id="surfaces" eyebrow="The product" title="Five surfaces, in the order you need them">
      <div className="grid gap-px overflow-hidden rounded-lg border border-hairline bg-hairline md:grid-cols-2 lg:grid-cols-3">
        {SURFACES.map((s, i) => (
          <Reveal key={s.name} as="article" index={i} className="group bg-surface">
            <motion.div
              {...cardHover}
              className="h-full p-7 transition-colors hover:bg-surface-raised"
            >
              <motion.span
                className="block w-fit text-sev-high"
                whileHover={{ rotate: -6, scale: 1.08 }}
                transition={{ duration: DUR.instant, ease: EASE_OUT }}
              >
                <s.icon size={19} strokeWidth={1.8} />
              </motion.span>
              <h3 className="mt-4 font-display text-[17px] font-semibold tracking-tight">{s.name}</h3>
              <p className="mt-2 text-[14px] leading-relaxed text-ink-secondary">{s.blurb}</p>
            </motion.div>
          </Reveal>
        ))}
        <div className="flex flex-col justify-end bg-surface p-7">
          <p className="text-[14px] leading-relaxed text-ink-muted">
            Each one is a step in the analyst’s day, not a feature bucket.
          </p>
          <Link
            to="/login"
            className="mt-4 inline-flex items-center gap-1.5 text-[14px] font-medium text-ink transition-colors hover:text-sev-high"
          >
            Open the console
            <ArrowRight size={15} />
          </Link>
        </div>
      </div>
    </Section>
  );
}

/* ----------------------------------------------------------------- ramp */

function Ramp() {
  return (
    <Section
      eyebrow="Severity"
      title="One scale, everywhere"
      lede="The palette is the severity ramp. Nothing on a CLARA screen is coloured unless it means something, so a page with colour on it is a page that needs you."
    >
      <div className="grid gap-px overflow-hidden rounded-lg border border-hairline bg-hairline sm:grid-cols-2 lg:grid-cols-4">
        {SEVERITIES.map((s, i) => (
          <Reveal key={s.label} index={i} className="bg-surface p-6" y={0}>
            {/* The swatch draws out from its left edge, in ramp order, so the
                four cells read as one scale being laid down rather than four
                independent cards fading in. */}
            <motion.div
              className={`h-1.5 w-12 origin-left rounded-full ${s.token}`}
              initial={{ scaleX: 0 }}
              whileInView={{ scaleX: 1 }}
              viewport={VIEWPORT}
              transition={{ duration: DUR.base, ease: EASE_OUT, delay: 0.1 + i * 0.09 }}
            />
            <div className="mt-4 font-display text-[15px] font-semibold">{s.label}</div>
            <div className="mt-0.5 text-[13px] text-ink-muted">{s.note}</div>
          </Reveal>
        ))}
      </div>
    </Section>
  );
}

/* ------------------------------------------------------------------ how */

function How() {
  return (
    <Section
      id="how"
      eyebrow="How it works"
      title="Read-only by default. Reversible when it isn’t."
    >
      <ol className="grid gap-px overflow-hidden rounded-lg border border-hairline bg-hairline md:grid-cols-3">
        {STEPS.map((step, i) => (
          <Reveal key={step.title} as="li" index={i} className="bg-surface p-7">
            <div className="flex items-center gap-3">
              <span className="font-mono text-[12px] text-ink-muted">0{i + 1}</span>
              {/* The rule draws across before the icon lands — it reads as the
                  step being drawn, which is what a numbered sequence is. */}
              <motion.span
                className="h-px flex-1 origin-left bg-hairline"
                initial={{ scaleX: 0 }}
                whileInView={{ scaleX: 1 }}
                viewport={VIEWPORT}
                transition={{ duration: DUR.slow, ease: EASE_OUT, delay: 0.15 + i * 0.09 }}
              />
              <step.icon size={17} className="text-sev-high" strokeWidth={1.8} />
            </div>
            <h3 className="mt-5 font-display text-[16px] font-semibold tracking-tight">{step.title}</h3>
            <p className="mt-2 text-[14px] leading-relaxed text-ink-secondary">{step.body}</p>
          </Reveal>
        ))}
      </ol>

      <div className="mt-px grid gap-px overflow-hidden rounded-lg border border-hairline bg-hairline sm:grid-cols-3">
        {[
          ["Every claim cites a finding", "Numbers in an answer are computed, never generated."],
          ["Triage survives a re-scan", "A finding's id comes from the account, resource and rule."],
          ["Nothing runs unattended", "There is no service path to execution — only an approval."],
        ].map(([title, body], i) => (
          <Reveal key={title} index={i} className="bg-surface px-6 py-5">
            <FileCheck2 size={15} className="text-ink-muted" strokeWidth={1.8} />
            <div className="mt-3 text-[13.5px] font-medium">{title}</div>
            <div className="mt-1 text-[13px] leading-relaxed text-ink-muted">{body}</div>
          </Reveal>
        ))}
      </div>
    </Section>
  );
}

/* --------------------------------------------------------------- deploy */

function Deploy() {
  return (
    <Section id="deploy" eyebrow="Deployment" title="It runs where your accounts are">
      <div className="grid gap-px overflow-hidden rounded-lg border border-hairline bg-hairline md:grid-cols-3">
        {[
          {
            name: "Sandbox estate",
            body: "A seeded multi-cloud tenant committed to the repository. No account, no credentials, same numbers on every machine.",
            cta: "Sign in and look around",
          },
          {
            name: "Your own accounts",
            body: "A read-only role in AWS, a service principal in Azure or read-only credentials in GCP, plus a narrow write grant if you want CLARA to apply fixes.",
            cta: "Read the setup guide",
          },
          {
            name: "Self-hosted",
            body: "docker compose up brings the API, the database and the console up behind one origin. Nothing leaves your infrastructure.",
            cta: "See the README",
          },
        ].map((d, i) => (
          <Reveal key={d.name} index={i} className="flex flex-col bg-surface p-7">
            <h3 className="font-display text-[16px] font-semibold tracking-tight">{d.name}</h3>
            <p className="mt-2 flex-1 text-[14px] leading-relaxed text-ink-secondary">{d.body}</p>
            <span className="mt-5 text-[13px] text-ink-muted">{d.cta}</span>
          </Reveal>
        ))}
      </div>
    </Section>
  );
}

/* --------------------------------------------------------------- footer */

function Foot() {
  return (
    <footer className="border-t border-hairline">
      <div className="mx-auto max-w-6xl px-6 py-14">
        <div className="flex flex-wrap items-end justify-between gap-8">
          <div>
            <Logo />
            <p className="mt-4 max-w-sm text-[13.5px] leading-relaxed text-ink-muted">
              Cloud Language-driven Automated Reasoning Agent. A multi-cloud security
              copilot for AWS, Azure and GCP.
            </p>
          </div>
          <Button variant="secondary" className="group" asChild>
            <Link to="/login">
              Start scanning
              <ArrowRight size={15} className="transition-transform group-hover:translate-x-0.5" />
            </Link>
          </Button>
        </div>
        {/* The ramp drawn once, as a line — the last thing the page says. */}
        <motion.div
          className="mt-10 h-px w-40 origin-left flame-rule"
          initial={{ scaleX: 0 }}
          whileInView={{ scaleX: 1 }}
          viewport={VIEWPORT}
          transition={{ duration: 0.9, ease: EASE_OUT }}
        />
        <p className="mt-6 text-[12.5px] text-ink-muted">
          Capstone project · CIS AWS · CIS Azure · CIS GCP · ISO 27001
        </p>
      </div>
    </footer>
  );
}

/* -------------------------------------------------------------- helpers */

function Section({
  id,
  eyebrow,
  title,
  lede,
  children,
}: {
  id?: string;
  eyebrow: string;
  title: string;
  lede?: string;
  children: ReactNode;
}) {
  return (
    <section id={id} className="border-b border-hairline">
      <div className="mx-auto max-w-6xl px-6 py-20 md:py-24">
        <Reveal>
          <p className="mb-4 text-[11.5px] font-semibold uppercase tracking-[0.14em] text-ink-muted">
            {eyebrow}
          </p>
          <h2 className="max-w-2xl font-display text-[clamp(26px,3.6vw,40px)] font-semibold leading-[1.1] tracking-[-0.025em]">
            {title}
          </h2>
          {lede && <p className="mt-4 max-w-xl text-[15px] leading-relaxed text-ink-secondary">{lede}</p>}
        </Reveal>
        <div className="mt-11">{children}</div>
      </div>
    </section>
  );
}
