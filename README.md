# CLARA

**C**loud **L**anguage-driven **A**utomated **R**easoning **A**gent — an AI security copilot for AWS, Azure and GCP.

CLARA answers one question for a security analyst: *is anything on fire right now, and what do I do about it.* It scans connected cloud accounts, explains what it found in plain language, and proposes fixes that a human approves before anything runs.

Built as my B.E. capstone project.

## Key features

- **Multi-cloud scanning**: AWS, Azure and GCP connectors, each in live or sandbox mode (`backend/app/connectors/`).
- **Six specialised agents** for threats, compliance, policy, RBAC, remediation and reports, coordinated by an orchestrator that scores posture and routes questions.
- **Human-approved remediation**: proposed fixes run only after approval. Every applied change is recorded with the exact API calls and can be rolled back (`backend/app/remediation/`).
- **Ask CLARA chat**: a deterministic keyword router by default, with optional Gemini or Anthropic models that may only use real findings.
- **Analyst UI**: Command Center, Investigate, Act, Compliance, RBAC, Policy Management, Reports, Audit Trail, Execution History and Cloud Connections screens, in dark and light themes.
- **Least-privilege deployment**: AWS IAM policies and GCP custom roles in `deploy/`. CLARA never stores cloud credentials.
- **One-command run** with Docker Compose (Postgres + FastAPI + nginx-served React).

## Tech stack

| Layer | Tech |
|---|---|
| Frontend | React 19, TypeScript, Vite, Tailwind CSS 4, React Router, Recharts, Motion |
| Backend | Python 3.11, FastAPI, Uvicorn, SQLAlchemy, PostgreSQL 16 |
| Cloud SDKs | boto3 (AWS), Azure SDK, Google Cloud client libraries |
| AI (optional) | Google Gemini, Anthropic Claude |
| Infra / CI | Docker, Docker Compose, nginx, GitHub Actions, pytest, Playwright scripts |

## Screenshots

<!-- Run `node scripts/shots.js`, then copy the images you want into docs/screenshots/ -->
![Command Center](docs/screenshots/command-center.png)
![Investigate](docs/screenshots/investigate.png)
![Act / remediation](docs/screenshots/act.png)

## Run it

```bash
cp .env.example .env      # then change CLARA_SECRET_KEY
docker compose up
```

Docker Desktop has to be running first, or you'll get "cannot connect to the Docker API".

- App: http://localhost:8080
- API: http://localhost:8000/api/health · docs at http://localhost:8000/docs
- First boot seeds a sandbox analyst (`analyst@clara.demo` / `clara1234`) and three sandbox accounts (AWS, Azure, GCP), then runs one scan, so the app is usable immediately. Set `CLARA_SKIP_DEMO_SEED=1` to start empty.
- **Cloud connections → Reset sandbox** puts the sandbox estate back to the seed after you have applied fixes. That is handy before every rehearsal. Live accounts are never touched.

### Without Docker

You need Python 3.11+ and Node 20+. The API and the frontend run in separate
terminals; leave both open.

```bash
# Terminal 1 — the API on :8000
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python -m uvicorn app.main:app --reload --port 8000

# Terminal 2 — the frontend on :5173, proxying /api to the API
cd frontend
npm install
npm run dev
```

Then open http://localhost:5173.

**On Windows**, use PowerShell and note three differences: chain commands with
`;` rather than `&&` (PowerShell 5.1 has no `&&`), activate the environment with
`.\.venv\Scripts\Activate.ps1` (and if that's blocked, run
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first), and don't
create a `.env` unless you're using Docker — see the note in `.env.example`.
`scripts\run.ps1` does the whole thing for you.

## Tests

```bash
cd backend && python -m pytest tests/ -q     # 188 tests, incl. the live AWS path against moto and Azure/GCP against fakes
cd frontend && npm run build                 # typecheck + build
```

## How it fits together

```
React (M1)  ──REST, contract 1──▶  Orchestrator + 6 agents (M2)
                                            │
                                   contract 2 │
                                            ▼
                                   Connectors (M3)  ──▶  AWS / Azure / GCP (each live or sandbox)
```

```mermaid
flowchart LR
    U[Analyst browser] --> W[web: nginx + React<br/>:8080]
    W -- /api --> A[api: FastAPI<br/>:8000]
    A --> O[Orchestrator]
    O --> AG[6 agents<br/>threat · compliance · policy<br/>RBAC · remediation · report]
    AG --> C[Connectors]
    C --> AWS[(AWS)]
    C --> AZ[(Azure)]
    C --> GCP[(GCP)]
    C --> S[(Sandbox seed)]
    A --> DB[(PostgreSQL 16)]
    A -. optional .-> LLM[Gemini / Claude]
```

The two contracts in `contracts/` are what let three people build in parallel. Changing either needs approval from all three — CI flags any PR that touches them.

- `contracts/api.md` — every REST response shape. The frontend's types come from here.
- `contracts/connector.md` — the interface agents consume. No agent imports a cloud SDK; there is a test that checks.

## Layout

```
backend/app/agents/       the six agents and their rule catalogue
backend/app/orchestrator  scanning, scoring, and question routing
backend/app/connectors/   contract 2, the live AWS connector, the sandbox one
backend/app/remediation/  the only code that changes a cloud account
backend/app/routers/      the HTTP surface
deploy/iam/               the two least-privilege AWS policies a live connection needs
deploy/gcp/               the two GCP custom roles (scan, remediate)
frontend/src/             React app: Command Center, Investigate, Act, Prove
seed/demo-tenant.json     the shared sandbox estate — committed so we all see the same numbers
contracts/                the seams between the three tracks
docs/                     blueprint, team plan, build log, and the AWS setup guide
scripts/lab.py            builds and destroys a practice estate in a real account
scripts/shots.js          screenshots every screen in both themes
scripts/motion.js         records the motion, which a screenshot cannot show
scripts/                  Playwright walkthroughs that verify the whole stack
```

## Connecting a real AWS account

Out of the box CLARA runs in sandbox mode against the seeded estate in `seed/demo-tenant.json`, which needs no cloud account and no credentials. To point it at real infrastructure, follow [`docs/aws-setup.md`](docs/aws-setup.md) — it walks through creating a throwaway account, the two least-privilege roles CLARA uses (`deploy/iam/*.json`), and `scripts/lab.py`, which creates a small deliberately-misconfigured estate so there is something real to find, and removes it again with one command.

Live mode differs from sandbox mode in exactly two ways worth knowing:

- Scanning reads your account through a role you create. Every action in `deploy/iam/clara-scan-policy.json` is a read.
- Remediation really changes things. CLARA applies a live fix for every rule that has one — blocking a public bucket, revoking a `0.0.0.0/0` ingress rule, enabling default encryption on a bucket, narrowing a wildcard IAM grant, requiring MFA, and deactivating a stale identity's access keys. Two things are still refused, for reasons that don't change: encryption on an existing RDS instance or EBS volume needs a rebuild, not a toggle, and CLARA will never enforce MFA on the identity its own live connection is authenticating as, since that would revoke the very credentials making the change. Each applied change is listed under **Act → Execution history** with the exact API calls it made and a button that puts the account back. Applying the newer fixes against a live account needs `deploy/iam/clara-remediate-policy.json` attached to the role you created — it now covers the wider set of actions.

## Connecting a real GCP project

[`docs/gcp-setup.md`](docs/gcp-setup.md) is the GCP version of the AWS guide. A live connection
carries only the **project ID**. The deployment authenticates as itself with
`GOOGLE_APPLICATION_CREDENTIALS`, pointing at a file in `./secrets/` (gitignored and mounted
read-only), or with gcloud's application-default login when the backend runs directly.

CLARA scans the following:
- Cloud Storage buckets;
- VPC firewall rules;
- Cloud SQL instances;
- the project IAM policy.

It has two live fixes, both reversible:
- removing `allUsers` from a public bucket and enforcing public access prevention;
- disabling a firewall rule that is open to the internet on a management port.

A public Cloud SQL instance and identity grants are refused with a reason. The GCP path is tested
against fakes of Google's API clients, not yet against a real project.

## Turning on the Ask CLARA model (optional)

CLARA answers questions without any model configured, and that is the
default: a keyword router picks an agent and returns a deterministic,
templated sentence. Adding a key switches Ask CLARA to a real conversational
assistant instead — one that can greet, follow up ("solutiion?", "and the
bucket too?"), and answer "how do I..." questions about CLARA itself, not
just recite findings.

Put your key in `backend/.env` (never in a command you might paste somewhere):

```bash
LLM_PROVIDER=gemini
GEMINI_API_KEY=your-key-here
```

Restart the API. `LLM_PROVIDER=anthropic` with `ANTHROPIC_API_KEY` works the
same way.

**Backup keys.** A free-tier Gemini key runs out. You can list spares, comma-separated:

```bash
GEMINI_API_KEYS=second-key,third-key
```

When a key answers "out of quota" (429) or is refused as invalid or expired, the next key takes
over on the same request. The spent key then sits out for 15 minutes, or a day if it was invalid.
Other failures aren't retried on more keys, because they would fail the same way on every key.
Those include a retired model name, a timeout and a safety block.

**Organisation** shows how many keys are set and how many are resting, never the keys
themselves. See `backend/app/gemini_keys.py`.

**What the model is and isn't allowed to do.** Ask CLARA hands the model the
analyst's real security context as JSON — posture score, open findings,
compliance scores, proposed remediations — plus a static description of
CLARA's own screens, and lets it compose the reply. It's told, and only
allowed, to use that data: it can't invent a resource, a count, a compliance
score, or a screen that doesn't exist. If the configured model is rate
limited or retired, one retry against a sibling model runs automatically
before giving up. Any failure that isn't recovered this way — no key, a
timeout, a quota error on both models, a safety block — falls back to the
fully deterministic router instead of breaking chat. See
`backend/app/chat_llm.py` and its tests.

A second, narrower model use predates this: **phrasing**, which only ever
rewrites the wording of a sentence the orchestrator already computed, and
discards the rewrite outright if a single number in it changes. It runs
automatically whenever a provider is configured and the conversational path
above isn't available for some reason. See `backend/app/phrasing.py`.

## If it won't start (Windows)

Every one of these is something a person on this team actually hit.

| What you see | Why | Fix |
|---|---|---|
| `The token '&&' is not a valid statement separator` | PowerShell 5.1 has no `&&` | Run the commands one line at a time, or chain with `;` |
| `unzip is not recognized` | No `unzip` on Windows | `Expand-Archive -Path clara.zip -DestinationPath $HOME\clara-project` |
| `cannot connect to the Docker API` | Docker Desktop isn't running | Start Docker Desktop and wait for "Engine running", or skip Docker and run the two halves directly |
| `uvicorn is not recognized` | The venv never activated, so pip installed into system Python whose Scripts folder isn't on PATH | `python -m uvicorn app.main:app --reload --port 8000` — the module form always works |
| `could not translate host name "db"` | A `.env` copied for Docker points at the compose Postgres container | Delete `.env` for local runs; Compose sets that variable itself |
| `npm is not recognized` right after installing Node | PATH only updates in *new* terminals | Open a fresh PowerShell, or refresh in place: `$env:Path = [Environment]::GetEnvironmentVariable("Path","Machine") + ";" + [Environment]::GetEnvironmentVariable("Path","User")` |
| `npm.ps1 cannot be loaded because running scripts is disabled` | Execution policy blocks npm's PowerShell wrapper | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, or use `npm.cmd` |
| `Something broke on our side (reference abc12345)` | An unhandled server error | Search the API window's output for that reference — the full traceback is logged against it |

`scripts\run.ps1` handles all of these for you.

## The look

A dark console, built on how dark interfaces have to work rather than on inverting a light one. Four decisions carry it, and each corrects something an earlier pass got wrong:

- **True grey, not black.** The base is `#101013`. Pure black under near-white text causes halation — the text appears to bleed — and it's why a black dashboard is tiring after twenty minutes.
- **Elevation is lightness, not shadow.** Each level is ~4% lighter than the one beneath: page → surface → raised → overlay. A drop shadow is the worst depth cue on a dark ground because there's nothing darker to cast onto, which is precisely why an earlier card hover was invisible. Borders divide regions now — a sidebar from a workspace — rather than drawing a box around every card.
- **One saturated accent.** Flame orange belongs to the primary action and nothing else, so the single coloured button on a screen is unmissable.
- **Semantic colour desaturated for dark.** The severity ramp sits *on* the surface instead of popping off it; a pure red critical on near-black vibrates and reads as a rendering fault rather than as data.

The severity ramp is still the only saturated colour in the content, so a page with colour on it is a page that needs you, and the logo is those four steps clipped to a shield.

Everything lives in `frontend/src/index.css`. Colours are declared once per theme as `--c-*` source variables and mapped into Tailwind's `@theme` as `--color-*`, so a component never names a hex value and a token is never half-themed. Dark is the default; light arrives from the OS preference or the toggle in the topbar (`lib/theme.tsx` — three states, because "system" has to stamp nothing).

Motion is a token too, declared once in `frontend/src/lib/motion.ts`: one ease for everything that enters, two travel distances (6px micro, 14px reveals), four named durations, and a capped stagger so a 26-row list arrives as a wave rather than a queue. `<MotionConfig reducedMotion="user">` wraps the app — the `prefers-reduced-motion` block in the CSS only ever disabled CSS animations, and everything driven by JavaScript ignored it until that prop went in.

`/welcome` is the public landing page. Everything on it is a claim the product can back up, and each links to the screen that proves it — which is why there are no customer logos or testimonials: CLARA has no customers, and inventing some is the one thing a security product's homepage can't do.

```bash
node scripts/shots.js          # every screen, both themes, into shots/
node scripts/motion.js         # records the motion, which a screenshot cannot show
```

Those exist because a restyle is the one change unit tests can't check — a green build means the classes compile, not that anything is legible. `shots.js` fails on any console error or 5xx, and it catches the two bugs that only show up in a picture: a colour defined in one theme and not the other, and contrast that collapses when the ground flips.

## Things worth knowing before you change something

**Findings have stable ids.** A finding's id comes from the account, resource and rule that produced it, not a database row. That is what makes an analyst's "acknowledged" survive the next scan. Don't replace it with a sequence.

**Nullable connector fields are load-bearing.** `encrypted`, `mfa_enabled` and `last_used_days_ago` are three-valued: `False` means "checked, it isn't"; `None` means "the concept doesn't apply here". Returning `False` where you mean `None` produces confident false findings.

**Nothing is claimed that didn't happen.** A live connector raises rather than falling back to sandbox data. A live fix really changes AWS and records the configuration it replaced; a sandbox fix mutates the sandbox estate and says "simulated" in the response and the audit trail. The two are never reported in the same words.

**CLARA never stores cloud credentials.** A live AWS connection carries a role ARN; the deployment's own IAM identity assumes it. Posting access keys to `/api/connections` is rejected.

**The LLM never invents a finding.** Findings and every number in a chat reply are computed deterministically. The LLM layer may only rephrase, which is why routing and phrasing are separate steps.

## What's left

What's left:
1. A first run against a real GCP project. `docs/gcp-setup.md` walks through it.
2. A live Azure fix and undo against a real subscription.
3. A timed rehearsal of the demo.

AWS has been scanned, fixed and rolled back live. Every screen is built.

The three-track split (`docs/team-plan.html`) describes how the codebase was originally divided, and the seams it produced — the two contracts in `contracts/` — are still what hold the architecture together. The build itself is now carried by one person.

## Author

Kirankumar M Patil — [linkedin.com/in/kiran-k-patil](https://linkedin.com/in/kiran-k-patil)
