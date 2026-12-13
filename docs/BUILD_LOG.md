# CLARA build progress

## Team assignment
Vijay = **M1 · Surface** (product & frontend) and currently also driving **M2 · Brain** (agents & orchestration). M3 (Plumbing — connectors, auth, deploy) unassigned.
See `claude/CLARA_Team_Plan.md` for the split, sprint schedule and repo rules.

---

## Sprint 0 — Foundations

**Contract 1 written and frozen:** `contracts/api.md`.
Shared enums, the `Finding` and `Connection` objects, and the response shape of every endpoint the five surfaces consume, plus a shared error shape.

Decisions baked in:
- Every list response is a named array inside an object, so pagination can be added without breaking callers.
- `user.has_connections` is a server fact — the client never guesses whether to show onboarding.
- `POST /api/scans` returns a fixed five-step list so the scanning UI can render all rows immediately and just update statuses.
- `POST /api/chat` returns `cited_finding_ids` — every claim links back to a real finding.
- Remediation always requires human approval; no endpoint executes without one.

**Contract 2 drafted:** `contracts/connector.md` — see the M2 section below. Needs M3's approval to freeze.

**Still needed in S0:** CI skeleton and `docker compose up` working on all three machines (M3).

---

## Sprint 1 — Thin slice, M1 · Surface (DONE)

Frontend rebuilt around the blueprint IA. Flat 14-item sidebar replaced with five surfaces:
Command Center · Investigate (Findings, Policy comparison, Identities) · Act · Prove · Settings, with **Ask CLARA** as a persistent slide-over panel on every screen (⌘K), deliberately not a nav item.

Built: `lib/session.tsx` (session + onboarding state typed from contract 1, no browser storage), `Login` (branches on `has_connections`, plus a demo-workspace path for the returning-user branch), `OnboardingShell`, `ConnectCloud`, `Scanning` (five-step live progress, counter counting up, auto-advance), `CommandCenter` (opens with a one-sentence answer to "is anything on fire"), `Investigate` (filterable list, expandable detail), `Connections`, `AskClara`. `AppShell` guards in journey order: no user → `/login`; no connections → `/connect`.

Removed as superseded: `Dashboard.tsx`, `CloudProviders.tsx`, `PolicyAnalysis.tsx`. `PolicyManagement` and `RBAC` kept and remapped under Investigate.

Verified with Playwright driving the whole journey headlessly (`flow.js`, nine screenshots). Typecheck and build clean. Single-file standalone preview at `frontend/dist-preview/index.html`.

---

## Sprint 0 / 1 — the Brain (M2: DONE)

**Contract 2 drafted:** `contracts/connector.md` + `backend/app/connectors/base.py`.
The `Connector` protocol plus `NormalizedResource` / `NormalizedIdentity`. One instance = one account. Needs M3's approval to freeze.

Three decisions worth knowing:
- **Nullable fields are load-bearing.** `encrypted`, `mfa_enabled` and `last_used_days_ago` are three-valued: `False` means "checked, it isn't"; `None` means "the concept doesn't apply here". Agents branch on the difference so an encryption rule never fires on a security group and a stale-identity rule never fires on unknown data. Tested.
- **A live connector never falls back to demo data.** It raises `ConnectorError`; the orchestrator marks that account's step failed and scans the rest. The old `aws_connector.py` did fall back silently — that's the bug this rule exists to prevent.
- **No agent imports a cloud SDK.** There's a test that greps for it.

### The analysis layer, rebuilt

- `app/agents/base.py` — `Finding`, `Rule`, `ScanContext`, `AccountSnapshot`.
  - **Findings have stable ids**: `sha1(account_ref|resource_id|rule_key)`. The same problem keeps the same id across scans, so an analyst's "acknowledged" survives a re-scan instead of being wiped and reopened. The old code deleted every finding on each scan.
  - **Rules are data, not prose.** Each rule declares the framework controls it fails, its remediation steps, and whether the fix is reversible. Compliance and remediation read that structure instead of string-matching on finding titles.
- `app/agents/threat_agent.py` — public exposure, unencrypted at rest, open management ports. Public exposure is critical on data-bearing resources, high on perimeter ones.
- `app/agents/rbac_agent.py` — over-privileged, missing MFA, stale identities. Severity is contextual: a wildcard grant used two days ago is critical; the same grant dormant for 300 days is high.
- `app/agents/policy_agent.py` — the cross-cloud half. 12 curated AWS↔Azure action pairs, Azure built-in roles expanded to comparable AWS actions. Groups by (account, action) and lists every identity holding it, rather than emitting near-duplicate findings. Explicitly does not attempt full IAM generalization.
- `app/agents/compliance_agent.py` — CIS AWS, CIS Azure, ISO 27001.
- `app/agents/remediation_agent.py` — proposes, never executes. Plans come from the rule, so what the analyst approves is what the rule said.
- `app/agents/report_agent.py` — period summary from scan history.
- `app/scoring.py` — posture score.
- `app/orchestrator.py` — scan + reconcile + score, and question routing.

### Two scoring models that had to be redesigned

**Posture score.** "Deduct N points per finding" floored the demo estate at 0 — and once floored, fixing something changes nothing, so the number stops meaning anything. Replaced with asset health: each resource or identity is scored by its worst open finding, posture = average health across the estate. Bounded, comparable between estates of different sizes, and it visibly moves when you fix one thing. Demo workspace scores **41/100**. Policy findings are excluded from this calculation — they're a cross-cloud view of grants the RBAC agent already flags, so counting both double-penalizes.

**Compliance.** Evaluating a control as one boolean over the whole estate meant every framework scored 0%, because any real environment fails at least one asset per control. Replaced with per-control coverage over the assets the control applies to — "3 of 5 storage resources deny public access". Demo scores CIS AWS 36%, CIS Azure 50%, ISO 27001 48%. Knowing which assets are in scope is exactly what contract 2's nullable fields are for.

Also: CLARA only scores controls it can actually test (15 of them), and says so in `coverage_note`. Reporting untestable controls as "passed" would inflate the score with a lie.

### Ask CLARA routing

`orchestrator.answer()` routes a question by regex to the owning agent, then answers from findings that actually exist and returns `cited_finding_ids`. **Every number in a reply is computed, not generated.** The LLM layer may rephrase afterwards; routing and phrasing are separate steps precisely so it can never change a number or a citation.

### HTTP surface

`app/routers/brain.py` serves the contract-1 read surface: dashboard summary, findings list + detail (with evidence and blast radius), status changes, policy mappings, RBAC entities, remediation actions, compliance, reports, chat, scans. Verified live over HTTP — all endpoints returning contract shapes. Old routers (`dashboard`, `providers`, `policies`, `rbac`, `violations`, `remediation`, `chat`, `compliance`, `audit`, `reports`, `settings_router`) deleted as superseded; `auth` untouched (M3's).

`blast_radius` is deliberately conservative: it reports what the snapshot establishes (a wildcard identity can reach every resource in its account) rather than simulating lateral movement, which would be speculation dressed as analysis.

### Tests
`backend/tests/test_brain.py` — **26 passing**. Covers contract conformance of every finding, id stability across scans, acknowledged-survives-rescan, fixed-becomes-remediated, all three nullable-field behaviours, contextual severity, deterministic bounded scoring, chat routing per agent, no chat citation of a non-existent finding, remediation never proposing without a plan, no cloud SDK in the agents, and one unreachable account not aborting a scan.

### Proposed contract 1 amendment (needs all three approvals)
`compliance.frameworks[].checks[]` gains `passed_assets` and `total_assets` so the UI can show "3 of 5" rather than a bare pass/fail. Purely additive — existing consumers ignore it, and `passed` still answers "is this control fully satisfied".

### For M3
`app/connectors/README.md` has the handover: what to keep from `aws_connector.py`, why the silent demo fallback has to go, and why one instance means one account. `demo.py` is a reference implementation to replace, not to build on.

### For M1
The brain is live at `localhost:8000`. Contract-1 shapes are real now, so the frontend can be pointed at it whenever you want to test the seam ahead of S4. Note the real demo estate produces 26 findings against your mock data's 8, and posture 41 rather than 61.

---

## Next
- **M1, S2:** Investigate depth — finding detail with evidence and blast radius, cross-cloud policy diff, identity drill-down. The backend now serves all of it, so this is no longer blocked.
- **M2, S3:** the LLM phrasing layer over deterministic findings, and richer chat follow-ups.
- **M3, S0–S1:** approve contract 2, replace `demo.py`, port the live AWS read logic into a protocol-satisfying class, CI skeleton, `docker compose up`.

## Still open (unrelated)
- GitHub repo creation — waiting on an empty public "Clara" repo on github.com; the sandbox can't call the GitHub REST API with auth headers, only plain git protocol once a repo exists.
- The GitHub PAT pasted in chat earlier should be revoked/regenerated.

---

## Sprint 0–3 — the Platform (M3: DONE)

### Contract 2 implemented
`connectors/base.py` is the interface; `demo.py` and `aws.py` both satisfy it. The old `aws_connector.py`, `azure_connector.py` and `schema.py` are gone.

- **Seed moved to `seed/demo-tenant.json`**, committed. When M1 says "posture 41" and M2 says "26 findings", those are now facts about a file in the repo rather than about whose laptop ran the scan.
- **`AwsConnector`** — live, read-only: S3, security groups, RDS, EBS, IAM users and roles, optional cross-account role assumption. **The silent demo fallback is gone.** The old connector caught every exception and returned seeded data, so an expired token produced a screen of confident fiction labelled as a real account. Every failure path now raises `ConnectorError`; the orchestrator marks that account's step failed and scans the rest.
- Nullable fields respected throughout: a security group reports `encrypted=None`, a role reports `mfa_enabled=None`, an IAM principal with no recorded last-use reports `None` rather than 0.

### Schema rewritten around one rule
The database stores only what a scan cannot recompute: users, connections, finding decisions, audit entries, chat turns. Findings, compliance results, RBAC entities and remediation proposals are all derived, and the old schema persisting them is why its scan routine had to delete every finding on each run.

`FindingDecision` is keyed by the finding's stable id — which is what makes triage survive a re-scan. **Only `acknowledged` replays.** A stored "remediated" would suppress a genuinely recurring problem forever, which is the one failure mode a security tool must not have.

### Connections and scans
`GET/POST/DELETE /api/connections`, `POST /api/scans`, `GET /api/scans/{id}`. Scans now run against the caller's real connections; the orchestrator no longer hardcodes a demo workspace. Deleting a connection triggers a re-scan so its findings don't linger.

**No credential ever enters the system.** A live AWS connection carries a role ARN; the deployment's own IAM identity assumes it. Posting access keys is rejected with a message explaining what to do instead. Live Azure is refused rather than quietly served demo data.

### Auth
JSON login per contract 1, `/api/auth/me`, and `has_connections` answered from the database so the client never guesses whether to show onboarding. A wrong password and an unknown account return byte-identical responses, so the endpoint can't be used to enumerate accounts.

**passlib is gone.** It probes the bcrypt backend at import time and newer bcrypt releases raise during that probe — the app failed to start with an error unrelated to any real password, and it had already bitten this project once. `bcrypt` is now used directly, and the 72-byte limit is rejected at the edge rather than silently truncating (two different passwords authenticating one account).

### Act and Prove
`POST /api/remediation/actions/{id}/approve` with `dry_run`, `/reject`, `GET /api/audit`, `POST /api/chat` + `/api/chat/history`.

Nothing runs without an authenticated human, and that human's identity is what lands in the audit entry — there is no service path to execution. The audit trail is append-only, and a test asserts the published API exposes no write method on it.

**Demo remediation now actually changes the demo estate.** It used to just mark the finding resolved while the seeded bucket stayed public — bookkeeping dressed as a fix, with a stored flag suppressing the re-detection. There is now an overlay of patches on top of the seed (`connectors/overlay.py`, persisted as `DemoMutation`), so approving "block public access" genuinely removes the exposure, the next scan genuinely doesn't find it, and posture genuinely moves. Verified: 41 → 43 on that one fix. The seed file itself is never written to — it's shared team state.

Two things are refused rather than faked: **live execution** (501, with the plan available to apply by hand) and **capability findings** like `Narrow the grant of *:*`, which describe an authority rather than a resource and are fixed on the identities holding it.

### Errors
Every non-2xx response leaves in contract 1's error shape, including the ones FastAPI raises itself, so the UI never has to guess whether `detail` is a string or an object.

### Bootstrap
First boot on an empty database seeds the demo analyst and two demo connections and runs one scan — an empty deployment where you can't sign in and can't connect an account without signing in is a dead deployment. Runs once; if a user exists, it only re-applies triage and re-scans.

### Packaging and CI
- `docker compose up` runs Postgres, the API, and the frontend behind nginx, which proxies `/api` so the browser sees one origin and CORS never comes up in a deployment. Health checks and dependency ordering included; the seed is mounted rather than baked in.
- Frontend image is two-stage — no toolchain in the runtime image — with SPA fallback so a refresh on `/investigate` doesn't 404.
- `.github/workflows/ci.yml`: backend tests, frontend lint + typecheck + build, both Docker images, and a job that **flags any PR touching `contracts/`** as needing all three approvals.
- `.gitignore` and `.env.example` — no `.env`, `.pem`, `.key` or `*.db` can be committed by accident.
- `README.md` covers running it, the architecture, and the five invariants worth knowing before changing anything.

### Tests
`backend/tests/test_platform.py` — 18 new, **44 passing in total**. Covers: a fresh deployment being usable, `has_connections` coming from the server, login not leaking which accounts exist, over-long passwords rejected, access keys refused, live Azure refused, duplicate connections conflicting, every write requiring a token, a dry run moving nothing, an execution actually changing the estate and improving the score, capability findings refused, every action landing in the audit trail with the human's name, the audit API having no write method, and triage surviving a re-scan.

---

## Integration — one product, not three projects

The two halves are now joined. The frontend calls the real API on every screen; `mockData.ts` is deleted.

### What changed
- **`frontend/src/lib/api.ts`** — one typed client, every type transcribed from contract 1. Backend drift now surfaces as a TypeScript error in the screen that uses it rather than a blank panel at demo time. One place knows about the token; one place turns the contract's error shape into something a screen can show a person.
- **`frontend/src/lib/useAsync.ts`** and **`components/States.tsx`** — every surface handles all three states. Loading is a skeleton that keeps the page's shape, not a spinner; errors say what went wrong and offer a retry; empty states say what would fill them.
- **Same-origin API everywhere.** Vite proxies `/api` in dev and preview; nginx does the same in the Docker deployment. The client never knows an absolute API URL and CORS never comes up.
- **Session state is real** — sign-in, connections, and scans all go through the API. The token lives in memory rather than browser storage, because a token in `localStorage` is readable by anything that runs script on the page.
- **The scanning screen stopped inventing numbers.** It used to count findings up on a client-side timer before anything had been counted. The step list is now a progress indicator while the real request is in flight, and the findings count shows `—` until the server reports it. A failed scan says so and offers a way out instead of spinning forever.
- **Three surfaces stopped being placeholders:** Act (remediation queue with simulate/apply/decline and reversibility shown *before* the decision), Compliance (per-control coverage with the scope caveat surfaced, not footnoted), and Audit trail.
- **Investigate gained real depth** — evidence, blast radius, acknowledge, and a deep link so a chat citation opens the exact finding.
- **Ask CLARA is wired to the orchestrator.** Replies, the agent that answered, and the cited findings all come from `POST /api/chat`; the client resolves the cited ids to real findings so each one is clickable. Nothing shown is generated in the browser.
- The single-file preview build was removed. It existed to demo without a backend; there is a backend now, and keeping a second router path would be dead weight.

### Verified
`scripts/integration.js` drives the built frontend against the running backend through all eleven screens, failing on any console error or 5xx. Clean run: posture 41, 26 findings, 9 critical — the same numbers the API reports.

### Packaged
One repository, committed to git, 103 files. `README.md` covers running it and the five invariants worth knowing before changing anything; `docs/` holds the blueprint, team plan and this log; `scripts/` holds the walkthroughs. Working files (screenshots, scratch previews) are gitignored. Scanned for credentials before committing — only documented placeholders are present.

**Still open:** the GitHub PAT pasted in chat earlier should be revoked and regenerated.

---

## GCP: the third cloud (2026-11-11)

GCP is now a first-class provider, with the same shape as AWS and Azure. Nothing about the brain changed; the connector contract is what made this a contained addition.

- **Contract 2:** `Provider` gains `"gcp"`; `EntityType` gains `"service_account"`; there are four new resource types: `gcs_bucket`, `gcp_firewall`, `cloud_sql_instance` and `compute_disk`.
- **Sandbox:** `seed/demo-tenant.json` has a `gcp` estate (`clara-prod-project`). It has a public bucket, a firewall open on 22/3389, a world-open Cloud SQL instance, an Owner service account, an Editor user without MFA, and a dormant service account holding storage/SQL admin roles. It produces 14 findings. First boot now seeds three sandbox connections.
  - Demo numbers with all three clouds: posture 40, 40 open findings, CIS AWS 36%, CIS Azure 50%, CIS GCP 29%, ISO 27001 50%.
  - The AWS and Azure figures are unchanged. ISO and posture moved because they span the estate.
- **Agents:**
  - The CIS GCP Foundation framework adds 4 testable controls (1.2 MFA, 1.5 no admin roles, 3.6 SSH/RDP firewall, 5.1 public buckets), bringing the total to 19.
  - `roles/owner`, `roles/editor` and any `roles/*admin` count as over-privileged. That is the same reasoning as `s3:*`: full control of a service.
  - The policy table gains a `gcp_action` column (additive to contract 1). `roles/owner`, `roles/editor` and `roles/cloudsql.admin` expand the way Azure's built-in roles do.
- **Live connector** (`connectors/gcp.py`):
  - Read-only. One discovery client covers Storage, Compute, Cloud SQL and Resource Manager.
  - It authenticates with application-default credentials, so a connection carries only the project ID.
  - A Compute or Cloud SQL API that was never enabled means "no resources", not an error. Any other failure raises.
  - MFA and last-use are `None`, because GCP's APIs don't report them, so those rules don't fire.
- **Live fixes** (`remediation/gcp_executor.py`), with the same scope as Azure:
  - A public bucket loses `allUsers`/`allAuthenticatedUsers` and gets public access prevention enforced.
  - A world-open firewall rule is **disabled** (a toggle, not a delete). If the rule also opens other ports, the plan says so before approval.
  - Both record their before-state first and undo exactly.
  - Cloud SQL and identity grants are refused with a reason.
- **Lab:** `scripts/lab.py` builds a public bucket and a firewall rule targeting no instance when `GCP_LAB_PROJECT` is set. Both are free. Every cloud in the lab is now optional.
- **Also fixed:**
  - A fix that failed part-way through is now recorded in Execution history as "(partly applied)". Its completed steps can be undone. Previously they were changed in the account with no undo.
  - A failure message named AWS for every cloud.
  - Execution history printed "undefined.undefined" for Azure and GCP steps.
  - The apply response now reports the executor's real `reversible` value instead of a hard-coded true.
- **Tests:** 188 passing, up from 151. 37 GCP tests run against hand-built fakes of Google's clients, including connect → scan → fix → partial failure → undo through the HTTP API.
- **Not yet done:** a run against a real GCP project. `docs/gcp-setup.md` walks through it.

## Backup Gemini keys (2026-11-12)

`GEMINI_API_KEYS` (comma-separated) adds spare keys behind `GEMINI_API_KEY`. `app/gemini_keys.py` tries them in order:
- A key that answers 429 / RESOURCE_EXHAUSTED sits out for 15 minutes.
- A key refused as invalid or expired sits out for a day.
- The next key takes over on the same request.
- If every key is resting, all of them are tried anyway.

Failures that aren't about the key are raised straight to the existing fallbacks: the sibling model first, then the deterministic reply. Those failures include 404, 5xx, timeouts and safety blocks.

Both Ask CLARA (`chat_llm.py`) and phrasing (`phrasing.py`) use it. `/api/settings` reports key counts only. Keys are logged by position (#1, #2), never by value. There are 11 new tests, and 199 pass in total.

## Reset sandbox (2026-11-12)

Sandbox fixes are persisted, which is correct, but it meant the find → fix story could only be shown once. **Cloud connections → Reset sandbox** (`POST /api/demo/reset`) clears every sandbox change, re-scans and writes a `demo.reset` audit entry.
- It needs a second click to confirm.
- Live accounts are never touched; their changes are undone one by one from Execution history.
- There are 2 new tests, and 201 pass in total.
