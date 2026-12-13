# Scripts

## Running the app

- `run.ps1` — Windows. `powershell -ExecutionPolicy Bypass -File scripts\run.ps1`
- `run.sh` — macOS and Linux. `./scripts/run.sh`

Both install what's missing, start the API and the frontend, and check the two
things that actually go wrong on a fresh machine: a virtual environment that
never activated, and a `.env` left over from a Docker run pointing at the `db`
container hostname, which doesn't resolve outside compose.

## Verifying

Playwright walkthroughs used to verify the app end to end. Both need Chromium
and a running stack.

- `integration.js` — signs in and walks every surface against the real backend,
  screenshotting each one and failing loudly on any console error or 5xx. This
  is the one to run before a demo.
- `flow.js` — the shorter onboarding path: sign in, connect an account, scan,
  land on the Command Center.

```bash
docker compose up -d          # or run the API and frontend yourself
node scripts/integration.js   # writes screenshots to shots/
```
