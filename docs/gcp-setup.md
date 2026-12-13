# Connecting a real GCP project

CLARA runs against the seeded sandbox estate by default, which already includes a GCP
project (`clara-prod-project`). This guide connects a real project instead: CLARA reads it,
finds what is wrong, and with your approval fixes two kinds of problem and can undo them.

> **Status.** The GCP connector and executor are covered by 37 tests that run against
> hand-built fakes of Google's API clients, including the full connect → scan → fix → undo
> path through the HTTP API. They have **not yet been run against a real GCP project**. The
> first real run is step 6 below. Until it has succeeded, describe GCP live mode as
> "implemented, verified against fakes".

## What CLARA reads and changes

| | Reads (scan role) | Changes (remediate role, after approval) |
|---|---|---|
| Cloud Storage | bucket list, settings, IAM policy | removes `allUsers` / `allAuthenticatedUsers`, enforces public access prevention |
| VPC firewall | rule list | **disables** a rule open to 0.0.0.0/0 on 22/3389/3306/5432/1433 (a toggle, not a delete) |
| Cloud SQL | instance list | nothing: a public instance is refused with a reason |
| Project IAM | the project's IAM policy | nothing: identity fixes are refused on GCP |

Every permission is listed in `deploy/gcp/clara-scan-role.yaml` and
`deploy/gcp/clara-remediate-role.yaml`.

GCP's APIs don't report a user's MFA state or when an identity last used its roles. CLARA
records both as *unknown*, so the MFA and stale-identity rules don't fire on a live GCP
project. That is deliberate and is not a gap in the scan.

## 1. A throwaway project

Use a project with nothing else in it. Billing must be linked, because the Compute Engine API
requires it. The lab itself costs nothing: an empty bucket and a firewall rule.

```bash
gcloud projects create clara-lab-<something-unique>
gcloud config set project clara-lab-<something-unique>
gcloud services enable compute.googleapis.com sqladmin.googleapis.com \
    cloudresourcemanager.googleapis.com storage.googleapis.com
```

Set a budget alert while you're there: Billing → Budgets & alerts → ₹100.

## 2. Credentials for the API

CLARA never stores a key per connection. The deployment authenticates as itself, the same way
AWS uses `~/.aws` and Azure uses its service principal. Pick one of these:

**A. Your own login (no key file; best for a demo):**

```bash
gcloud auth application-default login
gcloud auth application-default set-quota-project clara-lab-<something-unique>
```

That writes `application_default_credentials.json`, to
`%APPDATA%\gcloud\` on Windows or `~/.config/gcloud/` elsewhere.
- If you run the backend directly, there's nothing more to do; it's picked up automatically.
- For Docker, copy the file into a `secrets` folder next to `docker-compose.yml`, then add this
  to `.env`:

```
GOOGLE_APPLICATION_CREDENTIALS=/secrets/application_default_credentials.json
```

**B. A service account holding exactly CLARA's roles:**

```bash
gcloud iam roles create claraScan --project=$PROJECT --file=deploy/gcp/clara-scan-role.yaml
gcloud iam roles create claraRemediate --project=$PROJECT --file=deploy/gcp/clara-remediate-role.yaml
gcloud iam service-accounts create clara
gcloud projects add-iam-policy-binding $PROJECT \
    --member=serviceAccount:clara@$PROJECT.iam.gserviceaccount.com \
    --role=projects/$PROJECT/roles/claraScan
# only if you want fixes:
gcloud projects add-iam-policy-binding $PROJECT \
    --member=serviceAccount:clara@$PROJECT.iam.gserviceaccount.com \
    --role=projects/$PROJECT/roles/claraRemediate
gcloud iam service-accounts keys create secrets/clara-sa.json \
    --iam-account=clara@$PROJECT.iam.gserviceaccount.com
```

Then put `GOOGLE_APPLICATION_CREDENTIALS=/secrets/clara-sa.json` in `.env`. A downloaded key
is exactly what CIS GCP 1.4 warns about, so delete it after the demo:
`gcloud iam service-accounts keys delete ...`.

`secrets/` is gitignored and mounted read-only. Nothing is copied into the image.

## 3. Build the lab

```bash
# in .env, or the shell:
GCP_LAB_PROJECT=clara-lab-<something-unique>
python scripts/lab.py build
```

This creates:
- an empty bucket `clara-lab-public-<project>` that is readable by `allUsers`;
- a firewall rule `clara-lab-allow-ssh-rdp` open on 22 and 3389 from 0.0.0.0/0. It targets a
  network tag that no instance carries, so it reaches nothing.

If an organisation policy enforces public access prevention, the bucket step says so. The
firewall part still works.

## 4. Restart the API

```bash
docker compose up -d --build api
```

**Organisation → Deployment** should now show `GCP: live only`.

## 5. Connect and scan

Go to **Connections → Google Cloud**, choose **Live**, and enter the **project ID**. That is the
lowercase id, not the display name or the number. Then run a scan. Findings should name your
real bucket and firewall rule, with a **Live** badge.

## 6. Fix, check, undo

Go to **Act**, then open *Block public access on clara-lab-public-…*:
1. **Simulate.** Nothing changes, and you see the two steps.
2. **Apply.** CLARA re-scans and the finding clears. Check the bucket in the console:
   `allUsers` is gone and public access prevention is *Enforced*.
3. **Execution history → Roll back.** `allUsers` is back and prevention is *Inherited*.

Repeat for *Close the open management port on clara-lab-allow-ssh-rdp*. The rule shows as
**Disabled** in the console, then enabled again after roll back.

## 7. Tear down, the same day

```bash
python scripts/lab.py destroy
```

Then delete the project if it was only for this: `gcloud projects delete clara-lab-...`.
