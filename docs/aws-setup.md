# Connecting CLARA to a real AWS account

Everything up to this point has been sandbox mode: a seeded estate in
`seed/demo-tenant.json` that behaves like AWS without being it. This guide
turns that into the real thing — CLARA reading your actual account and, if you
let it, changing it.

Budget about 30 minutes. Nothing here costs money if you follow the teardown at
the end; the resources involved are all free-tier or free outright.

---

## Before you start

**Use a throwaway account.** Not your college's, not one with anything real in
it. Later in this guide you deliberately create a public S3 bucket and a
security group open to the whole internet, because otherwise a brand new
account is empty and CLARA has nothing to find. Those are real exposures. They
live in a real account for as long as you leave them there.

**CLARA never takes your access keys.** `POST /api/connections` rejects any
request carrying a `credentials` field. A live connection stores a *role ARN*
and nothing else; the backend assumes that role using whatever credentials the
machine it runs on already has. If a screen ever asks you to paste a secret key
into CLARA, something has gone wrong.

---

## Step 1 — Create the account

1. Go to <https://aws.amazon.com/free> and choose **Create a free account**.
   You need an email address AWS has not seen before, a phone number, and a
   card. AWS places a $1 authorisation hold and releases it.
2. Pick the **Basic support — Free** plan.
3. Sign in as the root user, then immediately: **Account menu → Security
   credentials → Multi-factor authentication → Assign MFA device.** Do this
   before anything else. A root account without MFA and a card attached is
   exactly the finding CLARA's RBAC agent exists to raise.

Note your **12-digit account ID** — top right of the console, under the account
menu. You will paste it into CLARA twice.

## Step 2 — Create a user for yourself

Never work as root.

1. **IAM → Users → Create user**, name it `you` (or your name).
2. Tick **Provide user access to the AWS Management Console**, choose *I want
   to create an IAM user*, and set a password.
3. On permissions, choose **Attach policies directly** and pick
   `AdministratorAccess`. This user is you, not CLARA — CLARA gets far less.
4. Finish, then sign out of root and sign back in as this user at
   `https://<account-id>.signin.aws.amazon.com/console`.
5. **IAM → Users → you → Security credentials → Create access key**, choose
   *Command Line Interface*, and keep the two values in front of you for the
   next step only.

## Step 3 — Point your machine at the account

Install the AWS CLI (<https://aws.amazon.com/cli/>), then:

```
aws configure
```

Paste the access key id and secret when prompted, set the region to
`us-east-1`, and leave output format blank. Confirm it worked:

```
aws sts get-caller-identity
```

That should print your account id and the `you` user's ARN. Those credentials
now live in `~/.aws/credentials`, which is where the CLARA backend picks them
up — never in CLARA's database and never in the repository.

> Treat that secret key like a password. If it ever lands in a chat message, a
> screenshot, or a commit, delete it in **IAM → Users → you → Security
> credentials** and make a new one.

## Step 4 — Create the two roles CLARA uses

CLARA assumes a role rather than using your credentials directly, so its
permissions can be listed on one page and revoked with one click.

### 4a. The scanning role

1. **IAM → Policies → Create policy → JSON**, and paste the contents of
   [`deploy/iam/clara-scan-policy.json`](../deploy/iam/clara-scan-policy.json).
   Name it `CLARAScan`.

   Every action in it is a `List`, `Describe` or `Get`. There is no write in
   that file, which is the point: a scan that cannot change anything cannot
   break anything. The list is kept in step with `REQUIRED_ACTIONS` at the top
   of `backend/app/connectors/aws.py`.

2. **IAM → Roles → Create role → Custom trust policy**, and paste this, with
   your own account id in place of `<account-id>`:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Principal": { "AWS": "arn:aws:iam::<account-id>:user/you" },
         "Action": "sts:AssumeRole"
       }
     ]
   }
   ```

   This says: only that one user may become this role. Nobody else, no other
   account.

3. Attach `CLARAScan`, name the role **`CLARARole`**, create it, and copy its
   ARN — `arn:aws:iam::<account-id>:role/CLARARole`.

### 4b. Remediation (only if you want CLARA to fix things)

Skip this if you only want scanning; everything else still works, and the Act
screen will explain that it has no permission to apply.

1. Create a second policy from
   [`deploy/iam/clara-remediate-policy.json`](../deploy/iam/clara-remediate-policy.json),
   named `CLARARemediate`.
2. Attach it to the same `CLARARole`.

That file grants exactly the actions CLARA's live fixes use, one statement
block per fix, and no delete:

| Action | Why |
| --- | --- |
| `s3:PutBucketPublicAccessBlock` / `GetBucketPublicAccessBlock` | block and read back public access on a bucket |
| `ec2:RevokeSecurityGroupIngress` / `AuthorizeSecurityGroupIngress` | close a rule open to `0.0.0.0/0`, and put that exact rule back on rollback |
| `s3:Put/GetEncryptionConfiguration`, `s3:Put/Get/DeleteBucketEncryption` | turn on default encryption for a bucket |
| `iam:Attach/DetachUserPolicy`, `Attach/DetachRolePolicy`, `Put/DeleteUserPolicy`, `Put/DeleteRolePolicy` | narrow a wildcard grant, and require MFA via a deny-without-MFA policy |
| `iam:UpdateAccessKey` | deactivate a stale identity's access key |

Two things are still refused against a live account regardless — see `WHY_NOT`
in `backend/app/remediation/aws_executor.py`: encryption on an existing RDS
instance or EBS volume needs a rebuild, not a toggle, and CLARA will never
require MFA on the identity its own live connection is authenticating as,
since that would revoke the very credentials making the change.

## Step 5 — Give CLARA something to find

A new account is empty, so a scan of it is correct and boring. The lab seeder
creates the smallest set of resources that trigger real findings:

```
python scripts/lab.py build
```

It prints the account it is about to touch and makes you type the account id
back before it does anything. It creates:

- a **public S3 bucket**, created empty, never written to;
- a **security group** with SSH and RDP open to `0.0.0.0/0`, attached to no
  instance, so nothing is actually listening behind it;
- an **IAM user with `*:*`** and one with a scoped read policy — neither has
  an access key or a console password, so they are detectable but unusable.

Everything is prefixed `clara-lab` and tagged. `python scripts/lab.py status`
lists what exists; `destroy` removes exactly those and nothing else, which is
covered by tests in `backend/tests/test_lab.py`.

## If you run CLARA in Docker

Compose mounts `~/.aws` into the API container read-only, so a live connection
can assume its role from inside it. Nothing is copied into the image.

Without that mount the API runs with no credentials at all and every live scan
fails with *"Could not open an AWS session"* — while the identical connection
works when you run the backend directly, because then it picks up `~/.aws`
itself. That difference is invisible from the screen, so if a live scan fails
under Docker and succeeds outside it, this is why.

## Step 6 — Connect it

Start the stack (`backend/` and `frontend/`, per the README), sign in, and on
**Connections → Add connection**:

- Provider **AWS**, Mode **Live**
- Account ID: your 12 digits
- Role ARN: `arn:aws:iam::<account-id>:role/CLARARole`
- Region: `us-east-1`

Run a scan. Within a few seconds the Command Center should show a posture score
and findings whose resource ids are your actual bucket name and your actual
`sg-` id. Open one on Investigate and the evidence rows are read
back from the account, not from a seed file.

Then go to **Act**, pick the public bucket finding, and **Simulate** first. It
prints the exact API call it would make — `s3.put_public_access_block` with the
parameters filled in. Approve it, re-scan, and watch the finding close and the
score move. **Execution history → Roll back** puts the bucket back exactly as
it was, using the configuration read before the change.

## Step 7 — Tear it down

Today. Not next week.

```
python scripts/lab.py destroy
```

Then, when the project is finished: **IAM → Roles**, delete `CLARARole`;
**IAM → Users → you → Security credentials**, delete the access key. If you
want the account gone entirely, **Account → Close account**.

---

## When something goes wrong

**"Could not open an AWS session"** — the backend could not assume the role.
Check the ARN for a typo, and check the trust policy names your user exactly.
`aws sts assume-role --role-arn <arn> --role-session-name test` reproduces it
outside CLARA and gives a blunter error message.

**A scan returns no findings** — run `python scripts/lab.py status`. If it
lists nothing, `build` did not complete. If it lists resources and the scan is
still empty, check that the connection is in **live** mode; a sandbox connection
scans the seed file regardless of what account you named.

**"AccessDenied" on one specific call** — a policy action is missing. The error
names the action; add it to `CLARAScan` and to `REQUIRED_ACTIONS` in
`backend/app/connectors/aws.py` so the two stay in step.

**The bucket is not flagged as public** — AWS now blocks public access at the
account level by default, so it genuinely is not public and CLARA is right. The
lab seeder clears that block for the bucket it creates; if you made a bucket by
hand, do the same on it.

**`AccessControlListNotSupported` from the lab seeder** — you are on a version
from before this was fixed. Since April 2023 a new bucket is created with Object
Ownership set to *bucket owner enforced*, which disables ACLs entirely, so the
old `put_bucket_acl(public-read)` call is rejected. The seeder now uses a bucket
policy instead, which is both the current way to make a bucket public and the
signal CLARA reads. Re-running `build` finishes a bucket that was left
half-created.
