#!/usr/bin/env python3
"""Create, inspect, or remove a small deliberately-misconfigured AWS + Azure + GCP estate.

A brand new account is empty, so CLARA finds nothing and there is nothing to
demo. This builds the smallest set of resources that trigger real findings, then
takes them away again.

    python scripts/lab.py build      # create the resources
    python scripts/lab.py status     # what exists right now
    python scripts/lab.py destroy    # remove everything it created
    python scripts/lab.py build aws  # one cloud only: aws, azure or gcp (any command)

Re-running build also re-breaks resources that still exist but that CLARA
fixed (reopens the ports, re-attaches the * grant, makes the bucket public).

**Read this before running build.** It creates a genuinely public S3 bucket, a
security group that accepts SSH and RDP from the whole internet, a genuinely
public Azure storage account, and an Azure network security group that accepts
RDP from the whole internet. That is the point — they are what CLARA detects —
but they are real exposures in a real account/subscription. So:

  * The bucket and storage account are created empty and nothing is ever
    written to either.
  * The security group and NSG are attached to no instance, so nothing is
    listening.
  * Everything is tagged and prefixed `clara-lab`, and `destroy` removes exactly
    what `build` created and nothing else.
  * Use throwaway accounts. Never run this anywhere with real workloads.

Azure resources are only created when AZURE_SUBSCRIPTION_ID, AZURE_TENANT_ID,
AZURE_CLIENT_ID and AZURE_CLIENT_SECRET are all set (read from a repo-root
.env if present, same as the backend). Without them this behaves exactly as
before and only touches AWS.

GCP resources are only created when GCP_LAB_PROJECT names a project id. They
are a public Cloud Storage bucket (empty) and a VPC firewall rule on the
`default` network that accepts SSH and RDP from anywhere but targets a network
tag no instance carries, so it reaches nothing. Both are free. Authentication is
google.auth.default() — `gcloud auth application-default login` on your
machine is enough.

Every cloud is optional: with no AWS credentials the AWS part is skipped as
long as Azure or GCP is configured.

Run `destroy` when you are finished, the same day. An open security group (or
NSG) left behind on an account you have forgotten about is precisely the
finding CLARA exists to complain about.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    sys.exit("boto3 is not installed. Run: pip install -r backend/requirements.txt")

try:
    from dotenv import load_dotenv

    load_dotenv(Path(__file__).resolve().parents[1] / ".env")
except ImportError:
    pass  # AWS-only use of this script never needed python-dotenv either.

PREFIX = "clara-lab"
TAGS = [{"Key": "clara-lab", "Value": "true"}, {"Key": "Purpose", "Value": "CLARA capstone demo"}]

BUCKET_SUFFIX = "public-logs"
SG_NAME = f"{PREFIX}-wide-open"

AZURE_LOCATION = os.getenv("AZURE_LAB_LOCATION", "eastus")
AZURE_RESOURCE_GROUP = f"{PREFIX}-rg"
AZURE_NSG_NAME = f"{PREFIX}-wide-open-nsg"
AZURE_NSG_RULE_NAME = "clara-lab-allow-rdp"
AZURE_TAGS = {"clara-lab": "true", "Purpose": "CLARA capstone demo"}
USER_ADMIN = f"{PREFIX}-deploy-bot"
USER_PLAIN = f"{PREFIX}-analyst"
POLICY_NAME = f"{PREFIX}-too-much"

ADMIN_POLICY = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'

def public_read_policy(bucket: str) -> str:
    """What makes the lab bucket public, now that ACLs no longer can.

    Since April 2023 a new bucket is created with Object Ownership set to
    "bucket owner enforced", which disables ACLs outright — `put_bucket_acl`
    fails with AccessControlListNotSupported. A bucket policy granting
    s3:GetObject to everyone is the current way to make a bucket public, and it
    is also what CLARA actually looks at: `get_bucket_policy_status` reports
    IsPublic, which is the strongest of the three signals the connector layers.
    """
    return (
        '{"Version":"2012-10-17","Statement":[{"Sid":"ClaraLabPublicRead",'
        '"Effect":"Allow","Principal":"*","Action":"s3:GetObject",'
        f'"Resource":"arn:aws:s3:::{bucket}/*"}}]}}'
    )

READ_POLICY = (
    '{"Version":"2012-10-17","Statement":[{"Effect":"Allow",'
    '"Action":["s3:GetObject","s3:ListBucket"],"Resource":"*"}]}'
)


def account_id(session) -> str:
    return session.client("sts").get_caller_identity()["Account"]


def bucket_name(session) -> str:
    # Bucket names are globally unique, so the account id keeps it yours.
    return f"{PREFIX}-{BUCKET_SUFFIX}-{account_id(session)}"


# ----------------------------------------------------------------- build

def build(session) -> None:
    s3, ec2, iam = session.client("s3"), session.client("ec2"), session.client("iam")
    region = session.region_name or "us-east-1"
    made: list[str] = []

    name = bucket_name(session)
    try:
        try:
            if region == "us-east-1":
                s3.create_bucket(Bucket=name)
            else:
                s3.create_bucket(Bucket=name,
                                 CreateBucketConfiguration={"LocationConstraint": region})
        except ClientError as exc:
            # Re-running build after a partial failure has to finish the job
            # rather than stop at the first step that already succeeded.
            if exc.response["Error"]["Code"] not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
                raise

        # Undo the account-level protections AWS applies by default — without
        # this the bucket is not actually exposed and CLARA, correctly, would
        # not flag it.
        s3.put_public_access_block(
            Bucket=name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": False, "IgnorePublicAcls": False,
                "BlockPublicPolicy": False, "RestrictPublicBuckets": False,
            },
        )
        # A bucket policy, not an ACL. See public_read_policy above.
        s3.put_bucket_policy(Bucket=name, Policy=public_read_policy(name))
        s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": TAGS})
        made.append(f"S3 bucket {name} (public by policy, empty)")
    except ClientError as exc:
        print(f"  ! bucket: {exc}")

    try:
        vpc = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}])["Vpcs"]
        vpc_id = vpc[0]["VpcId"] if vpc else ec2.create_vpc(CidrBlock="10.42.0.0/16")["Vpc"]["VpcId"]
        try:
            sg = ec2.create_security_group(
                GroupName=SG_NAME, VpcId=vpc_id,
                Description="CLARA lab: deliberately open, attached to nothing",
                TagSpecifications=[{"ResourceType": "security-group", "Tags": TAGS}],
            )["GroupId"]
        except ClientError as exc:
            # Re-running build after CLARA closed the ports: reuse the group and reopen them.
            if exc.response["Error"]["Code"] != "InvalidGroup.Duplicate":
                raise
            sg = ec2.describe_security_groups(Filters=[
                {"Name": "group-name", "Values": [SG_NAME]}, {"Name": "vpc-id", "Values": [vpc_id]},
            ])["SecurityGroups"][0]["GroupId"]
        for port in (22, 3389):
            try:
                ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
                    {"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
                     "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "clara-lab"}]},
                ])
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidPermission.Duplicate":
                    raise
        made.append(f"Security group {sg} ({SG_NAME}, ssh+rdp open, no instances)")
    except ClientError as exc:
        print(f"  ! security group: {exc}")

    try:
        arn = iam.create_policy(
            PolicyName=POLICY_NAME, PolicyDocument=ADMIN_POLICY,
            Description="CLARA lab: intentionally over-broad",
        )["Policy"]["Arn"]
    except ClientError:
        arn = f"arn:aws:iam::{account_id(session)}:policy/{POLICY_NAME}"

    for user, attach in ((USER_ADMIN, True), (USER_PLAIN, False)):
        try:
            try:
                iam.create_user(UserName=user, Tags=TAGS)
            except ClientError as exc:
                # Existing user: still re-attach the grant CLARA may have removed.
                if exc.response["Error"]["Code"] != "EntityAlreadyExists":
                    raise
            if attach:
                iam.attach_user_policy(UserName=user, PolicyArn=arn)
            else:
                iam.put_user_policy(UserName=user, PolicyName=f"{PREFIX}-read",
                                    PolicyDocument=READ_POLICY)
            # No access keys and no console password: detectable, unusable.
            made.append(f"IAM user {user}{' with *:* ' if attach else ' (scoped) '}(no credentials)")
        except ClientError as exc:
            print(f"  ! user {user}: {exc}")

    print("\nCreated:")
    for m in made:
        print(f"  + {m}")
    print(f"\nRegion: {region}")
    print("Now connect this account in CLARA as a LIVE connection and run a scan.")
    print("Run `python scripts/lab.py destroy` when you are done — today, not next week.")


# ---------------------------------------------------------------- status

def status(session) -> None:
    s3, ec2, iam = session.client("s3"), session.client("ec2"), session.client("iam")
    found = []

    name = bucket_name(session)
    try:
        s3.head_bucket(Bucket=name)
        found.append(f"S3 bucket {name}")
    except ClientError:
        pass

    try:
        for g in ec2.describe_security_groups(
            Filters=[{"Name": "group-name", "Values": [SG_NAME]}]
        )["SecurityGroups"]:
            found.append(f"Security group {g['GroupId']} ({SG_NAME})")
    except ClientError:
        pass

    for user in (USER_ADMIN, USER_PLAIN):
        try:
            iam.get_user(UserName=user)
            found.append(f"IAM user {user}")
        except ClientError:
            pass

    if found:
        print("Lab resources currently in this account:")
        for f in found:
            print(f"  - {f}")
        print("\nRun `python scripts/lab.py destroy` to remove them.")
    else:
        print("No lab resources found. The account is clean.")


# --------------------------------------------------------------- destroy

def destroy(session) -> None:
    s3, ec2, iam = session.client("s3"), session.client("ec2"), session.client("iam")
    removed, failed = [], []

    name = bucket_name(session)
    try:
        # Empty it first; S3 refuses to delete a bucket with anything in it.
        objects = s3.list_objects_v2(Bucket=name).get("Contents", [])
        if objects:
            s3.delete_objects(Bucket=name,
                              Delete={"Objects": [{"Key": o["Key"]} for o in objects]})
        # Drop the public policy before the bucket. If the delete then fails for
        # any reason, what is left behind is a private bucket rather than a
        # public one.
        try:
            s3.delete_bucket_policy(Bucket=name)
        except ClientError:
            pass
        s3.delete_bucket(Bucket=name)
        removed.append(f"S3 bucket {name}")
    except ClientError as exc:
        if "NoSuchBucket" not in str(exc):
            failed.append(f"bucket {name}: {exc}")

    try:
        for g in ec2.describe_security_groups(
            Filters=[{"Name": "group-name", "Values": [SG_NAME]}]
        )["SecurityGroups"]:
            ec2.delete_security_group(GroupId=g["GroupId"])
            removed.append(f"Security group {g['GroupId']}")
    except ClientError as exc:
        failed.append(f"security group: {exc}")

    arn = f"arn:aws:iam::{account_id(session)}:policy/{POLICY_NAME}"
    for user in (USER_ADMIN, USER_PLAIN):
        try:
            for p in iam.list_attached_user_policies(UserName=user).get("AttachedPolicies", []):
                iam.detach_user_policy(UserName=user, PolicyArn=p["PolicyArn"])
            for p in iam.list_user_policies(UserName=user).get("PolicyNames", []):
                iam.delete_user_policy(UserName=user, PolicyName=p)
            iam.delete_user(UserName=user)
            removed.append(f"IAM user {user}")
        except ClientError as exc:
            if "NoSuchEntity" not in str(exc):
                failed.append(f"user {user}: {exc}")

    try:
        iam.delete_policy(PolicyArn=arn)
        removed.append(f"IAM policy {POLICY_NAME}")
    except ClientError as exc:
        if "NoSuchEntity" not in str(exc):
            failed.append(f"policy: {exc}")

    print("Removed:" if removed else "Nothing to remove.")
    for r in removed:
        print(f"  - {r}")
    if failed:
        print("\nCould not remove — delete these by hand in the console:")
        for f in failed:
            print(f"  ! {f}")
        sys.exit(1)
    print("\nAccount is clean.")


# ------------------------------------------------------------- azure lab

_AZURE_ENV = ("AZURE_SUBSCRIPTION_ID", "AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET")


def azure_configured() -> bool:
    return all(os.getenv(v) for v in _AZURE_ENV)


def azure_storage_account_name(subscription_id: str) -> str:
    # Storage account names are globally unique, 3-24 chars, lowercase
    # letters and digits only — no hyphens, unlike everything else here.
    return "claralab" + subscription_id.replace("-", "")[:12]


def azure_clients():
    from azure.identity import ClientSecretCredential
    from azure.mgmt.network import NetworkManagementClient
    from azure.mgmt.resource import ResourceManagementClient
    from azure.mgmt.storage import StorageManagementClient

    subscription_id = os.environ["AZURE_SUBSCRIPTION_ID"]
    credential = ClientSecretCredential(
        tenant_id=os.environ["AZURE_TENANT_ID"],
        client_id=os.environ["AZURE_CLIENT_ID"],
        client_secret=os.environ["AZURE_CLIENT_SECRET"],
    )
    return (
        subscription_id,
        ResourceManagementClient(credential, subscription_id),
        StorageManagementClient(credential, subscription_id),
        NetworkManagementClient(credential, subscription_id),
    )


def build_azure() -> None:
    from azure.core.exceptions import HttpResponseError
    from azure.mgmt.network.models import NetworkSecurityGroup, SecurityRule
    from azure.mgmt.storage.models import Sku, StorageAccountCreateParameters

    subscription_id, resource_client, storage_client, network_client = azure_clients()
    name = azure_storage_account_name(subscription_id)
    made: list[str] = []

    # Every call below is create_or_update — an ARM PUT, which converges to
    # the given state whether or not the resource already exists. That's what
    # makes re-running build idempotent; there's no "already exists" branch
    # to catch the way the AWS side needs one.
    try:
        resource_client.resource_groups.create_or_update(
            AZURE_RESOURCE_GROUP, {"location": AZURE_LOCATION, "tags": AZURE_TAGS},
        )
        made.append(f"Resource group {AZURE_RESOURCE_GROUP}")
    except HttpResponseError as exc:
        print(f"  ! resource group: {exc.message}")
        return

    try:
        poller = storage_client.storage_accounts.begin_create(
            AZURE_RESOURCE_GROUP, name,
            StorageAccountCreateParameters(
                sku=Sku(name="Standard_LRS"), kind="StorageV2", location=AZURE_LOCATION,
                allow_blob_public_access=True, tags=AZURE_TAGS,
            ),
        )
        poller.result()
        made.append(f"Storage account {name} (public blob access allowed, empty)")
    except HttpResponseError as exc:
        print(f"  ! storage account: {exc.message}")

    try:
        network_client.network_security_groups.begin_create_or_update(
            AZURE_RESOURCE_GROUP, AZURE_NSG_NAME,
            NetworkSecurityGroup(location=AZURE_LOCATION, tags=AZURE_TAGS),
        ).result()
        network_client.security_rules.begin_create_or_update(
            AZURE_RESOURCE_GROUP, AZURE_NSG_NAME, AZURE_NSG_RULE_NAME,
            SecurityRule(
                protocol="Tcp", access="Allow", direction="Inbound", priority=100,
                source_address_prefix="*", source_port_range="*",
                destination_address_prefix="*", destination_port_range="3389",
                description="clara-lab: deliberately open, attached to nothing",
            ),
        ).result()
        made.append(f"Network security group {AZURE_NSG_NAME} (rdp open, no instances)")
    except HttpResponseError as exc:
        print(f"  ! network security group: {exc.message}")

    print("\nCreated in Azure:")
    for m in made:
        print(f"  + {m}")
    print(f"\nSubscription: {subscription_id}  Location: {AZURE_LOCATION}")
    print("Now connect this subscription in CLARA as a LIVE connection and run a scan.")
    print("Run `python scripts/lab.py destroy` when you are done — today, not next week.")


def status_azure() -> None:
    from azure.core.exceptions import ResourceNotFoundError

    subscription_id, _, storage_client, network_client = azure_clients()
    name = azure_storage_account_name(subscription_id)
    found = []

    try:
        storage_client.storage_accounts.get_properties(AZURE_RESOURCE_GROUP, name)
        found.append(f"Storage account {name}")
    except ResourceNotFoundError:
        pass

    try:
        network_client.network_security_groups.get(AZURE_RESOURCE_GROUP, AZURE_NSG_NAME)
        found.append(f"Network security group {AZURE_NSG_NAME}")
    except ResourceNotFoundError:
        pass

    if found:
        print("Azure lab resources currently in this subscription:")
        for f in found:
            print(f"  - {f}")
        print("\nRun `python scripts/lab.py destroy` to remove them.")
    else:
        print("No Azure lab resources found. The subscription is clean.")


def destroy_azure() -> None:
    from azure.core.exceptions import HttpResponseError, ResourceNotFoundError

    subscription_id, _, storage_client, network_client = azure_clients()
    name = azure_storage_account_name(subscription_id)
    removed, failed = [], []

    try:
        storage_client.storage_accounts.delete(AZURE_RESOURCE_GROUP, name)
        removed.append(f"Storage account {name}")
    except ResourceNotFoundError:
        pass
    except HttpResponseError as exc:
        failed.append(f"storage account {name}: {exc.message}")

    try:
        network_client.security_rules.begin_delete(
            AZURE_RESOURCE_GROUP, AZURE_NSG_NAME, AZURE_NSG_RULE_NAME
        ).result()
        network_client.network_security_groups.begin_delete(AZURE_RESOURCE_GROUP, AZURE_NSG_NAME).result()
        removed.append(f"Network security group {AZURE_NSG_NAME}")
    except ResourceNotFoundError:
        pass
    except HttpResponseError as exc:
        failed.append(f"network security group: {exc.message}")

    print("Removed from Azure:" if removed else "Nothing to remove in Azure.")
    for r in removed:
        print(f"  - {r}")
    if failed:
        print("\nCould not remove — delete these by hand in the Azure portal:")
        for f in failed:
            print(f"  ! {f}")
    # The resource group itself is left in place, deliberately — same as AWS's
    # destroy() leaving the default VPC alone. It's cheap, empty once the two
    # resources above are gone, and deleting a resource group CLARA didn't
    # confirm is otherwise empty is a bigger blast radius than this script
    # should take on silently.
    print(f"\n{AZURE_RESOURCE_GROUP} was left in place — delete it yourself if you're not reusing it.")


# --------------------------------------------------------------- gcp lab

GCP_FIREWALL_NAME = f"{PREFIX}-allow-ssh-rdp"
#: The firewall targets this tag and no instance carries it, so the rule is
#: world-open on paper (which is what CLARA detects) and reaches nothing.
GCP_TARGET_TAG = f"{PREFIX}-no-such-instance"
GCP_NETWORK = os.getenv("GCP_LAB_NETWORK", "default")
GCP_LOCATION = os.getenv("GCP_LAB_LOCATION", "US")
GCP_LABELS = {"clara-lab": "true", "purpose": "clara-capstone-demo"}


def gcp_project() -> str | None:
    return os.getenv("GCP_LAB_PROJECT") or None


def gcp_bucket_name(project: str) -> str:
    # Bucket names are global, so the project id keeps it unique and tells you
    # whose it is.
    return f"{PREFIX}-public-{project}"[:63]


def gcp_clients():
    try:
        import google.auth
        from googleapiclient.discovery import build as discovery
    except ImportError:
        sys.exit("The GCP lab needs google-api-python-client. Run: pip install -r backend/requirements.txt")
    credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    return (
        discovery("storage", "v1", credentials=credentials, cache_discovery=False),
        discovery("compute", "v1", credentials=credentials, cache_discovery=False),
    )


def _gcp_wait(compute, project: str, operation: dict) -> None:
    while operation.get("status") != "DONE":
        operation = compute.globalOperations().wait(project=project, operation=operation["name"]).execute()
    if operation.get("error"):
        raise RuntimeError(operation["error"])


def build_gcp(project: str) -> None:
    storage, compute = gcp_clients()
    bucket = gcp_bucket_name(project)
    made: list[str] = []

    try:
        try:
            storage.buckets().insert(project=project, body={
                "name": bucket, "location": GCP_LOCATION, "labels": GCP_LABELS,
                "iamConfiguration": {
                    "uniformBucketLevelAccess": {"enabled": True},
                    "publicAccessPrevention": "inherited",
                },
            }).execute()
        except Exception as exc:  # noqa: BLE001 — re-running build is fine
            if "409" not in str(exc) and "already" not in str(exc).lower():
                raise
        policy = storage.buckets().getIamPolicy(bucket=bucket).execute()
        bindings = policy.setdefault("bindings", [])
        viewer = next((b for b in bindings if b["role"] == "roles/storage.objectViewer"), None)
        if viewer is None:
            bindings.append({"role": "roles/storage.objectViewer", "members": ["allUsers"]})
        elif "allUsers" not in viewer["members"]:
            viewer["members"].append("allUsers")
        storage.buckets().setIamPolicy(bucket=bucket, body=policy).execute()
        made.append(f"Cloud Storage bucket {bucket} (readable by allUsers, empty)")
    except Exception as exc:  # noqa: BLE001
        print(f"  ! bucket: {exc}")
        print("    If this says public access prevention is enforced, an organisation policy")
        print("    blocks public buckets in this project — the firewall part still works.")

    try:
        try:
            operation = compute.firewalls().insert(project=project, body={
                "name": GCP_FIREWALL_NAME,
                "network": f"projects/{project}/global/networks/{GCP_NETWORK}",
                "direction": "INGRESS", "priority": 1000,
                "sourceRanges": ["0.0.0.0/0"],
                "targetTags": [GCP_TARGET_TAG],
                "allowed": [{"IPProtocol": "tcp", "ports": ["22", "3389"]}],
                "description": "clara-lab: deliberately open, targets no instance",
            }).execute()
            _gcp_wait(compute, project, operation)
        except Exception as exc:  # noqa: BLE001
            if "alreadyExists" not in str(exc) and "already exists" not in str(exc):
                raise
        made.append(f"Firewall rule {GCP_FIREWALL_NAME} (ssh/rdp open, targets no instance)")
    except Exception as exc:  # noqa: BLE001
        print(f"  ! firewall rule: {exc}")
        print(f"    It needs the Compute Engine API enabled and a VPC network named {GCP_NETWORK!r}.")

    print("\nCreated in GCP:")
    for m in made:
        print(f"  + {m}")
    print(f"\nProject: {project}")
    print("Now connect this project in CLARA as a LIVE GCP connection and run a scan.")
    print("Run `python scripts/lab.py destroy` when you are done — today, not next week.")


def status_gcp(project: str) -> None:
    storage, compute = gcp_clients()
    bucket = gcp_bucket_name(project)
    found = []
    try:
        storage.buckets().get(bucket=bucket).execute()
        found.append(f"Cloud Storage bucket {bucket}")
    except Exception:  # noqa: BLE001 — absent is the answer we want
        pass
    try:
        compute.firewalls().get(project=project, firewall=GCP_FIREWALL_NAME).execute()
        found.append(f"Firewall rule {GCP_FIREWALL_NAME}")
    except Exception:  # noqa: BLE001
        pass

    if found:
        print("GCP lab resources currently in this project:")
        for f in found:
            print(f"  - {f}")
        print("\nRun `python scripts/lab.py destroy` to remove them.")
    else:
        print("No GCP lab resources found. The project is clean.")


def destroy_gcp(project: str) -> None:
    storage, compute = gcp_clients()
    bucket = gcp_bucket_name(project)
    removed, failed = [], []

    try:
        storage.buckets().delete(bucket=bucket).execute()
        removed.append(f"Cloud Storage bucket {bucket}")
    except Exception as exc:  # noqa: BLE001
        if "404" not in str(exc):
            failed.append(f"bucket {bucket}: {exc}")
    try:
        _gcp_wait(compute, project,
                  compute.firewalls().delete(project=project, firewall=GCP_FIREWALL_NAME).execute())
        removed.append(f"Firewall rule {GCP_FIREWALL_NAME}")
    except Exception as exc:  # noqa: BLE001
        if "404" not in str(exc) and "notFound" not in str(exc):
            failed.append(f"firewall rule: {exc}")

    print("Removed from GCP:" if removed else "Nothing to remove in GCP.")
    for r in removed:
        print(f"  - {r}")
    if failed:
        print("\nCould not remove — delete these by hand in the Cloud console:")
        for f in failed:
            print(f"  ! {f}")


def main() -> None:
    if (len(sys.argv) not in (2, 3) or sys.argv[1] not in {"build", "status", "destroy"}
            or sys.argv[2:] and sys.argv[2] not in {"aws", "azure", "gcp"}):
        sys.exit(__doc__)

    command = sys.argv[1]
    only = sys.argv[2] if len(sys.argv) == 3 else None
    azure_ready = azure_configured() and only in (None, "azure")
    project = gcp_project() if only in (None, "gcp") else None

    session = boto3.session.Session()
    aws_ready = session.get_credentials() is not None and only in (None, "aws")
    if not aws_ready and not (azure_ready or project):
        sys.exit("No AWS credentials found. Run `aws configure` first (or configure Azure or GCP_LAB_PROJECT).")

    who = None
    if aws_ready:
        who = session.client("sts").get_caller_identity()
        print(f"Account {who['Account']} as {who['Arn'].rsplit('/', 1)[-1]}\n")
    else:
        print("No AWS credentials — the AWS lab will be skipped.\n")

    if not azure_ready:
        print(
            "Azure credentials not configured (need AZURE_SUBSCRIPTION_ID, AZURE_TENANT_ID, "
            "AZURE_CLIENT_ID, AZURE_CLIENT_SECRET) — Azure lab resources will be skipped.\n"
        )
    if not project:
        print("GCP_LAB_PROJECT not set — GCP lab resources will be skipped.\n")

    if command == "build":
        parts = []
        if aws_ready:
            parts.append("a PUBLIC S3 bucket and a security group open to the internet")
        if azure_ready:
            parts.append("a public Azure storage account and an NSG open to the internet")
        if project:
            parts.append(f"a public Cloud Storage bucket and an open firewall rule in GCP project {project}")
        print("This creates " + "; ".join(parts) + ".")
        print("Only run it in a throwaway account/subscription/project, and destroy it when you are done.")
        expected = who["Account"] if who else project or os.environ["AZURE_SUBSCRIPTION_ID"]
        label = "account id" if who else "GCP project id" if project else "subscription id"
        # CLARA_LAB_CONFIRM lets a one-line command confirm; it still has to name the right id.
        typed = (os.getenv("CLARA_LAB_CONFIRM") or input(f"Type the {label} to confirm: ")).strip()
        if typed != expected:
            sys.exit(f"That did not match — typed {typed!r}, expected {expected!r}. Nothing was created.")
        if aws_ready:
            build(session)
        if azure_ready:
            print()
            build_azure()
        if project:
            print()
            build_gcp(project)
    elif command == "status":
        if aws_ready:
            status(session)
        if azure_ready:
            print()
            status_azure()
        if project:
            print()
            status_gcp(project)
    else:
        if aws_ready:
            destroy(session)
        if azure_ready:
            print()
            destroy_azure()
        if project:
            print()
            destroy_gcp(project)

if __name__ == "__main__":
    main()
