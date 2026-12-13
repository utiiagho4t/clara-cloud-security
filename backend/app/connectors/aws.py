"""Live AWS connector — read-only.

Every call here is a describe/list/get. Nothing in this module changes an
account; remediation lives in app/remediation/aws_executor.py behind a human
approval.

Three things this module is careful about, each learned the hard way:

**It never invents data.** The connector this replaced caught every exception
and returned seeded demo resources, so an expired token produced a screen full
of confident fiction labelled as a real account. Every failure path here raises
ConnectorError; the orchestrator marks that account's scan failed and carries on
with the others.

**It resolves policies into actions.** AWS reports an identity's permissions as
attached *policy names* — "AdministratorAccess", "TooMuch". The agents reason
about *actions* — `iam:*`, `s3:GetObject`. Returning names would mean the
over-privilege rule silently never fires against a real account while working
perfectly against the demo seed, which is the worst kind of bug: invisible, and
only in production. So each policy document is fetched and its actions
extracted.

**Unknown is not false.** Where AWS won't tell us something — when a user last
signed in, whether a concept applies — the field is None rather than a
convenient default, because the agents treat "no MFA" and "MFA is meaningless
here" differently.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import unquote

from app.connectors.base import (
    ConnectorError,
    Mode,
    NormalizedIdentity,
    NormalizedResource,
)

logger = logging.getLogger("clara.connectors.aws")

#: Ports the threat agent treats as sensitive; described here so the connector
#: reports them even when they arrive inside a wide port range.
NOTABLE_PORTS = (22, 3389, 3306, 5432, 1433)

#: The read-only actions this connector needs. Kept in step with
#: deploy/iam/clara-scan-policy.json.
REQUIRED_ACTIONS = (
    "s3:ListAllMyBuckets", "s3:GetBucketAcl", "s3:GetBucketPolicyStatus",
    "s3:GetBucketPublicAccessBlock", "s3:GetEncryptionConfiguration", "s3:GetBucketLocation",
    "ec2:DescribeSecurityGroups", "ec2:DescribeVolumes",
    "rds:DescribeDBInstances",
    "iam:ListUsers", "iam:ListRoles", "iam:ListMFADevices",
    "iam:ListAttachedUserPolicies", "iam:ListAttachedRolePolicies",
    "iam:ListUserPolicies", "iam:ListRolePolicies",
    "iam:GetUserPolicy", "iam:GetRolePolicy",
    "iam:GetPolicy", "iam:GetPolicyVersion",
    "iam:ListAccessKeys", "iam:GetAccessKeyLastUsed",
)


class AwsConnector:
    """One instance per connected AWS account."""

    mode: Mode = "live"
    provider = "aws"

    def __init__(self, account_ref: str, region: str = "us-east-1", role_arn: str | None = None):
        self.account_ref = account_ref
        self.region = region
        self.role_arn = role_arn
        self._session = None

    # ------------------------------------------------------------- session

    def session(self):
        if self._session is not None:
            return self._session
        try:
            import boto3
        except ImportError as exc:
            raise ConnectorError("boto3 is not installed, so this account cannot be scanned.") from exc

        try:
            session = boto3.session.Session(region_name=self.region)
            if self.role_arn:
                creds = session.client("sts").assume_role(
                    RoleArn=self.role_arn, RoleSessionName="clara-scan"
                )["Credentials"]
                session = boto3.session.Session(
                    aws_access_key_id=creds["AccessKeyId"],
                    aws_secret_access_key=creds["SecretAccessKey"],
                    aws_session_token=creds["SessionToken"],
                    region_name=self.region,
                )
            if session.get_credentials() is None:
                raise ConnectorError(
                    "No AWS credentials are available for this connection. Check the role ARN "
                    "and that this deployment is allowed to assume it."
                )
        except ConnectorError:
            raise
        except Exception as exc:  # noqa: BLE001 — surfaced, never swallowed
            raise ConnectorError(f"Could not open an AWS session: {exc}") from exc

        self._session = session
        return session

    # ----------------------------------------------------------- resources

    def list_resources(self) -> list[NormalizedResource]:
        session = self.session()
        return [
            *self._buckets(session),
            *self._security_groups(session),
            *self._databases(session),
            *self._volumes(session),
        ]

    def _buckets(self, session) -> list[NormalizedResource]:
        s3 = session.client("s3")
        try:
            buckets = s3.list_buckets().get("Buckets", [])
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"Could not list S3 buckets: {exc}") from exc

        out = []
        for b in buckets:
            name = b["Name"]
            public, evidence = self._bucket_exposure(s3, name)
            if public is None:
                # We could not establish it either way. Reporting "not public"
                # would be a guess in the dangerous direction, so skip and say so.
                logger.warning("Cannot determine exposure for bucket %s; excluding it", name)
                continue
            out.append(
                NormalizedResource(
                    provider="aws", mode=self.mode, resource_type="s3_bucket",
                    resource_id=name, public_exposure=public,
                    encrypted=self._bucket_encrypted(s3, name),
                    raw={"exposure": evidence},
                )
            )
        return out

    def _bucket_exposure(self, s3, name: str) -> tuple[bool | None, str]:
        """Layered, because one signal alone is not the whole answer.

        A Public Access Block that blocks everything settles it: whatever the
        policy or ACL says, nothing is reachable. Only when the block is
        incomplete do the policy and the ACL decide.
        """
        from botocore.exceptions import ClientError

        try:
            cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if all(cfg.get(k) for k in
                   ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")):
                return False, "public access block covers acls and policies"
        except ClientError:
            pass  # No block configured at all — the weakest position, keep looking.
        except Exception:  # noqa: BLE001
            pass

        try:
            status = s3.get_bucket_policy_status(Bucket=name)
            # Defensive: this key was missing in practice and took the whole
            # scan down with a KeyError.
            is_public = (status or {}).get("PolicyStatus", {}).get("IsPublic")
            if is_public:
                return True, "bucket policy grants public access"
        except ClientError:
            pass
        except Exception:  # noqa: BLE001
            pass

        # Read the policy ourselves rather than only asking AWS to judge it.
        #
        # get_bucket_policy_status is AWS's own verdict and it is the better
        # signal when it arrives — but it does not always arrive, and the
        # fallback until now was to shrug and move on to the ACL. That is a miss
        # in the dangerous direction: since 2023 a new bucket has ACLs disabled
        # by default, so a policy is the *only* way most public buckets are
        # public, and a bucket whose policy says Principal "*" would have been
        # reported as private.
        try:
            document = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
            for statement in document.get("Statement", []):
                if statement.get("Effect") != "Allow":
                    continue
                if _grants_everyone(statement.get("Principal")):
                    actions = statement.get("Action", [])
                    actions = [actions] if isinstance(actions, str) else actions
                    return True, f"bucket policy allows {', '.join(actions)} for everyone"
        except ClientError:
            pass  # No policy at all is the common case.
        except Exception:  # noqa: BLE001
            pass

        try:
            acl = s3.get_bucket_acl(Bucket=name)
            for grant in acl.get("Grants", []):
                uri = grant.get("Grantee", {}).get("URI", "") or ""
                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    return True, f"acl grants {uri.rsplit('/', 1)[-1]}"
            return False, "no public policy or acl grant"
        except ClientError as exc:
            logger.warning("Cannot read ACL for %s: %s", name, exc)
            return None, "unreadable"
        except Exception:  # noqa: BLE001
            return None, "unreadable"

    def _bucket_encrypted(self, s3, name: str) -> bool:
        from botocore.exceptions import ClientError
        try:
            s3.get_bucket_encryption(Bucket=name)
            return True
        except ClientError:
            return False
        except Exception:  # noqa: BLE001
            return False

    def _security_groups(self, session) -> list[NormalizedResource]:
        ec2 = session.client("ec2")
        try:
            groups = ec2.describe_security_groups().get("SecurityGroups", [])
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"Could not describe security groups: {exc}") from exc

        out = []
        for g in groups:
            open_ports = set()
            for rule in g.get("IpPermissions", []):
                world = any(r.get("CidrIp") == "0.0.0.0/0" for r in rule.get("IpRanges", []))
                world = world or any(r.get("CidrIpv6") == "::/0" for r in rule.get("Ipv6Ranges", []))
                if not world:
                    continue
                if rule.get("IpProtocol") == "-1":
                    open_ports.update(NOTABLE_PORTS)   # every port, so all of them
                    continue
                lo, hi = rule.get("FromPort"), rule.get("ToPort")
                if lo is None:
                    continue
                open_ports.update(p for p in NOTABLE_PORTS if lo <= p <= (hi if hi is not None else lo))

            out.append(
                NormalizedResource(
                    provider="aws", mode=self.mode, resource_type="security_group",
                    resource_id=f"{g['GroupId']} ({g.get('GroupName', 'unnamed')})",
                    public_exposure=bool(open_ports),
                    encrypted=None,           # not a concept for a security group
                    open_ports=tuple(sorted(open_ports)),
                    raw={"group_id": g["GroupId"], "vpc_id": g.get("VpcId")},
                )
            )
        return out

    def _databases(self, session) -> list[NormalizedResource]:
        rds = session.client("rds")
        try:
            instances = rds.describe_db_instances().get("DBInstances", [])
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"Could not describe RDS instances: {exc}") from exc
        return [
            NormalizedResource(
                provider="aws", mode=self.mode, resource_type="rds_instance",
                resource_id=db["DBInstanceIdentifier"],
                public_exposure=bool(db.get("PubliclyAccessible")),
                encrypted=bool(db.get("StorageEncrypted")),
            )
            for db in instances
        ]

    def _volumes(self, session) -> list[NormalizedResource]:
        ec2 = session.client("ec2")
        try:
            volumes = ec2.describe_volumes().get("Volumes", [])
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"Could not describe EBS volumes: {exc}") from exc
        return [
            NormalizedResource(
                provider="aws", mode=self.mode, resource_type="ebs_volume",
                resource_id=v["VolumeId"], public_exposure=False,
                encrypted=bool(v.get("Encrypted")),
            )
            for v in volumes
        ]

    # ---------------------------------------------------------- identities

    def list_identities(self) -> list[NormalizedIdentity]:
        session = self.session()
        iam = session.client("iam")
        try:
            users = iam.list_users().get("Users", [])
            roles = iam.list_roles().get("Roles", [])
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"Could not list IAM principals: {exc}") from exc

        # CLARA's own identity is left out: it needs its grants, and fixing them
        # is refused anyway (it would lock CLARA out), so a finding there is noise.
        from app.remediation.aws_executor import _self_identity_names
        own = _self_identity_names(self)
        users = [u for u in users if u["UserName"] not in own]
        roles = [r for r in roles if r["RoleName"] not in own]

        out = [self._user(iam, u) for u in users]
        out += [self._role(iam, r) for r in roles]
        return [i for i in out if i is not None]

    def _user(self, iam, u: dict) -> NormalizedIdentity | None:
        from botocore.exceptions import ClientError
        name = u["UserName"]
        try:
            mfa = bool(iam.list_mfa_devices(UserName=name).get("MFADevices", []))
            actions = self._actions_for(iam, "user", name)
        except ClientError as exc:
            logger.warning("Cannot read IAM detail for user %s: %s", name, exc)
            return None

        return NormalizedIdentity(
            provider="aws", mode=self.mode, entity_type="user", entity_name=name,
            permissions=tuple(actions),
            last_used_days_ago=self._last_used(iam, name, u.get("PasswordLastUsed")),
            mfa_enabled=mfa,
        )

    def _role(self, iam, r: dict) -> NormalizedIdentity | None:
        from botocore.exceptions import ClientError
        name = r["RoleName"]
        try:
            actions = self._actions_for(iam, "role", name)
        except ClientError as exc:
            logger.warning("Cannot read IAM detail for role %s: %s", name, exc)
            return None

        return NormalizedIdentity(
            provider="aws", mode=self.mode, entity_type="role", entity_name=name,
            permissions=tuple(actions),
            last_used_days_ago=_days_since((r.get("RoleLastUsed") or {}).get("LastUsedDate")),
            mfa_enabled=None,          # MFA is not a concept for a role
        )

    def _actions_for(self, iam, kind: str, name: str) -> list[str]:
        """Resolve attached and inline policies into the actions they grant.

        This is what lets the over-privilege rule work identically against a
        real account and the demo seed: both end up describing an identity by
        what it can *do*, not by what its policies are *called*.
        """
        actions: list[str] = []

        if kind == "user":
            attached = iam.list_attached_user_policies(UserName=name).get("AttachedPolicies", [])
            inline_names = iam.list_user_policies(UserName=name).get("PolicyNames", [])
            get_inline = lambda p: iam.get_user_policy(UserName=name, PolicyName=p)  # noqa: E731
        else:
            attached = iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", [])
            inline_names = iam.list_role_policies(RoleName=name).get("PolicyNames", [])
            get_inline = lambda p: iam.get_role_policy(RoleName=name, PolicyName=p)  # noqa: E731

        for policy in attached:
            arn = policy.get("PolicyArn")
            if not arn:
                continue
            doc = self._managed_policy_document(iam, arn)
            if doc is None:
                # Fall back to the name so the identity is not silently reported
                # as having no permissions at all.
                actions.append(policy.get("PolicyName", arn))
                continue
            actions.extend(_actions_in(doc))

        for policy_name in inline_names:
            try:
                actions.extend(_actions_in(get_inline(policy_name).get("PolicyDocument")))
            except Exception:  # noqa: BLE001
                actions.append(policy_name)

        # Stable order, no duplicates — findings should not churn between scans
        # just because AWS returned policies in a different order.
        return sorted(set(actions))

    def _managed_policy_document(self, iam, arn: str) -> Any | None:
        from botocore.exceptions import ClientError
        try:
            version_id = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
            return iam.get_policy_version(PolicyArn=arn, VersionId=version_id)["PolicyVersion"]["Document"]
        except (ClientError, KeyError) as exc:
            logger.info("Cannot read policy document for %s: %s", arn, exc)
            return None

    def _last_used(self, iam, name: str, password_last_used) -> float | None:
        """The most recent of console sign-in and access-key use.

        A service account never signs in to the console, so password-only
        reporting would mark every automation identity as stale and bury the
        genuinely abandoned ones in noise.
        """
        from botocore.exceptions import ClientError
        candidates = [_days_since(password_last_used)]
        try:
            for key in iam.list_access_keys(UserName=name).get("AccessKeyMetadata", []):
                used = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])
                candidates.append(_days_since((used or {}).get("AccessKeyLastUsed", {}).get("LastUsedDate")))
        except (ClientError, KeyError):
            pass

        known = [c for c in candidates if c is not None]
        return min(known) if known else None


def _grants_everyone(principal) -> bool:
    """Whether a policy statement's Principal is the whole internet.

    AWS accepts three spellings for the same thing and a policy in the wild
    uses all of them: the bare string "*", {"AWS": "*"}, and {"AWS": ["*", ...]}.
    Matching only the first would miss the two that a console-generated policy
    actually produces.
    """
    if principal == "*":
        return True
    if isinstance(principal, dict):
        aws = principal.get("AWS")
        if aws == "*":
            return True
        if isinstance(aws, list) and "*" in aws:
            return True
    return False


def _actions_in(document) -> list[str]:
    """Pull every Action out of a policy document, whatever shape it arrives in.

    AWS returns the document as a dict, or as a URL-encoded JSON string, and
    Statement and Action are each either a single value or a list.
    """
    if document is None:
        return []
    if isinstance(document, str):
        try:
            document = json.loads(unquote(document))
        except (ValueError, TypeError):
            return []
    if not isinstance(document, dict):
        return []

    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    actions: list[str] = []
    for statement in statements:
        if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
            continue
        raw = statement.get("Action", statement.get("action", []))
        if isinstance(raw, str):
            raw = [raw]
        actions.extend(a for a in raw if isinstance(a, str))
    return actions


def _days_since(moment) -> float | None:
    """None rather than a guess — the agents treat unknown and zero differently."""
    if moment is None:
        return None
    if not isinstance(moment, datetime):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return max(0.0, (datetime.now(timezone.utc) - moment).total_seconds() / 86400)
