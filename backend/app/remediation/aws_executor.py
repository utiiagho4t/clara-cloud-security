"""Applying real fixes to a real AWS account.

This is the only module in CLARA that changes anything in a cloud account.

**Every rule that can plausibly be fixed by a single reversible AWS call now
is.** What remains refused is refused for a *technical* reason — the API
genuinely has no in-place way to do it (encryption on an existing RDS
instance or EBS volume needs a rebuild) — or a *self-preservation* one (never
enforce MFA on the identity CLARA's own live connection is authenticating
as, because that would revoke the very credentials making the change). Those
two are the only refusals left; see NotFixableLive call sites below for
exactly where and why.

**Nothing happens without the before-state.** Each execution reads the current
configuration first and stores it, so the change can be undone. If the
before-state cannot be read, the fix does not run — an irreversible change is
not one an analyst can approve meaningfully.

**Plan, then apply, and they are the same code path.** `plan()` returns the
exact API calls that `apply()` will make. The simulation an analyst approves is
not a description of the fix written separately from it; it is the fix, not
executed.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

logger = logging.getLogger("clara.remediation.aws")

#: Grants broad enough that removing them is what "narrow the permissions"
#: means. Mirrors app/agents/rbac_agent.py's own definition of over-privileged.
_WILDCARD_GRANTS = {"*:*", "*", "Owner", "Contributor"}

#: An inline policy CLARA attaches itself, so it's unmistakably its own when
#: read back for rollback.
_MFA_POLICY_NAME = "clara-require-mfa"
_DENY_WITHOUT_MFA = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ClaraRequireMfa",
            "Effect": "Deny",
            "NotAction": ["iam:*", "sts:GetSessionToken"],
            "Resource": "*",
            "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}},
        }
    ],
}


@dataclass
class Step:
    """One API call, described precisely enough to be reviewed before it runs."""

    service: str
    operation: str
    params: dict[str, Any]
    describes: str

    def as_dict(self) -> dict:
        return {
            "service": self.service,
            "operation": self.operation,
            "params": self.params,
            "describes": self.describes,
        }


@dataclass
class Plan:
    steps: list[Step] = field(default_factory=list)
    before: dict[str, Any] = field(default_factory=dict)
    reversible: bool = True
    summary: str = ""


class NotFixableLive(Exception):
    """Raised with an explanation an analyst can act on."""


_PLANNERS = {
    "public_exposure": lambda f, c: _plan_public_exposure(f, c),
    "management_port_open": lambda f, c: _plan_revoke_ingress(f, c),
    "unencrypted_at_rest": lambda f, c: _plan_enable_encryption(f, c),
    "over_privileged": lambda f, c: _plan_remove_wildcard_grant(f, c),
    "high_risk_action_granted": lambda f, c: _plan_remove_action_grant(f, c),
    "mfa_missing": lambda f, c: _plan_require_mfa(f, c),
    "stale_identity": lambda f, c: _plan_disable_identity(f, c),
}


def plan(finding, connector) -> Plan:
    """Work out exactly what would be done, and capture what it would undo."""
    planner = _PLANNERS.get(finding.rule_key)
    if planner is None:
        raise NotFixableLive("CLARA has no live fix for this finding.")
    return planner(finding, connector)


def _plan_public_exposure(finding, connector) -> Plan:
    if finding.resource_type != "s3_bucket":
        raise NotFixableLive(
            "CLARA can only close public access automatically on S3 buckets. For "
            f"{finding.resource_type.replace('_', ' ')} the change depends on how it is "
            "reached, so it needs a human."
        )
    return _plan_block_public_access(finding, connector)


def apply(finding, connector, dry_run: bool) -> dict:
    """Run the plan, or describe it. Same code path either way."""
    p = plan(finding, connector)

    if dry_run:
        return {
            "applied": False,
            "summary": p.summary,
            "steps": [s.as_dict() for s in p.steps],
            "before": p.before,
            "reversible": p.reversible,
        }

    session = connector.session()
    results = []
    for step in p.steps:
        client = session.client(step.service)
        try:
            response = getattr(client, step.operation)(**step.params)
        except Exception as exc:  # noqa: BLE001
            # Partial failure is reported as partial. Claiming success because
            # the first call worked is how an audit trail becomes fiction.
            logger.error("Remediation step failed: %s.%s — %s", step.service, step.operation, exc)
            return {
                "applied": False,
                "failed_at": step.describes,
                "error": str(exc),
                "completed_steps": results,
                "summary": p.summary,
                "before": p.before,
                "reversible": p.reversible,
            }
        results.append(step.describes)

        if response is not None:
            logger.info("Remediation step ok: %s.%s", step.service, step.operation)

    return {
        "applied": True,
        "summary": p.summary,
        "steps": [s.as_dict() for s in p.steps],
        "completed_steps": results,
        "before": p.before,
        "reversible": p.reversible,
    }


def rollback(before: dict, connector) -> dict:
    """Put back exactly what was there, using the state captured at apply time."""
    kind = before.get("kind")
    session = connector.session()

    if kind == "s3_public_access_block":
        s3 = session.client("s3")
        previous = before.get("configuration")
        if previous is None:
            # There was no block before, so removing ours restores the original.
            s3.delete_public_access_block(Bucket=before["bucket"])
            return {"restored": "public access block removed, as it was before"}
        s3.put_public_access_block(
            Bucket=before["bucket"], PublicAccessBlockConfiguration=previous
        )
        return {"restored": f"previous public access block on {before['bucket']}"}

    if kind == "sg_ingress":
        ec2 = session.client("ec2")
        ec2.authorize_security_group_ingress(
            GroupId=before["group_id"], IpPermissions=before["permissions"]
        )
        return {"restored": f"{len(before['permissions'])} ingress rules on {before['group_id']}"}

    if kind == "s3_default_encryption":
        s3 = session.client("s3")
        if before.get("configuration") is None:
            s3.delete_bucket_encryption(Bucket=before["bucket"])
            return {"restored": "default encryption removed, as it was before"}
        s3.put_bucket_encryption(
            Bucket=before["bucket"], ServerSideEncryptionConfiguration=before["configuration"]
        )
        return {"restored": f"previous default encryption on {before['bucket']}"}

    if kind == "iam_wildcard_policies":
        iam = session.client("iam")
        _restore_entity_policies(iam, before["entity_type"], before["entity_name"], before["removed"])
        return {"restored": f"{len(before['removed'])} polic{'y' if len(before['removed']) == 1 else 'ies'} on {before['entity_name']}"}

    if kind == "iam_wildcard_policies_multi":
        iam = session.client("iam")
        for entity in before["entities"]:
            _restore_entity_policies(iam, entity["entity_type"], entity["entity_name"], entity["removed"])
        return {"restored": f"policies on {len(before['entities'])} identit{'y' if len(before['entities']) == 1 else 'ies'}"}

    if kind == "iam_mfa_policy":
        iam = session.client("iam")
        iam.delete_user_policy(UserName=before["entity_name"], PolicyName=before["policy_name"])
        return {"restored": f"MFA no longer required for {before['entity_name']}"}

    if kind == "iam_user_disabled":
        iam = session.client("iam")
        for key in before["access_keys"]:
            if key["status"] == "Active":
                iam.update_access_key(UserName=before["entity_name"], AccessKeyId=key["id"], Status="Active")
        return {"restored": f"{len(before['access_keys'])} access key(s) on {before['entity_name']}"}

    raise NotFixableLive(f"Nothing recorded that can be rolled back for {kind!r}.")


def _restore_entity_policies(iam, entity_type: str, entity_name: str, removed: list[dict]) -> None:
    for item in removed:
        if item["type"] == "managed":
            if entity_type == "user":
                iam.attach_user_policy(UserName=entity_name, PolicyArn=item["ref"])
            else:
                iam.attach_role_policy(RoleName=entity_name, PolicyArn=item["ref"])
        else:
            document = json.dumps(item["document"])
            if entity_type == "user":
                iam.put_user_policy(UserName=entity_name, PolicyName=item["ref"], PolicyDocument=document)
            else:
                iam.put_role_policy(RoleName=entity_name, PolicyName=item["ref"], PolicyDocument=document)


# ------------------------------------------------------------------- plans

_FULL_BLOCK = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def _plan_block_public_access(finding, connector) -> Plan:
    from botocore.exceptions import ClientError

    bucket = finding.resource_id
    s3 = connector.session().client("s3")

    try:
        existing = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError:
        existing = None          # No block at all — that is itself the before-state.
    except Exception as exc:  # noqa: BLE001
        raise NotFixableLive(
            f"Couldn't read the current public access settings for {bucket}, so this change "
            f"couldn't be undone afterwards: {exc}"
        ) from exc

    return Plan(
        steps=[
            Step(
                service="s3",
                operation="put_public_access_block",
                params={"Bucket": bucket, "PublicAccessBlockConfiguration": dict(_FULL_BLOCK)},
                describes=f"Block all four kinds of public access on {bucket}",
            )
        ],
        before={"kind": "s3_public_access_block", "bucket": bucket, "configuration": existing},
        reversible=True,
        summary=(
            f"Turn on all four public access blocks for {bucket}. Existing ACLs and bucket "
            "policies stay in place but stop granting public access, so this is undoable and "
            "changes no data."
        ),
    )


def _plan_revoke_ingress(finding, connector) -> Plan:
    from botocore.exceptions import ClientError

    group_id = (finding.raw_group_id if hasattr(finding, "raw_group_id") else None) or _group_id_from(finding)
    if not group_id:
        raise NotFixableLive(
            f"Couldn't work out which security group {finding.resource_id} refers to."
        )

    ec2 = connector.session().client("ec2")
    try:
        groups = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    except ClientError as exc:
        raise NotFixableLive(f"Couldn't read security group {group_id}: {exc}") from exc
    if not groups:
        raise NotFixableLive(f"Security group {group_id} no longer exists.")

    doomed = [rule for rule in groups[0].get("IpPermissions", []) if _is_world_open(rule)]
    if not doomed:
        raise NotFixableLive(
            f"{group_id} no longer has a rule open to the whole internet — it may already have "
            "been fixed. Re-scan to confirm."
        )

    ports = ", ".join(sorted({_describe_ports(r) for r in doomed}))
    return Plan(
        steps=[
            Step(
                service="ec2",
                operation="revoke_security_group_ingress",
                params={"GroupId": group_id, "IpPermissions": doomed},
                describes=f"Remove {len(doomed)} rule(s) open to 0.0.0.0/0 on {group_id}",
            )
        ],
        before={"kind": "sg_ingress", "group_id": group_id, "permissions": doomed},
        reversible=True,
        summary=(
            f"Remove the ingress rules on {group_id} that accept traffic from anywhere ({ports}). "
            "Rules limited to specific ranges are left alone, and the exact rules removed are "
            "recorded so they can be put back."
        ),
    )


def _group_id_from(finding) -> str | None:
    """Findings carry "sg-abc123 (name)" as the resource id."""
    token = finding.resource_id.split(" ", 1)[0].strip()
    return token if token.startswith("sg-") else None


def _is_world_open(rule: dict) -> bool:
    return any(r.get("CidrIp") == "0.0.0.0/0" for r in rule.get("IpRanges", [])) or any(
        r.get("CidrIpv6") == "::/0" for r in rule.get("Ipv6Ranges", [])
    )


def _describe_ports(rule: dict) -> str:
    if rule.get("IpProtocol") == "-1":
        return "all ports"
    lo, hi = rule.get("FromPort"), rule.get("ToPort")
    if lo is None:
        return "unspecified ports"
    return str(lo) if lo == hi else f"{lo}-{hi}"


def _plan_enable_encryption(finding, connector) -> Plan:
    from botocore.exceptions import ClientError

    if finding.resource_type != "s3_bucket":
        raise NotFixableLive(
            "Encryption can't be switched on for an existing "
            f"{finding.resource_type.replace('_', ' ')} in place — the data has to be copied "
            "into an encrypted replacement. That's a migration with downtime, not something "
            "CLARA applies while you watch."
        )

    bucket = finding.resource_id
    s3 = connector.session().client("s3")
    try:
        existing = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]
    except ClientError:
        existing = None
    except Exception as exc:  # noqa: BLE001
        raise NotFixableLive(
            f"Couldn't read the current encryption settings for {bucket}, so this change "
            f"couldn't be undone afterwards: {exc}"
        ) from exc

    config = {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}
    return Plan(
        steps=[
            Step(
                service="s3",
                operation="put_bucket_encryption",
                params={"Bucket": bucket, "ServerSideEncryptionConfiguration": config},
                describes=f"Turn on default AES256 encryption for new objects in {bucket}",
            )
        ],
        before={"kind": "s3_default_encryption", "bucket": bucket, "configuration": existing},
        reversible=True,
        summary=(
            f"Turn on default encryption for {bucket}. Objects already stored stay as they are — "
            "only writes made from now on are encrypted, since re-encrypting existing data means "
            "copying it and can't be done as a single reversible call."
        ),
    )


def _entity_policies(iam, entity_type: str, entity_name: str) -> list[dict]:
    """Every managed and inline policy attached to a user or role, document included."""
    out: list[dict] = []
    if entity_type == "user":
        attached = iam.list_attached_user_policies(UserName=entity_name).get("AttachedPolicies", [])
        inline_names = iam.list_user_policies(UserName=entity_name).get("PolicyNames", [])
        get_inline = lambda p: iam.get_user_policy(UserName=entity_name, PolicyName=p)["PolicyDocument"]  # noqa: E731
    else:
        attached = iam.list_attached_role_policies(RoleName=entity_name).get("AttachedPolicies", [])
        inline_names = iam.list_role_policies(RoleName=entity_name).get("PolicyNames", [])
        get_inline = lambda p: iam.get_role_policy(RoleName=entity_name, PolicyName=p)["PolicyDocument"]  # noqa: E731

    for policy in attached:
        arn = policy.get("PolicyArn")
        if not arn:
            continue
        try:
            version_id = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
            doc = iam.get_policy_version(PolicyArn=arn, VersionId=version_id)["PolicyVersion"]["Document"]
        except Exception:  # noqa: BLE001
            doc = None
        out.append({"type": "managed", "ref": arn, "document": doc})

    for name in inline_names:
        try:
            out.append({"type": "inline", "ref": name, "document": get_inline(name)})
        except Exception:  # noqa: BLE001
            continue

    return out


def _policy_actions(document: Any) -> list[str]:
    """Every action a policy document Allows. Same shape-tolerance as the connector's reader."""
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
        raw = statement.get("Action", [])
        actions.extend([raw] if isinstance(raw, str) else [a for a in raw if isinstance(a, str)])
    return actions


def _is_wildcard_grant(action: str) -> bool:
    return action in _WILDCARD_GRANTS or action.endswith(":*") or action.endswith("/*")


def _remove_matching_policies(policies: list[dict], matches) -> list[dict]:
    """Which of an entity's policies grant a matching action, ready to detach/delete."""
    return [p for p in policies if any(matches(a) for a in _policy_actions(p["document"]))]


def _detach_step(entity_type: str, entity_name: str, item: dict, describes: str) -> Step:
    """The real boto3 call that removes one policy — apply()'s generic executor
    dispatches on `service`/`operation`/`params` directly, so these have to be
    the actual IAM method name and its actual keyword arguments, not a label."""
    if item["type"] == "managed":
        operation = "detach_user_policy" if entity_type == "user" else "detach_role_policy"
        key = "UserName" if entity_type == "user" else "RoleName"
        params = {key: entity_name, "PolicyArn": item["ref"]}
    else:
        operation = "delete_user_policy" if entity_type == "user" else "delete_role_policy"
        key = "UserName" if entity_type == "user" else "RoleName"
        params = {key: entity_name, "PolicyName": item["ref"]}
    return Step(service="iam", operation=operation, params=params, describes=describes)


def _self_lockout_reason(action_phrase: str) -> str:
    return (
        "This is the identity behind CLARA's own live connection — either the session it's "
        f"calling AWS as, or the base credentials that session was assumed with. {action_phrase} "
        "would revoke the very access making the change, mid-change. Fix this one from a "
        "different identity, or by hand in the AWS console."
    )


def _plan_remove_wildcard_grant(finding, connector) -> Plan:
    if finding.resource_type not in ("user", "role"):
        raise NotFixableLive(
            f"CLARA can only narrow permissions on an IAM user or role directly; "
            f"{finding.resource_type.replace('_', ' ')} isn't one."
        )
    entity_type, entity_name = finding.resource_type, finding.resource_id
    if entity_name in _self_identity_names(connector):
        # A role is exactly as reachable here as a user — this is what actually
        # detached CLARARemediate from CLARARole itself and bricked every live
        # fix, including its own rollback, until a human re-attached it by hand.
        raise NotFixableLive(_self_lockout_reason("Narrowing its own grant here"))
    iam = connector.session().client("iam")
    policies = _entity_policies(iam, entity_type, entity_name)
    removed = _remove_matching_policies(policies, _is_wildcard_grant)
    if not removed:
        raise NotFixableLive(
            f"{entity_name} no longer holds a wildcard grant on any attached policy — it may "
            "already have been fixed. Re-scan to confirm."
        )

    steps = [
        _detach_step(
            entity_type, entity_name, item,
            f"Remove {'managed policy' if item['type'] == 'managed' else 'inline policy'} {item['ref']} from {entity_name}",
        )
        for item in removed
    ]
    return Plan(
        steps=steps,
        before={
            "kind": "iam_wildcard_policies",
            "entity_type": entity_type,
            "entity_name": entity_name,
            "removed": removed,
        },
        reversible=True,
        summary=(
            f"Remove {len(removed)} polic{'y' if len(removed) == 1 else 'ies'} from {entity_name} "
            "that grant a wildcard action. Every removed policy is kept, so this can be put back "
            "exactly as it was — but anything that genuinely depended on the wide grant stops "
            "working the moment this runs."
        ),
    )


def _plan_remove_action_grant(finding, connector) -> Plan:
    """high_risk_action_granted names a capability, not an identity — every holder
    gets fixed, except CLARA's own live identity: narrowing that one here would
    detach the very policy this call is running under (which is exactly what
    happened to CLARARole before this guard existed — it lost the grant needed
    to reattach itself, and only a root-account login could put it back)."""
    action = finding.resource_id
    iam = connector.session().client("iam")
    self_names = _self_identity_names(connector)

    try:
        candidates = [("user", u["UserName"]) for u in iam.list_users().get("Users", [])]
        candidates += [("role", r["RoleName"]) for r in iam.list_roles().get("Roles", [])]
    except Exception as exc:  # noqa: BLE001
        raise NotFixableLive(f"Couldn't list IAM identities to check: {exc}") from exc

    entities: list[dict] = []
    steps: list[Step] = []
    skipped_self: list[str] = []
    for entity_type, entity_name in candidates:
        policies = _entity_policies(iam, entity_type, entity_name)
        removed = _remove_matching_policies(policies, lambda a: a == action)
        if not removed:
            continue
        if entity_name in self_names:
            skipped_self.append(entity_name)
            continue
        entities.append({"entity_type": entity_type, "entity_name": entity_name, "removed": removed})
        for item in removed:
            steps.append(
                _detach_step(
                    entity_type, entity_name, item,
                    f"Remove the grant of {action} from {entity_name} ({item['ref']})",
                )
            )

    if not entities:
        if skipped_self:
            raise NotFixableLive(
                f"The only identity holding {action} is {', '.join(skipped_self)} — "
                + _self_lockout_reason("Removing its own grant here")
            )
        raise NotFixableLive(
            f"No identity currently holds {action} on a policy CLARA can read — it may already "
            "have been fixed. Re-scan to confirm."
        )

    summary = (
        f"Remove the grant of {action} from {len(entities)} identit{'y' if len(entities) == 1 else 'ies'}: "
        f"{', '.join(e['entity_name'] for e in entities)}. Each removed policy is kept for rollback."
    )
    if skipped_self:
        summary += (
            f" {', '.join(skipped_self)} also holds this grant but was left alone — it's the "
            "identity behind CLARA's own live connection."
        )

    return Plan(
        steps=steps,
        before={"kind": "iam_wildcard_policies_multi", "entities": entities},
        reversible=True,
        summary=summary,
    )


def _names_in_arn(arn: str) -> set[str]:
    """The IAM entity name(s) an ARN actually refers to.

    A user ARN (`.../user/Kenzo`) names one entity: the last path segment. An
    assumed-role ARN (`.../assumed-role/CLARARole/clara-scan`) names *two*
    different things that must not be conflated: `clara-scan` is the session
    (not a narrowable IAM entity — no planner ever targets a session name),
    and `CLARARole` is the role whose actual attached/inline policies this
    session is running under. Taking only the last segment, as a naive
    `rsplit("/", 1)` does, silently drops the role name — which is exactly
    the identity a wildcard/action-grant fix needs to refuse to touch. This
    is what let CLARA detach CLARARemediate from its own CLARARole in
    execution 71f17aff before this function was fixed to look here.
    """
    tail = arn.split(":", 5)[-1]
    parts = tail.split("/")
    if parts[0] == "assumed-role" and len(parts) >= 2:
        return {parts[1]}
    return {parts[-1]} if parts else set()


def _self_identity_names(connector) -> set[str]:
    """Every identity whose lockout would be self-inflicted.

    Three sources, not one:

    - The session the connector actually calls AWS as (the assumed role's own
      name, when there is one — see `_names_in_arn`).
    - The *base* credentials sitting on whatever machine is running this,
      found by opening a fresh session with no role assumed. A connection
      that assumes a role runs as that role's session, but the role was
      itself assumed using a human's real credentials, and narrowing that
      human is exactly as self-defeating as narrowing the session — they're
      both "the identity making this change" once you count where the base
      credentials actually came from.
    - Every principal named in the assumed role's own trust policy, best
      effort. The base-credentials check above only catches *today's*
      identity; the trust policy is the durable list of who is allowed to
      become this role at all, so narrowing any of them is just as
      self-defeating even if this particular session happened to be started
      by someone else. This needs `iam:GetRole`, which a read-only scanning
      policy may not grant — when it doesn't, this layer contributes nothing
      rather than failing the whole check.
    """
    names: set[str] = set()
    session_arn = None
    try:
        session_arn = connector.session().client("sts").get_caller_identity()["Arn"]
        names |= _names_in_arn(session_arn)
    except Exception:  # noqa: BLE001
        pass
    try:
        import boto3

        arn = boto3.session.Session().client("sts").get_caller_identity()["Arn"]
        names |= _names_in_arn(arn)
    except Exception:  # noqa: BLE001
        pass
    role_name = next(iter(_names_in_arn(session_arn)), None) if session_arn else None
    if role_name and "assumed-role" in session_arn:
        try:
            iam = connector.session().client("iam")
            trust = iam.get_role(RoleName=role_name)["Role"]["AssumeRolePolicyDocument"]
            for statement in trust.get("Statement", []):
                principal = statement.get("Principal", {})
                aws_principal = principal.get("AWS", []) if isinstance(principal, dict) else []
                for p in [aws_principal] if isinstance(aws_principal, str) else aws_principal:
                    names |= _names_in_arn(p) if p.startswith("arn:") else set()
        except Exception:  # noqa: BLE001
            pass
    return names


def _plan_require_mfa(finding, connector) -> Plan:
    if finding.resource_type != "user":
        raise NotFixableLive("MFA is enforced on IAM users; this identity isn't one.")

    entity_name = finding.resource_id
    if entity_name in _self_identity_names(connector):
        raise NotFixableLive(_self_lockout_reason("Enforcing MFA on it here"))

    return Plan(
        steps=[
            Step(
                service="iam",
                operation="put_user_policy",
                params={
                    "UserName": entity_name,
                    "PolicyName": _MFA_POLICY_NAME,
                    "PolicyDocument": json.dumps(_DENY_WITHOUT_MFA),
                },
                describes=f"Deny all actions for {entity_name} unless authenticated with MFA",
            )
        ],
        before={"kind": "iam_mfa_policy", "entity_name": entity_name, "policy_name": _MFA_POLICY_NAME},
        reversible=True,
        summary=(
            f"Attach a policy to {entity_name} that denies every action unless MFA is present on "
            "the session. This locks the holder out immediately if they haven't enrolled a "
            "device yet — warn them before applying, not after."
        ),
    )


def _plan_disable_identity(finding, connector) -> Plan:
    if finding.resource_type != "user":
        raise NotFixableLive(
            "There's no native way to disable an IAM role in one reversible call the way there "
            "is for a user's access keys — remove its trust policy or attached policies by hand."
        )

    entity_name = finding.resource_id
    if entity_name in _self_identity_names(connector):
        # Only reachable when the live connection runs on a base IAM user's own
        # access keys rather than an assumed role — but when it does, disabling
        # them here is the same self-inflicted lockout as the other two guards.
        raise NotFixableLive(_self_lockout_reason("Deactivating its own access keys here"))

    iam = connector.session().client("iam")
    try:
        keys = iam.list_access_keys(UserName=entity_name).get("AccessKeyMetadata", [])
    except Exception as exc:  # noqa: BLE001
        raise NotFixableLive(f"Couldn't read {entity_name}'s access keys: {exc}") from exc

    active = [k for k in keys if k["Status"] == "Active"]
    if not active:
        raise NotFixableLive(f"{entity_name} has no active access keys to disable already.")

    return Plan(
        steps=[
            Step(
                service="iam",
                operation="update_access_key",
                params={"UserName": entity_name, "AccessKeyId": k["AccessKeyId"], "Status": "Inactive"},
                describes=f"Deactivate access key {k['AccessKeyId']} for {entity_name}",
            )
            for k in active
        ],
        before={
            "kind": "iam_user_disabled",
            "entity_name": entity_name,
            "access_keys": [{"id": k["AccessKeyId"], "status": "Active"} for k in active],
        },
        reversible=True,
        summary=(
            f"Deactivate {len(active)} access key(s) for {entity_name}. A console password, if "
            "one exists, is left alone — deleting it can't be undone with the same password, so "
            "that part stays a decision for a person."
        ),
    )


def serialise_before(before: dict) -> str:
    """Stored as JSON; datetimes can appear inside EC2 rule structures."""
    return json.dumps(before, default=str)
