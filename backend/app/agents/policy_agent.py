"""Policy agent — the cross-cloud half of the product.

AWS, Azure and GCP describe the same authority in different vocabularies, so a
permission audit that looks at each cloud separately misses the point: an
analyst wants to know "who can delete a database anywhere", not "who holds
rds:DeleteDBInstance", separately "who holds Microsoft.Sql/.../delete", and
separately again "who holds cloudsql.instances.delete".

This agent normalizes through a curated mapping table. It deliberately does not
attempt full semantic generalization of IAM — that is a research problem, and a
wrong answer here would be worse than no answer. The table is small, hand-checked,
and honest about its scope.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.agents.base import (
    AccountSnapshot,
    Evidence,
    Finding,
    Rule,
    ScanContext,
    build_finding,
)

name = "policy_agent"


@dataclass(frozen=True)
class Mapping:
    aws_action: str
    azure_action: str
    category: str
    risk_level: str
    #: GCP's name for the same authority. A predefined role where GCP has no
    #: single permission that matches (roles/storage.admin for s3:*), a
    #: permission where it does (storage.objects.delete for s3:DeleteObject).
    gcp_action: str = ""


#: Curated AWS ↔ Azure ↔ GCP equivalences. Extending this is a normal PR;
#: changing the risk level of an existing row is a judgement call worth
#: discussing first.
MAPPINGS: tuple[Mapping, ...] = (
    Mapping("s3:GetObject", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", "storage_read", "low", "storage.objects.get"),
    Mapping("s3:PutObject", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write", "storage_write", "medium", "storage.objects.create"),
    Mapping("s3:DeleteObject", "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete", "storage_write", "high", "storage.objects.delete"),
    Mapping("s3:*", "Microsoft.Storage/*", "storage_admin", "high", "roles/storage.admin"),
    Mapping("ec2:RunInstances", "Microsoft.Compute/virtualMachines/write", "compute_admin", "medium", "compute.instances.create"),
    Mapping("ec2:TerminateInstances", "Microsoft.Compute/virtualMachines/delete", "compute_admin", "high", "compute.instances.delete"),
    Mapping("ec2:*", "Microsoft.Compute/*", "compute_admin", "high", "roles/compute.admin"),
    Mapping("rds:DeleteDBInstance", "Microsoft.Sql/servers/databases/delete", "data_admin", "critical", "cloudsql.instances.delete"),
    Mapping("iam:CreateUser", "Microsoft.Authorization/roleAssignments/write", "identity_admin", "critical", "iam.serviceAccounts.create"),
    Mapping("iam:AttachUserPolicy", "Microsoft.Authorization/roleAssignments/write", "identity_admin", "critical", "resourcemanager.projects.setIamPolicy"),
    Mapping("iam:*", "Microsoft.Authorization/*", "identity_admin", "critical", "roles/iam.securityAdmin"),
    # AWS writes unrestricted access two ways depending on where you look:
    # AdministratorAccess grants Action "*", while an inline policy usually says
    # "*:*". Both mean the same thing, and missing either would hide the single
    # most serious grant there is.
    Mapping("*:*", "Owner", "full_admin", "critical", "roles/owner"),
    Mapping("*", "Owner", "full_admin", "critical", "roles/owner"),
)

#: Built-in roles expand to the AWS-side actions an analyst would compare them
#: to. Azure and GCP both grant mostly through roles rather than raw actions.
_ROLE_EXPANSIONS: dict[str, dict[str, tuple[str, ...]]] = {
    "azure": {
        "Owner": ("*:*",),
        "Contributor": ("ec2:*", "s3:*"),
    },
    "gcp": {
        "roles/owner": ("*:*",),
        # Editor is GCP's basic "change almost anything" role — the same shape
        # as Azure's Contributor, and CIS GCP 1.5 flags it for the same reason.
        "roles/editor": ("ec2:*", "s3:*"),
        "roles/cloudsql.admin": ("rds:DeleteDBInstance",),
    },
}

_CLOUD_NAMES = {"aws": "AWS", "azure": "Azure", "gcp": "GCP"}
_POLICY_RESOURCE_TYPE = {"aws": "iam_policy", "azure": "role_assignment", "gcp": "iam_binding"}


def native_action(mapping: Mapping, provider: str) -> str:
    """How `provider` itself names the authority a mapping row describes."""
    if provider == "azure":
        return mapping.azure_action
    if provider == "gcp":
        return mapping.gcp_action
    return mapping.aws_action


RULES: tuple[Rule, ...] = (
    Rule(
        key="high_risk_action_granted",
        category="policy",
        severity="high",
        summary="A high-risk action is granted somewhere in the environment",
        controls=("cis_aws:1.16", "cis_azure:1.23", "cis_gcp:1.5", "iso27001:A.9.2"),
        plan=(
            "Confirm whether any workload still needs this action",
            "Scope the grant to specific resources, or add a condition that narrows it",
            "Remove the grant from identities that do not need it",
        ),
        reversible=True,
    ),
)

_RULE = RULES[0]


def mapping_table() -> list[dict]:
    """The `mappings` array in contracts/api.md — the Policy comparison screen."""
    return [
        {
            "aws_action": m.aws_action,
            "azure_action": m.azure_action,
            "gcp_action": m.gcp_action,
            "category": m.category,
            "risk_level": m.risk_level,
        }
        for m in MAPPINGS
    ]


def _normalize(provider: str, permission: str) -> list[Mapping]:
    """Resolve one granted permission to the mapping rows it corresponds to."""
    if provider == "aws":
        return [m for m in MAPPINGS if m.aws_action == permission]
    candidates = _ROLE_EXPANSIONS.get(provider, {}).get(permission, ())
    if candidates:
        return [m for m in MAPPINGS if m.aws_action in candidates]
    return [m for m in MAPPINGS if permission and native_action(m, provider) == permission]


def detect(ctx: ScanContext) -> list[Finding]:
    # Group by account and action: one finding per risky capability, listing
    # every identity that holds it, rather than a near-duplicate finding each.
    grouped: dict[tuple[str, str], tuple[AccountSnapshot, Mapping, list[str]]] = {}

    for account, identity in ctx.identities():
        for permission in identity.permissions:
            for mapping in _normalize(account.provider, permission):
                if mapping.risk_level not in ("high", "critical"):
                    continue
                key = (account.account_ref, mapping.aws_action)
                if key not in grouped:
                    grouped[key] = (account, mapping, [])
                holders = grouped[key][2]
                if identity.entity_name not in holders:
                    holders.append(identity.entity_name)

    findings: list[Finding] = []
    for account, mapping, holders in grouped.values():
        native = native_action(mapping, account.provider)
        others = [
            (_CLOUD_NAMES[p], native_action(mapping, p))
            for p in ("aws", "azure", "gcp")
            if p != account.provider and native_action(mapping, p)
        ]
        equivalents = " and ".join(f"{action} in {cloud}" for cloud, action in others)
        held_by = ", ".join(holders)

        findings.append(
            build_finding(
                rule=_RULE,
                account=account,
                resource_type=_POLICY_RESOURCE_TYPE.get(account.provider, "iam_policy"),
                resource_id=native,
                severity=mapping.risk_level,  # type: ignore[arg-type]
                title=f"High-risk action granted: {native}",
                description=(
                    f"{len(holders)} identit{'y' if len(holders) == 1 else 'ies'} in this account "
                    f"can perform {native} ({mapping.category.replace('_', ' ')}): {held_by}. "
                    f"The equivalent capability is {equivalents}, so this is the same authority "
                    "you would audit there."
                ),
                recommendation=(
                    "Check whether any workload still needs this action. If it does, scope the grant "
                    "to specific resources or add a condition; if not, remove it."
                ),
                created_at=ctx.timestamp,
                evidence=(
                    Evidence("Granted to", held_by),
                    *(Evidence(f"{cloud} equivalent", action) for cloud, action in others),
                    Evidence("Capability class", mapping.category.replace("_", " ")),
                ),
            )
        )

    return findings
