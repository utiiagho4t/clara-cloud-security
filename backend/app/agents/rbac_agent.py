"""RBAC agent — least-privilege analysis over identities.

Over-privileged grants, missing MFA, and identities nobody has used in months.
Severity is not fixed per rule: an over-privileged account used yesterday is a
live danger, while the same grant on an account dormant for six months is a
cleanup task. The agent says which.
"""
from __future__ import annotations

from app.agents.base import (
    AccountSnapshot,
    Evidence,
    Finding,
    Rule,
    ScanContext,
    Severity,
    build_finding,
)
from app.connectors.base import NormalizedIdentity

name = "rbac_agent"

#: Grants that confer effectively unlimited authority in their scope.
_ADMIN_GRANTS = {"*:*", "*", "Owner", "Contributor", "roles/owner", "roles/editor"}

#: An identity untouched for this long is treated as abandoned.
STALE_AFTER_DAYS = 90

#: Below this, an over-privileged identity is in active use — the dangerous case.
ACTIVE_WITHIN_DAYS = 30

RULES: tuple[Rule, ...] = (
    Rule(
        key="over_privileged",
        category="rbac",
        severity="high",
        summary="Identity holds broader permissions than its use requires",
        controls=("cis_aws:1.16", "cis_azure:1.23", "cis_gcp:1.5", "iso27001:A.9.2"),
        plan=(
            "Derive the permissions actually exercised over the last 90 days",
            "Replace the wildcard grant with a scoped policy covering only those actions",
            "Keep the old grant attached but inactive for one cycle in case of rollback",
        ),
        reversible=True,
    ),
    Rule(
        key="mfa_missing",
        category="rbac",
        severity="high",
        summary="Human identity can authenticate without a second factor",
        controls=("cis_aws:1.10", "cis_azure:1.1", "cis_gcp:1.2", "iso27001:A.9.4"),
        plan=(
            "Require MFA for this identity at the account or organisation level",
            "Notify the account holder before enforcement so they are not locked out",
        ),
        reversible=True,
    ),
    Rule(
        key="stale_identity",
        category="rbac",
        severity="medium",
        summary="Identity has not been used in months but retains its access",
        controls=("cis_aws:1.12", "iso27001:A.9.2"),
        plan=(
            "Disable the identity and leave it disabled for one cycle",
            "Delete it, or rotate its credentials if it turns out to still be needed",
        ),
        reversible=True,
    ),
)

_BY_KEY = {rule.key: rule for rule in RULES}


def _is_admin_grant(permission: str) -> bool:
    if permission in _ADMIN_GRANTS or permission.endswith(":*") or permission.endswith("/*"):
        return True
    # GCP's predefined service-admin roles (roles/storage.admin,
    # roles/iam.securityAdmin, ...) are its equivalent of s3:* or ec2:* —
    # full control over one service — so they count the same way.
    return permission.startswith("roles/") and permission.lower().endswith("admin")


def is_over_privileged(identity: NormalizedIdentity) -> bool:
    return any(_is_admin_grant(p) for p in identity.permissions)


def detect(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for account, identity in ctx.identities():
        findings.extend(_check(account, identity, ctx.timestamp))
    return findings


def _check(account: AccountSnapshot, i: NormalizedIdentity, created_at: str) -> list[Finding]:
    out: list[Finding] = []
    pretty = i.entity_type.replace("_", " ")
    days = i.last_used_days_ago

    if is_over_privileged(i):
        # An admin grant on an identity in daily use is the one to fix first.
        active = days is not None and days <= ACTIVE_WITHIN_DAYS
        severity: Severity = "critical" if active else "high"
        recency = (
            f"It was used {int(days)} day{'s' if int(days) != 1 else ''} ago, so this is live access, not a leftover."
            if active
            else f"It was last used {int(days)} days ago." if days is not None
            else "The provider does not report when it was last used."
        )
        out.append(
            build_finding(
                rule=_BY_KEY["over_privileged"],
                account=account,
                resource_type=i.entity_type,
                resource_id=i.entity_name,
                severity=severity,
                title=f"Over-privileged {pretty}",
                description=(
                    f"{i.entity_name} holds {', '.join(i.permissions)}, which grants far more than "
                    f"any single task needs. {recency}"
                ),
                recommendation=(
                    "Work out which actions this identity actually used over the last 90 days and "
                    "replace the wildcard grant with a policy scoped to those."
                ),
                created_at=created_at,
                evidence=(
                    Evidence("Granted permissions", ", ".join(i.permissions)),
                    Evidence("Last used", f"{int(days)} days ago" if days is not None else "unknown"),
                ),
            )
        )

    # `mfa_enabled is None` means MFA is not a concept for this identity type
    # (roles, service principals) — reporting it would be noise.
    if i.mfa_enabled is False:
        out.append(
            build_finding(
                rule=_BY_KEY["mfa_missing"],
                account=account,
                resource_type=i.entity_type,
                resource_id=i.entity_name,
                title="MFA not enabled",
                description=(
                    f"{i.entity_name} can sign in with a password alone. A single leaked or reused "
                    "credential is enough to take the account over."
                ),
                recommendation=(
                    "Enforce MFA at the account or organisation level, and warn the holder before "
                    "enforcement so they are not locked out."
                ),
                created_at=created_at,
                evidence=(Evidence("MFA", "disabled"),),
            )
        )

    if days is not None and days > STALE_AFTER_DAYS:
        out.append(
            build_finding(
                rule=_BY_KEY["stale_identity"],
                account=account,
                resource_type=i.entity_type,
                resource_id=i.entity_name,
                title="Stale identity still holds access",
                description=(
                    f"{i.entity_name} has not been used in {int(days)} days but still holds "
                    f"{', '.join(i.permissions)}. Dormant credentials are attractive precisely "
                    "because nobody notices them being used."
                ),
                recommendation=(
                    "Disable it and leave it disabled for a cycle. If nothing breaks, delete it; "
                    "if it turns out to be needed, rotate its credentials instead."
                ),
                created_at=created_at,
                evidence=(Evidence("Last used", f"{int(days)} days ago"),),
            )
        )

    return out


def entity_records(ctx: ScanContext) -> list[dict]:
    """The `RbacEntity` list in contracts/api.md — the Identities screen."""
    records: list[dict] = []
    for account, i in ctx.identities():
        records.append(
            {
                "id": f"e_{abs(hash((account.account_ref, i.entity_name))) % 10**8}",
                "entity_name": i.entity_name,
                "entity_type": i.entity_type,
                "provider": i.provider,
                "mode": i.mode,
                "permissions": list(i.permissions),
                "unused_days": int(i.last_used_days_ago) if i.last_used_days_ago is not None else None,
                "mfa_enabled": i.mfa_enabled,
                "over_privileged": is_over_privileged(i),
            }
        )
    return records
