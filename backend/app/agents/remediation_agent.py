"""Remediation agent — turns findings into proposed actions.

It proposes; it never executes. Execution lives behind an explicit human
approval in M3's layer, and there is no code path anywhere that skips it. The
plan attached to each action comes from the rule that produced the finding, so
what the analyst approves is exactly what the rule said it would do.
"""
from __future__ import annotations

from app.agents.compliance_agent import ALL_RULES
from app.agents.base import Finding

name = "remediation_agent"

_RULES = {rule.key: rule for rule in ALL_RULES}


def propose(findings: list[Finding]) -> list[dict]:
    """The `/api/remediation/actions` shape in contracts/api.md."""
    actions: list[dict] = []
    for f in findings:
        if f.status == "remediated":
            continue
        rule = _RULES.get(f.rule_key)
        if rule is None or not rule.plan:
            # No agreed plan means no proposal. Better a gap than a guess.
            continue

        actions.append(
            {
                "id": f"a_{f.id[2:]}",
                "finding_id": f.id,
                "title": _title(f),
                "provider": f.provider,
                "mode": f.mode,
                "risk": f.severity,
                "status": "pending",
                "plan": list(rule.plan),
                "reversible": rule.reversible,
                "created_at": f.created_at,
            }
        )
    return actions


def _title(f: Finding) -> str:
    verbs = {
        "public_exposure": "Block public access on",
        "unencrypted_at_rest": "Enable encryption at rest on",
        "management_port_open": "Close the open management port on",
        "over_privileged": "Scope down permissions for",
        "mfa_missing": "Require MFA for",
        "stale_identity": "Disable the unused identity",
        "high_risk_action_granted": "Narrow the grant of",
    }
    return f"{verbs.get(f.rule_key, 'Remediate')} {f.resource_id}"
