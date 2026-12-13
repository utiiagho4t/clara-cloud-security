"""Compliance agent — scores the environment against control frameworks.

Two design choices matter here.

**Only score what can be tested.** A framework has hundreds of controls, most
needing evidence no scanner can gather — was the policy reviewed, was the
training delivered. Reporting those as passed because nothing detected a
failure inflates the score with a lie. So the scored control set is derived
from the rules the detectors declare, and the result says how many controls
that covers.

**Score controls by coverage, not pass/fail.** A control evaluated as a single
boolean across the whole estate fails the moment one resource is wrong, so
every real environment scores zero on everything and the number stops carrying
information. Instead each control is scored over the assets it actually applies
to: "9 of 11 storage resources deny public access" is both true and actionable,
and it improves visibly when one of the two is fixed.

Knowing which assets a control applies to is what the nullable fields in
contract 2 are for — an encryption control is scored only over resources where
encryption is a concept, never over the ones where it is meaningless.
"""
from __future__ import annotations

from typing import Callable

from app.agents import policy_agent, rbac_agent, threat_agent
from app.agents.base import SEVERITY_ORDER, Finding, Rule, ScanContext
from app.connectors.base import NormalizedIdentity, NormalizedResource

name = "compliance_agent"

FRAMEWORK_NAMES: dict[str, str] = {
    "cis_aws": "CIS AWS Foundations",
    "cis_azure": "CIS Microsoft Azure Foundations",
    "cis_gcp": "CIS Google Cloud Platform Foundation",
    "iso27001": "ISO/IEC 27001:2022 Annex A",
}

#: Human-readable names for the controls our rules can test.
CONTROL_NAMES: dict[str, str] = {
    "cis_aws:1.1": "No storage bucket is publicly readable",
    "cis_aws:1.10": "MFA is enabled for all console users",
    "cis_aws:1.12": "Credentials unused for 90 days are disabled",
    "cis_aws:1.16": "IAM policies grant least privilege, not wildcards",
    "cis_aws:2.1": "Encryption at rest is enabled for stored data",
    "cis_aws:4.1": "No security group allows 0.0.0.0/0 to admin ports",
    "cis_azure:1.1": "MFA is enabled for all privileged users",
    "cis_azure:1.23": "No custom role grants subscription-wide ownership",
    "cis_azure:2.1": "Storage and databases are encrypted at rest",
    "cis_azure:3.1": "Storage accounts deny public blob access",
    "cis_azure:4.1": "Network security groups restrict admin ports",
    "cis_gcp:1.2": "MFA is enabled for all non-service accounts",
    "cis_gcp:1.5": "No identity holds basic or service-admin roles it does not need",
    "cis_gcp:3.6": "Firewall rules do not allow SSH or RDP from 0.0.0.0/0",
    "cis_gcp:5.1": "Cloud Storage buckets are not anonymously or publicly accessible",
    "iso27001:A.9.2": "User access management follows least privilege",
    "iso27001:A.9.4": "Access to systems and applications is controlled",
    "iso27001:A.10.1": "Cryptographic controls protect stored data",
    "iso27001:A.13.1": "Network security management limits exposure",
}

ALL_RULES: tuple[Rule, ...] = threat_agent.RULES + rbac_agent.RULES + policy_agent.RULES

_NETWORK_TYPES = {"security_group", "nsg", "gcp_firewall"}

#: Which assets each rule is allowed to be scored over. Anything outside the
#: predicate is not a pass or a fail — it is simply not in scope.
_RESOURCE_SCOPE: dict[str, Callable[[NormalizedResource], bool]] = {
    "public_exposure": lambda r: True,
    "unencrypted_at_rest": lambda r: r.encrypted is not None,
    "management_port_open": lambda r: r.resource_type in _NETWORK_TYPES,
}

_IDENTITY_SCOPE: dict[str, Callable[[NormalizedIdentity], bool]] = {
    "over_privileged": lambda i: True,
    "mfa_missing": lambda i: i.mfa_enabled is not None,
    "stale_identity": lambda i: i.last_used_days_ago is not None,
    "high_risk_action_granted": lambda i: bool(i.permissions),
}


def _rules_by_control() -> dict[str, list[Rule]]:
    index: dict[str, list[Rule]] = {}
    for rule in ALL_RULES:
        for control in rule.controls:
            index.setdefault(control, []).append(rule)
    return index


def _in_scope(rule_key: str, ctx: ScanContext, provider_filter: str | None) -> set[tuple[str, str]]:
    """The assets a rule can be scored over, as (provider, id) pairs."""
    assets: set[tuple[str, str]] = set()

    resource_pred = _RESOURCE_SCOPE.get(rule_key)
    if resource_pred:
        for account, r in ctx.resources():
            if provider_filter and account.provider != provider_filter:
                continue
            if resource_pred(r):
                assets.add((account.provider, r.resource_id))

    identity_pred = _IDENTITY_SCOPE.get(rule_key)
    if identity_pred:
        for account, i in ctx.identities():
            if provider_filter and account.provider != provider_filter:
                continue
            if identity_pred(i):
                assets.add((account.provider, i.entity_name))

    return assets


#: CIS frameworks are provider-specific; ISO 27001 spans the whole estate.
_FRAMEWORK_PROVIDER = {"cis_aws": "aws", "cis_azure": "azure", "cis_gcp": "gcp", "iso27001": None}


def evaluate(findings: list[Finding], ctx: ScanContext | None = None) -> dict:
    """The `/api/compliance/results` shape in contracts/api.md.

    `passed_assets` and `total_assets` on each check are a proposed additive
    amendment to contract 1 — see the M2 notes. Existing consumers can ignore
    them; `passed` still answers "is this control fully satisfied".
    """
    ctx = ctx or ScanContext(accounts=[])
    by_control = _rules_by_control()
    open_by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        if f.status != "remediated":
            open_by_rule.setdefault(f.rule_key, []).append(f)

    frameworks: list[dict] = []
    scored_controls = 0
    weighted_total = 0.0

    for framework_key, framework_name in FRAMEWORK_NAMES.items():
        provider = _FRAMEWORK_PROVIDER[framework_key]
        controls = sorted(c for c in by_control if c.startswith(f"{framework_key}:"))
        if not controls:
            continue

        checks: list[dict] = []
        coverage_sum = 0.0
        passed = failed = 0

        for control in controls:
            in_scope: set[tuple[str, str]] = set()
            failing_assets: set[tuple[str, str]] = set()
            failing_findings: list[Finding] = []

            for rule in by_control[control]:
                in_scope |= _in_scope(rule.key, ctx, provider)
                for f in open_by_rule.get(rule.key, []):
                    if provider and f.provider != provider:
                        continue
                    failing_assets.add((f.provider, f.resource_id))
                    failing_findings.append(f)

            # Only assets the control is scored over can count against it. Policy
            # findings are keyed by action rather than by asset, so without this
            # intersection they would double-penalise identities that the RBAC
            # rules already mark as failing — and could push a control below zero.
            mapped_failures = failing_assets & in_scope
            total = len(in_scope) or len(failing_assets)
            if failing_findings and not mapped_failures:
                # Findings exist but none maps to a scored asset; charge one so the
                # control never reads as fully clean while something is open.
                clean = max(0, total - 1)
            else:
                clean = max(0, total - len(mapped_failures))
            coverage = 1.0 if total == 0 else clean / total
            ok = not failing_findings

            severity = (
                min((f.severity for f in failing_findings), key=lambda s: SEVERITY_ORDER[s])
                if failing_findings
                else "low"
            )

            checks.append(
                {
                    "id": control.split(":", 1)[1],
                    "name": CONTROL_NAMES.get(control, control),
                    "passed": ok,
                    "severity": severity,
                    "passed_assets": clean,
                    "total_assets": total,
                    "failing_findings": [f.id for f in failing_findings],
                }
            )
            coverage_sum += coverage
            passed += ok
            failed += not ok

        score = round(100 * coverage_sum / len(checks))
        scored_controls += len(checks)
        weighted_total += coverage_sum

        frameworks.append(
            {
                "key": framework_key,
                "name": framework_name,
                "score": score,
                "passed": passed,
                "failed": failed,
                "checks": checks,
            }
        )

    return {
        "overall_score": round(100 * weighted_total / scored_controls) if scored_controls else 100,
        "frameworks": frameworks,
        # Said plainly so nobody reads the score as full-framework coverage.
        "coverage_note": (
            f"CLARA scores the {scored_controls} controls it can test automatically, by the share of "
            "in-scope resources that satisfy each one. Controls needing documentary evidence are out "
            "of scope and are not counted."
        ),
    }
