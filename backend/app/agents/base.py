"""Shared vocabulary for the analysis layer.

Two things matter here.

**Findings have stable identities.** A finding's id is derived from what it is
about — the account, the resource, and the rule that fired — not from a
database sequence. That means the same misconfiguration keeps the same id
across re-scans, so an analyst's decision to acknowledge something survives the
next scan instead of being wiped and re-created as a new "open" finding.

**Rules are data, not prose.** Each detector declares its rules up front, with
the framework controls each one fails and the remediation steps it implies.
Compliance scoring and remediation planning then read that structure directly,
rather than string-matching on finding titles.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Literal, Protocol

from app.connectors.base import (
    Connector,
    ConnectorError,
    Mode,
    NormalizedIdentity,
    NormalizedResource,
    Provider,
)

Severity = Literal["critical", "high", "medium", "low"]
Category = Literal["threat", "rbac", "policy"]
Status = Literal["open", "acknowledged", "remediated"]

SEVERITY_ORDER: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class Rule:
    """One thing an agent knows how to detect."""

    key: str
    category: Category
    severity: Severity
    summary: str
    #: Control ids this rule fails, as "framework:control".
    controls: tuple[str, ...] = ()
    #: Ordered remediation steps, shown to the analyst before they approve.
    plan: tuple[str, ...] = ()
    #: Whether the remediation can be undone without data loss.
    reversible: bool = True


@dataclass(frozen=True)
class Evidence:
    label: str
    value: str


@dataclass(frozen=True)
class Finding:
    id: str
    provider: Provider
    mode: Mode
    resource_type: str
    resource_id: str
    category: Category
    severity: Severity
    title: str
    description: str
    recommendation: str
    status: Status
    created_at: str
    rule_key: str
    evidence: tuple[Evidence, ...] = ()

    def to_contract(self) -> dict:
        """Exactly the `Finding` object in contracts/api.md — nothing more."""
        return {
            "id": self.id,
            "provider": self.provider,
            "mode": self.mode,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "recommendation": self.recommendation,
            "status": self.status,
            "created_at": self.created_at,
        }


def finding_id(account_ref: str, resource_id: str, rule_key: str) -> str:
    """Stable across scans: the same problem on the same resource keeps its id."""
    digest = hashlib.sha1(f"{account_ref}|{resource_id}|{rule_key}".encode()).hexdigest()
    return f"f_{digest[:12]}"


@dataclass
class AccountSnapshot:
    """What one connector returned during one scan."""

    provider: Provider
    mode: Mode
    account_ref: str
    resources: list[NormalizedResource] = field(default_factory=list)
    identities: list[NormalizedIdentity] = field(default_factory=list)
    error: str | None = None

    @classmethod
    def capture(cls, connector: Connector) -> "AccountSnapshot":
        try:
            return cls(
                provider=connector.provider,
                mode=connector.mode,
                account_ref=connector.account_ref,
                resources=list(connector.list_resources()),
                identities=list(connector.list_identities()),
            )
        except ConnectorError as exc:
            # One unreachable account must not abort the whole scan.
            return cls(
                provider=connector.provider,
                mode=connector.mode,
                account_ref=connector.account_ref,
                error=str(exc),
            )


@dataclass
class ScanContext:
    """Everything the detectors see. No agent reaches past this."""

    accounts: list[AccountSnapshot]
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def timestamp(self) -> str:
        return self.now.replace(microsecond=0).isoformat().replace("+00:00", "Z")

    def resources(self) -> Iterable[tuple[AccountSnapshot, NormalizedResource]]:
        for account in self.accounts:
            for resource in account.resources:
                yield account, resource

    def identities(self) -> Iterable[tuple[AccountSnapshot, NormalizedIdentity]]:
        for account in self.accounts:
            for identity in account.identities:
                yield account, identity


class Detector(Protocol):
    """An agent that turns cloud state into findings."""

    name: str
    rules: tuple[Rule, ...]

    def detect(self, ctx: ScanContext) -> list[Finding]: ...


def build_finding(
    *,
    rule: Rule,
    account: AccountSnapshot,
    resource_type: str,
    resource_id: str,
    title: str,
    description: str,
    recommendation: str,
    created_at: str,
    severity: Severity | None = None,
    evidence: tuple[Evidence, ...] = (),
) -> Finding:
    return Finding(
        id=finding_id(account.account_ref, resource_id, rule.key),
        provider=account.provider,
        mode=account.mode,
        resource_type=resource_type,
        resource_id=resource_id,
        category=rule.category,
        severity=severity or rule.severity,
        title=title,
        description=description,
        recommendation=recommendation,
        status="open",
        created_at=created_at,
        rule_key=rule.key,
        evidence=evidence,
    )


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """Severity first, then newest — the order every surface displays them in."""
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.resource_id))
