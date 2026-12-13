"""Turning stored connections into connectors, and scans into stored state.

This is the seam between M3's plumbing and M2's brain: the brain is handed a
list of things satisfying the Connector protocol and knows nothing about where
they came from.
"""
from __future__ import annotations

import json

from sqlalchemy.orm import Session

from app import models
from app.connectors.aws import AwsConnector
from app.connectors.azure import AzureConnector
from app.connectors.gcp import GcpConnector
from app.connectors import overlay
from app.connectors.base import Connector
from app.connectors.demo import DemoConnector
from app.orchestrator import ScanResult, orchestrator


def build_connector(row: models.Connection) -> Connector:
    """One row, one connector. Live and demo are interchangeable to the brain."""
    if row.mode == "demo":
        return DemoConnector(row.provider, row.account_ref)
    if row.provider == "aws":
        return AwsConnector(row.account_ref, region=row.region, role_arn=row.role_arn)
    if row.provider == "azure":
        return AzureConnector(row.account_ref)
    if row.provider == "gcp":
        return GcpConnector(row.account_ref)
    raise ValueError(f"Live scanning is not supported for {row.provider}.")


def connectors_for(db: Session) -> list[Connector]:
    rows = db.query(models.Connection).filter(models.Connection.status != "disconnected").all()
    return [build_connector(r) for r in rows]


def run_scan(db: Session, actor: str = "system", provider: str | None = None) -> ScanResult:
    """Scan every connected account and write back what the scan learned.

    `provider` re-reads only that cloud (after a fix or undo there); see Orchestrator.run_scan.
    """
    rows = db.query(models.Connection).filter(models.Connection.status != "disconnected").all()
    result = orchestrator.run_scan([build_connector(r) for r in rows], only_provider=provider)

    by_ref = {a.account_ref: a for a in result.accounts}
    for row in rows:
        snapshot = by_ref.get(row.account_ref)
        if snapshot is None or (provider and row.provider != provider):
            continue
        if snapshot.error:
            row.status = "error"
            row.error_message = snapshot.error
        else:
            row.status = "connected"
            row.error_message = None
            row.resource_count = len(snapshot.resources)
            row.last_scan_at = models.utcnow()

    record(
        db,
        actor=actor,
        action="scan.run",
        target=f"{len(rows)} connections",
        outcome="failure" if result.errors else "success",
        detail=f"{result.findings_count} findings, posture {result.posture_score}."
        + (f" Errors: {'; '.join(result.errors)}" if result.errors else ""),
    )
    db.commit()
    return result


def apply_decisions(db: Session) -> None:
    """Replay stored triage onto the in-memory findings after a restart or scan.

    Only `acknowledged` replays. "Remediated" is the scan's own conclusion —
    it means the problem stopped being detected. Replaying a stored
    "remediated" would suppress a genuinely recurring problem forever, which is
    exactly the failure a security tool must not have.
    """
    for decision in (
        db.query(models.FindingDecision)
        .filter(models.FindingDecision.status == "acknowledged")
        .all()
    ):
        orchestrator.set_status(decision.finding_id, decision.status)


def load_demo_mutations(db: Session) -> None:
    """Rehydrate the demo overlay so a restart keeps fixes that were applied."""
    overlay.reset()
    for row in db.query(models.DemoMutation).order_by(models.DemoMutation.applied_at).all():
        overlay.apply(row.provider, row.asset_id, json.loads(row.patch))


def record(
    db: Session,
    *,
    actor: str,
    action: str,
    outcome: str,
    target: str | None = None,
    detail: str | None = None,
    dry_run: bool = False,
) -> models.AuditEntry:
    """Write an audit entry. Callers commit; this never swallows a failure."""
    entry = models.AuditEntry(
        actor=actor, action=action, target=target,
        outcome=outcome, detail=detail, dry_run=dry_run,
    )
    db.add(entry)
    return entry
