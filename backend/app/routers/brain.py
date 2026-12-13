"""Read surface over the analysis layer.

Scans, connections, approvals, audit and chat live in their own routers because
they write; everything here only reads what the last scan produced. The one
exception is the finding-status endpoint, which records a human judgement and
therefore persists it.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app import models
from app.agents import policy_agent
from app.connections import record
from app.core.database import get_db
from app.deps import get_current_user
from app.orchestrator import orchestrator

router = APIRouter(prefix="/api", tags=["analysis"])


def _fail(code: str, message: str, status: int, field: str | None = None):
    payload = {"code": code, "message": message}
    if field:
        payload["field"] = field
    raise HTTPException(status_code=status, detail={"error": payload})


# ------------------------------------------------------------ command center

@router.get("/dashboard/summary")
def dashboard_summary():
    return orchestrator.dashboard_summary()


# ---------------------------------------------------------------- investigate

@router.get("/findings")
def list_findings(
    severity: str | None = None,
    provider: str | None = None,
    category: str | None = None,
    status: str | None = None,
    q: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    findings = orchestrator.findings
    if status:
        findings = [f for f in findings if f.status == status]
    else:
        findings = [f for f in findings if f.status != "remediated"]
    if severity:
        findings = [f for f in findings if f.severity == severity]
    if provider:
        findings = [f for f in findings if f.provider == provider]
    if category:
        findings = [f for f in findings if f.category == category]
    if q:
        needle = q.lower()
        findings = [
            f for f in findings
            if needle in f.title.lower()
            or needle in f.resource_id.lower()
            or needle in f.description.lower()
        ]

    return {
        "findings": [f.to_contract() for f in findings[offset : offset + limit]],
        "total": len(findings),
    }


@router.get("/findings/{finding_id}")
def finding_detail(finding_id: str):
    detail = orchestrator.finding_detail(finding_id)
    if detail is None:
        _fail("not_found", "That finding no longer exists — a re-scan may have resolved it.", 404)
    return detail


class StatusRequest(BaseModel):
    status: str


@router.post("/findings/{finding_id}/status")
def set_finding_status(
    finding_id: str,
    body: StatusRequest,
    db: Session = Depends(get_db),
    user: models.User = Depends(get_current_user),
):
    if body.status not in {"open", "acknowledged", "remediated"}:
        _fail("invalid_status", f"{body.status!r} is not a status a finding can have.", 422, "status")

    updated = orchestrator.set_status(finding_id, body.status)
    if updated is None:
        _fail("not_found", "That finding no longer exists.", 404)

    # A judgement is not derivable from a scan, so it has to be written down.
    if body.status == "open":
        db.query(models.FindingDecision).filter(
            models.FindingDecision.finding_id == finding_id
        ).delete()
    else:
        db.merge(
            models.FindingDecision(finding_id=finding_id, status=body.status, actor=user.email)
        )

    record(
        db, actor=user.email, action=f"finding.{body.status}",
        target=updated.resource_id, outcome="success", detail=updated.title,
    )
    db.commit()
    return updated.to_contract()


@router.get("/policies/mappings")
def policy_mappings():
    return {"mappings": policy_agent.mapping_table()}


@router.get("/rbac/entities")
def rbac_entities():
    return {"entities": orchestrator.rbac_entities()}


# ---------------------------------------------------------------------- prove

@router.get("/compliance/results")
def compliance_results():
    return orchestrator.compliance()


@router.get("/reports/summary")
def report_summary():
    return orchestrator.report()
