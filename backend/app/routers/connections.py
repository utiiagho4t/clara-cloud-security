"""Cloud connections and the scans that run over them.

Note what is *not* here: nothing accepts, stores, or returns a secret. A live
AWS connection is described by a role ARN, and the deployment's own IAM
identity is what grants the right to assume it. If a request arrives carrying
access keys they are rejected rather than persisted — a prototype that teaches
its users to paste long-lived keys into a form has taught them the wrong habit.
"""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app import models
from app.connections import apply_decisions, record, run_scan
from app.routers.auth import user_payload
from app.core.database import get_db
from app.deps import get_current_user
from app.orchestrator import SCAN_STEPS, orchestrator

router = APIRouter(prefix="/api", tags=["connections"])

PROVIDERS = {"aws", "azure", "gcp"}

#: GCP's own rule for project ids: 6–30 characters, lowercase letters, digits
#: and hyphens, starting with a letter and not ending with a hyphen.
GCP_PROJECT_ID = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
MODES = {"live", "demo"}


def _fail(code: str, message: str, status: int, field: str | None = None):
    payload = {"code": code, "message": message}
    if field:
        payload["field"] = field
    raise HTTPException(status_code=status, detail={"error": payload})


class ConnectionRequest(BaseModel):
    provider: str
    mode: str
    display_name: str
    account_ref: str
    role_arn: str | None = None
    region: str = "us-east-1"
    # Present only so an accidental key paste can be refused loudly.
    credentials: dict | None = None


@router.get("/connections")
def list_connections(db: Session = Depends(get_db)):
    rows = db.query(models.Connection).order_by(models.Connection.created_at).all()
    return {"connections": [r.to_contract() for r in rows]}


@router.post("/connections", status_code=201)
def create_connection(
    body: ConnectionRequest,
    db: Session = Depends(get_db),
    user: models.User = Depends(get_current_user),
):
    if body.provider not in PROVIDERS:
        _fail("unsupported_provider", f"CLARA connects to AWS, Azure and GCP, not {body.provider}.", 422, "provider")
    if body.mode not in MODES:
        _fail("invalid_mode", "Mode has to be 'live' or 'demo'.", 422, "mode")
    if body.credentials:
        _fail(
            "credentials_not_accepted",
            "CLARA doesn't take access keys. Create a read-only role and give us its ARN instead.",
            422,
            "credentials",
        )
    if body.mode == "live" and body.provider == "aws" and not body.role_arn:
        _fail("role_arn_required", "A live AWS connection needs the ARN of a read-only role.", 422, "role_arn")
    if body.mode == "live" and body.provider == "gcp" and not GCP_PROJECT_ID.match(body.account_ref.strip()):
        _fail(
            "invalid_project_id",
            "A live GCP connection needs the project ID (e.g. my-project-123), not its display name or number.",
            422,
            "account_ref",
        )

    duplicate = (
        db.query(models.Connection)
        .filter(
            models.Connection.provider == body.provider,
            models.Connection.account_ref == body.account_ref,
            models.Connection.status != "disconnected",
        )
        .first()
    )
    if duplicate:
        _fail("already_connected", f"{body.account_ref} is already connected.", 409, "account_ref")

    row = models.Connection(
        provider=body.provider,
        mode=body.mode,
        display_name=body.display_name.strip() or body.account_ref,
        account_ref=body.account_ref.strip(),
        role_arn=body.role_arn,
        region=body.region,
        status="connected",
    )
    db.add(row)
    record(
        db, actor=user.email, action="connection.create", target=row.account_ref,
        outcome="success", detail=f"{row.provider} in {row.mode} mode",
    )
    db.commit()
    db.refresh(row)
    return row.to_contract()


@router.delete("/connections/{connection_id}")
def delete_connection(
    connection_id: str,
    db: Session = Depends(get_db),
    user: models.User = Depends(get_current_user),
):
    row = db.query(models.Connection).filter(models.Connection.id == connection_id).first()
    if row is None:
        _fail("not_found", "That connection doesn't exist.", 404)

    record(db, actor=user.email, action="connection.delete", target=row.account_ref, outcome="success")
    db.delete(row)
    db.commit()

    # Its findings are no longer ours to report — rescan so nothing lingers.
    run_scan(db, actor=user.email)
    apply_decisions(db)
    return {"deleted": True, "id": connection_id}


# --------------------------------------------------------------------- scans

class ScanRequest(BaseModel):
    connection_ids: list[str] | None = None


@router.post("/scans")
def start_scan(
    _: ScanRequest | None = None,
    db: Session = Depends(get_db),
    user: models.User = Depends(get_current_user),
):
    connected = db.query(models.Connection).filter(models.Connection.status != "disconnected").count()
    if connected == 0:
        _fail("no_connections", "Connect a cloud account first — there's nothing to scan yet.", 409)

    result = run_scan(db, actor=user.email)
    apply_decisions(db)

    return {
        "scan_id": result.scan_id,
        "status": "error" if result.errors else "complete",
        "started_at": result.started_at,
        "completed_at": result.completed_at,
        "progress": 1.0,
        "current_step": "Scan complete",
        "steps": result.steps,
        "findings_count": result.findings_count,
        "errors": result.errors,
    }


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str):
    for record_ in orchestrator.history:
        if record_.scan_id == scan_id:
            return {
                "scan_id": record_.scan_id,
                "status": "complete",
                "started_at": record_.completed_at,
                "completed_at": record_.completed_at,
                "progress": 1.0,
                "current_step": "Scan complete",
                "steps": [{"key": k, "label": label, "status": "complete"} for k, label in SCAN_STEPS],
                "findings_count": record_.open_count,
            }
    _fail("not_found", f"No scan with id {scan_id}.", 404)


@router.get("/settings")
def deployment_settings(
    db: Session = Depends(get_db),
    user: models.User = Depends(get_current_user),
):
    """What this deployment has turned on — and deliberately, no secrets.

    The Organisation screen has to answer "what am I actually running" without
    becoming a place credentials leak from. So the phrasing layer reports its
    provider and model and whether a key is *present*, never the key itself;
    there is no field here a secret could travel in even by mistake.

    Everything is read from settings rather than stored, because it is
    deployment state rather than user data: change the environment and restart,
    and this screen tells the truth about the new environment.
    """
    from app.core.config import settings

    rows = db.query(models.Connection).filter(models.Connection.status != "disconnected").all()

    provider = settings.LLM_PROVIDER
    from app import gemini_keys

    key_present = bool(
        gemini_keys.configured_keys() if provider == "gemini"
        else settings.ANTHROPIC_API_KEY if provider == "anthropic"
        else ""
    )
    model = (
        settings.GEMINI_MODEL if provider == "gemini"
        else settings.ANTHROPIC_MODEL if provider == "anthropic"
        else None
    )

    return {
        "user": user_payload(user, db),
        "deployment": {
            "database": "postgresql" if settings.DATABASE_URL.startswith("postgres") else "sqlite",
            "aws_region": settings.AWS_REGION,
            "azure_mode": settings.AZURE_MODE,
            "gcp_mode": settings.GCP_MODE,
            "phrasing": {
                "provider": provider,
                "model": model,
                # Whether a key exists, never what it is.
                "key_configured": key_present,
                # How many Gemini keys rotate, and how many are sitting out a
                # quota or invalid-key failure right now. Counts only.
                **(gemini_keys.status() if provider == "gemini" else {}),
                # Off unless a provider is chosen AND its key is present: a
                # provider set with no key is the failure mode that looks like
                # the layer being broken rather than unconfigured.
                "active": provider in ("gemini", "anthropic") and key_present,
                "timeout_seconds": settings.LLM_TIMEOUT_SECONDS,
            },
        },
        "connections": {
            "total": len(rows),
            "live": sum(1 for r in rows if r.mode == "live"),
            "demo": sum(1 for r in rows if r.mode == "demo"),
        },
    }
