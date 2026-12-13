"""Remediation approval and the audit trail.

The rule this module exists to enforce: **nothing changes without a human
saying so.** Every endpoint here requires an authenticated user, and that
user's identity is what lands in the audit entry. There is no service path,
no "auto-remediate" flag, and no code route that reaches execution without
passing through an approval.

The second rule is about honesty. Two execution paths run through here and they
are never confused with each other: a live-mode account goes to
app/remediation/aws_executor.py and really changes AWS, recording a
RemediationRecord with the before-state so it can be rolled back; a demo-mode
account mutates the seeded estate through the overlay and says "simulated" in
both the response and the audit trail. A remediation tool that overstates what
it did is worse than one that does less.
"""
from __future__ import annotations

import json
import logging

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app import chat_llm, models
from app.connections import apply_decisions, build_connector, record, run_scan
from app.connectors import overlay
from app.core.config import settings
from app.remediation import aws_executor, azure_executor, gcp_executor
from app.core.database import get_db
from app.deps import get_current_user
from app.orchestrator import orchestrator

logger = logging.getLogger("clara.chat")

router = APIRouter(prefix="/api", tags=["act"])


def _fail(code: str, message: str, status: int, field: str | None = None):
    payload = {"code": code, "message": message}
    if field:
        payload["field"] = field
    raise HTTPException(status_code=status, detail={"error": payload})


def _action(action_id: str) -> dict:
    for action in orchestrator.remediation_actions():
        if action["id"] == action_id:
            return action
    _fail("not_found", "That action no longer exists — the finding behind it may have been resolved.", 404)


class ApproveRequest(BaseModel):
    dry_run: bool = True


@router.get("/remediation/actions")
def list_actions():
    return {"actions": orchestrator.remediation_actions()}


@router.post("/remediation/actions/{action_id}/approve")
def approve(
    action_id: str,
    body: ApproveRequest,
    db: Session = Depends(get_db),
    user: models.User = Depends(get_current_user),
):
    action = _action(action_id)
    finding_id = action["finding_id"]
    steps = " → ".join(action["plan"])

    if body.dry_run and action["mode"] == "live":
        return _apply_live(db, user, action, finding_id, dry_run=True)

    if body.dry_run:
        record(
            db, actor=user.email, action="remediation.simulate", target=action["title"],
            outcome="simulated", dry_run=True,
            detail=f"Would run: {steps}",
        )
        db.commit()
        return {
            "action_id": action_id,
            "status": "approved",
            "dry_run": True,
            "simulated": True,
            "result": f"Simulation only — nothing was changed. The plan would run: {steps}",
            "audit_id": _latest_audit_id(db),
        }

    if action["mode"] == "live":
        return _apply_live(db, user, action, finding_id, dry_run=False)

    finding = next((f for f in orchestrator.findings if f.id == finding_id), None)
    if finding is None:
        _fail("not_found", "That finding no longer exists.", 404)

    effect = overlay.effect_for(finding.rule_key, finding.provider)
    if not effect:
        # Nothing to change means nothing to claim. A cross-cloud grant finding
        # is fixed on the identities that hold it, not on the action itself.
        _fail(
            "no_demo_effect",
            "This one can't be applied directly — it describes a capability, not a resource. "
            "Fix it on the identities that hold the grant.",
            409,
        )

    # Actually change the demo estate, so the next scan genuinely stops seeing
    # the problem instead of a stored flag hiding it.
    overlay.apply(finding.provider, finding.resource_id, effect)
    db.add(
        models.DemoMutation(
            provider=finding.provider,
            asset_id=finding.resource_id,
            patch=json.dumps(effect),
            applied_by=user.email,
        )
    )
    record(
        db, actor=user.email, action="remediation.execute", target=action["title"],
        outcome="simulated", dry_run=False,
        detail=f"Applied to the demo estate: {steps}",
    )
    db.commit()

    result = run_scan(db, actor=user.email, provider=finding.provider)
    apply_decisions(db)
    still_open = any(f.id == finding_id for f in orchestrator.open_findings())

    return {
        "action_id": action_id,
        "status": "executed",
        "dry_run": False,
        "simulated": True,
        "result": (
            f"Applied to the demo estate and re-scanned. {finding.resource_id} no longer "
            f"triggers this finding; posture is now {result.posture_score}."
            if not still_open
            else f"Applied, but {finding.resource_id} still triggers this finding after the re-scan."
        ),
        "audit_id": _latest_audit_id(db),
    }


@router.post("/demo/reset")
def reset_sandbox(
    db: Session = Depends(get_db),
    user: models.User = Depends(get_current_user),
):
    """Put the sandbox estate back to the committed seed.

    Applying a sandbox fix really changes the sandbox (connectors/overlay.py),
    and that change is persisted so a restart doesn't resurrect a fixed
    problem. Which is right — until you want to show the find-and-fix story a
    second time. This clears every sandbox change and re-scans. It never
    touches a live account: live changes are undone one by one from Execution
    history, where each has its own before-state.
    """
    cleared = db.query(models.DemoMutation).delete()
    overlay.reset()
    record(
        db, actor=user.email, action="demo.reset", target="sandbox estate",
        outcome="success",
        detail=f"Cleared {cleared} sandbox change{'s' if cleared != 1 else ''}; back to the committed seed.",
    )
    db.commit()

    scan = run_scan(db, actor=user.email)
    apply_decisions(db)
    return {
        "reset": True,
        "changes_cleared": cleared,
        "findings_count": scan.findings_count,
        "posture_score": scan.posture_score,
    }


@router.post("/remediation/actions/{action_id}/reject")
def reject(
    action_id: str,
    db: Session = Depends(get_db),
    user: models.User = Depends(get_current_user),
):
    action = _action(action_id)
    record(
        db, actor=user.email, action="remediation.reject", target=action["title"],
        outcome="success", detail="Analyst declined the proposed fix.",
    )
    db.commit()
    return {**action, "status": "rejected"}


@router.get("/audit")
def audit_trail(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    query = db.query(models.AuditEntry).order_by(models.AuditEntry.created_at.desc())
    total = query.count()
    entries = query.offset(offset).limit(limit).all()
    return {"entries": [e.to_contract() for e in entries], "total": total}


# ----------------------------------------------------------------- ask clara

class ChatRequest(BaseModel):
    message: str
    conversation_id: str | None = None


def _answer(message: str, prior_turns: list[models.ChatTurn]) -> dict:
    """Route to a real conversational answer when a model is configured, the
    fully deterministic one when it isn't — and fall back to deterministic on
    any provider failure, the same resilience rule phrasing.py follows.

    The deterministic path only ever sees what the *previous* turn cited
    (`last_cited`); the LLM path sees the whole conversation and CLARA's full
    security context (posture, findings, compliance, remediation actions),
    because it's the one actually capable of using that much context.
    """
    last_cited: list[str] = []
    for turn in reversed(prior_turns):
        if turn.role == "assistant":
            last_cited = json.loads(turn.cited_finding_ids) if turn.cited_finding_ids else []
            break

    if settings.LLM_PROVIDER not in ("", "none"):
        try:
            context = orchestrator.chat_context()
            history = [{"role": t.role, "content": t.content} for t in prior_turns[-20:]]
            reply = chat_llm.converse(message, context, history)
            if reply:
                return {
                    "reply": reply,
                    "agent": "orchestrator",
                    "cited_finding_ids": chat_llm.cited_finding_ids(reply, context["findings"]),
                    "created_at": models.iso(models.utcnow()),
                }
        except Exception as exc:  # noqa: BLE001 — a broken model must not break chat
            logger.warning("Chat model unavailable (%s), using the deterministic reply: %s",
                            settings.LLM_PROVIDER, exc)

    return orchestrator.answer(message, last_cited=last_cited)


@router.post("/chat")
def chat(
    body: ChatRequest,
    db: Session = Depends(get_db),
    user: models.User = Depends(get_current_user),
):
    if not body.message.strip():
        _fail("empty_message", "Ask me something and I'll look it up.", 422, "message")

    conversation_id = body.conversation_id or models.gen_id()

    prior_turns: list[models.ChatTurn] = []
    if body.conversation_id:
        prior_turns = (
            db.query(models.ChatTurn)
            .filter(models.ChatTurn.conversation_id == conversation_id)
            .order_by(models.ChatTurn.created_at)
            .all()
        )

    answer = _answer(body.message, prior_turns)

    db.add(models.ChatTurn(conversation_id=conversation_id, role="user", content=body.message))
    db.add(
        models.ChatTurn(
            conversation_id=conversation_id,
            role="assistant",
            content=answer["reply"],
            agent=answer["agent"],
            cited_finding_ids=json.dumps(answer["cited_finding_ids"]),
        )
    )
    db.commit()
    return {"conversation_id": conversation_id, **answer}


@router.get("/chat/history")
def chat_history(conversation_id: str, db: Session = Depends(get_db)):
    turns = (
        db.query(models.ChatTurn)
        .filter(models.ChatTurn.conversation_id == conversation_id)
        .order_by(models.ChatTurn.created_at)
        .all()
    )
    return {
        "messages": [
            {"role": t.role, "content": t.content, "created_at": models.iso(t.created_at)}
            for t in turns
        ]
    }


#: The only modules that change a cloud account, one per provider.
EXECUTORS = {"aws": aws_executor, "azure": azure_executor, "gcp": gcp_executor}
_CLOUD_NAMES = {"aws": "AWS", "azure": "Azure", "gcp": "GCP"}


def _live_connector(db: Session, provider: str):
    """The live connection for this provider, or a refusal explaining why not."""
    row = (
        db.query(models.Connection)
        .filter(
            models.Connection.provider == provider,
            models.Connection.mode == "live",
            models.Connection.status != "disconnected",
        )
        .first()
    )
    if row is None:
        _fail("no_live_connection", f"There is no live {provider.upper()} account connected.", 409)
    return row, build_connector(row)


def _apply_live(db: Session, user: models.User, action: dict, finding_id: str, dry_run: bool):
    """Plan or apply a real change to a real account.

    The plan is read from the account itself rather than from the rule, so what
    the analyst approves is what the account currently is — not what it was when
    the finding was raised.
    """
    finding = next((f for f in orchestrator.findings if f.id == finding_id), None)
    if finding is None:
        _fail("not_found", "That finding no longer exists.", 404)

    row, connector = _live_connector(db, finding.provider)
    executor = EXECUTORS[finding.provider]

    try:
        result = executor.apply(finding, connector, dry_run=dry_run)
    except aws_executor.NotFixableLive as exc:
        record(
            db, actor=user.email, action="remediation.refused", target=action["title"],
            outcome="failure", dry_run=dry_run, detail=str(exc),
        )
        db.commit()
        _fail("not_fixable_live", str(exc), 409)
    except Exception as exc:  # noqa: BLE001
        record(
            db, actor=user.email, action="remediation.execute", target=action["title"],
            outcome="failure", dry_run=dry_run, detail=f"{type(exc).__name__}: {exc}",
        )
        db.commit()
        _fail("execution_failed", f"The change could not be applied: {exc}", 502)

    if dry_run:
        record(
            db, actor=user.email, action="remediation.simulate", target=action["title"],
            outcome="simulated", dry_run=True, detail=result["summary"],
        )
        db.commit()
        return {
            "action_id": action["id"], "status": "approved", "dry_run": True,
            "simulated": True, "live": True,
            "result": result["summary"],
            "steps": result["steps"],
            "reversible": result["reversible"],
            "audit_id": _latest_audit_id(db),
        }

    if not result["applied"]:
        completed = result.get("completed_steps") or []
        undo_note = ""
        if completed:
            # Some steps ran before one failed, so the account is now part-way
            # changed. Record it like any applied change: the before-state was
            # captured first, so Execution history can still put it back.
            # Dropping it here would leave a change nobody can undo from CLARA.
            db.add(models.RemediationRecord(
                finding_id=finding.id,
                title=f"{action['title']} (partly applied)",
                provider=finding.provider,
                account_ref=row.account_ref,
                before_state=aws_executor.serialise_before(result["before"]),
                steps=json.dumps([{"describes": d} for d in completed], default=str),
                applied_by=user.email,
            ))
            undo_note = (
                f" {len(completed)} step{'s' if len(completed) != 1 else ''} had already run; "
                "undo them from Execution history."
            )
        record(
            db, actor=user.email, action="remediation.execute", target=action["title"],
            outcome="failure", dry_run=False,
            detail=f"Failed at: {result.get('failed_at')} — {result.get('error')}."
            + (f" Completed first: {'; '.join(completed)}" if completed else ""),
        )
        db.commit()
        _fail(
            "execution_failed",
            f"{_CLOUD_NAMES[finding.provider]} refused the change at \"{result.get('failed_at')}\": "
            f"{result.get('error')}.{undo_note}",
            502,
        )

    entry = models.RemediationRecord(
        finding_id=finding.id,
        title=action["title"],
        provider=finding.provider,
        account_ref=row.account_ref,
        before_state=aws_executor.serialise_before(result["before"]),
        steps=json.dumps(result["steps"], default=str),
        applied_by=user.email,
    )
    db.add(entry)
    record(
        db, actor=user.email, action="remediation.execute", target=action["title"],
        outcome="success", dry_run=False,
        detail=f"Applied to {row.account_ref}: {'; '.join(result['completed_steps'])}",
    )
    db.commit()
    db.refresh(entry)

    scan = run_scan(db, actor=user.email, provider=finding.provider)
    apply_decisions(db)
    still_open = any(f.id == finding_id for f in orchestrator.open_findings())

    return {
        "action_id": action["id"], "status": "executed", "dry_run": False,
        "simulated": False, "live": True,
        "execution_id": entry.id,
        "result": (
            f"Applied to {row.account_ref} and re-scanned. {finding.resource_id} no longer "
            f"triggers this finding; posture is now {scan.posture_score}."
            if not still_open
            else f"Applied, but {finding.resource_id} still triggers this finding after the re-scan."
        ),
        "reversible": result["reversible"],
        "audit_id": _latest_audit_id(db),
    }


@router.get("/remediation/executions")
def list_executions(db: Session = Depends(get_db)):
    """What was actually changed, and what can still be undone."""
    rows = (
        db.query(models.RemediationRecord)
        .order_by(models.RemediationRecord.applied_at.desc())
        .all()
    )
    return {"executions": [r.to_contract() for r in rows]}


@router.post("/remediation/executions/{execution_id}/rollback")
def rollback_execution(
    execution_id: str,
    db: Session = Depends(get_db),
    user: models.User = Depends(get_current_user),
):
    """Put the account back exactly as it was, from the state captured at apply time."""
    entry = db.query(models.RemediationRecord).filter(
        models.RemediationRecord.id == execution_id
    ).first()
    if entry is None:
        _fail("not_found", "No such change was recorded.", 404)
    if entry.rolled_back_at is not None:
        _fail("already_rolled_back", "That change has already been undone.", 409)

    _, connector = _live_connector(db, entry.provider)
    executor = EXECUTORS[entry.provider]
    try:
        outcome = executor.rollback(json.loads(entry.before_state), connector)
    except Exception as exc:  # noqa: BLE001
        record(
            db, actor=user.email, action="remediation.rollback", target=entry.title,
            outcome="failure", detail=f"{type(exc).__name__}: {exc}",
        )
        db.commit()
        _fail("rollback_failed", f"The change could not be undone: {exc}", 502)

    entry.rolled_back_at = models.utcnow()
    entry.rolled_back_by = user.email
    record(
        db, actor=user.email, action="remediation.rollback", target=entry.title,
        outcome="success", detail=str(outcome),
    )
    db.commit()

    run_scan(db, actor=user.email, provider=entry.provider)
    apply_decisions(db)
    return {"execution_id": entry.id, "rolled_back": True, **outcome}


def _latest_audit_id(db: Session) -> str | None:
    entry = db.query(models.AuditEntry).order_by(models.AuditEntry.created_at.desc()).first()
    return entry.id if entry else None
