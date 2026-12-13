"""Persistence.

The database stores only what CLARA cannot recompute. Findings, compliance
results, RBAC entities and remediation proposals are all derived from a scan,
so persisting them would mean keeping two copies of the same truth and
reconciling them forever — the previous schema did exactly that, and its scan
routine had to delete every finding on each run to stay consistent.

What genuinely cannot be recomputed:

- **Users** — who is allowed in.
- **Connections** — which accounts we were told to look at.
- **Finding decisions** — an analyst acknowledging something is a human
  judgement, not a derivable fact. Keyed by the finding's stable id, which is
  what makes triage survive a re-scan.
- **Audit entries** — a record of what was done, append-only by design.
- **Chat turns** — the conversation, which no scan reproduces.

No credential material is stored here. A live AWS connection keeps a role ARN,
which is an identifier rather than a secret; the deployment's own IAM identity
is what grants the right to assume it.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text

from app.core.database import Base


def gen_id() -> str:
    return str(uuid.uuid4())


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=gen_id)
    email = Column(String, unique=True, index=True, nullable=False)
    full_name = Column(String, nullable=False)
    hashed_password = Column(String, nullable=False)
    role = Column(String, default="security_analyst", nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)


class Connection(Base):
    """One connected cloud account. One row becomes one connector instance."""

    __tablename__ = "connections"

    id = Column(String, primary_key=True, default=gen_id)
    provider = Column(String, nullable=False)          # aws | azure
    mode = Column(String, nullable=False)              # live | demo
    display_name = Column(String, nullable=False)
    account_ref = Column(String, nullable=False)
    status = Column(String, default="connected", nullable=False)
    last_scan_at = Column(DateTime, nullable=True)
    resource_count = Column(Integer, default=0, nullable=False)
    error_message = Column(Text, nullable=True)

    # Live AWS only. An ARN identifies a role; it does not grant access to it.
    role_arn = Column(String, nullable=True)
    region = Column(String, default="us-east-1", nullable=False)

    created_at = Column(DateTime, default=utcnow, nullable=False)

    def to_contract(self) -> dict:
        return {
            "id": self.id,
            "provider": self.provider,
            "mode": self.mode,
            "display_name": self.display_name,
            "account_ref": self.account_ref,
            "status": self.status,
            "last_scan_at": iso(self.last_scan_at),
            "resource_count": self.resource_count,
            "error_message": self.error_message,
        }


class FindingDecision(Base):
    """An analyst's triage of a finding, keyed by the finding's stable id."""

    __tablename__ = "finding_decisions"

    finding_id = Column(String, primary_key=True)
    status = Column(String, nullable=False)            # acknowledged | remediated
    actor = Column(String, nullable=False)
    decided_at = Column(DateTime, default=utcnow, nullable=False)


class AuditEntry(Base):
    """Append-only. Nothing in the codebase updates or deletes a row here."""

    __tablename__ = "audit_entries"

    id = Column(String, primary_key=True, default=gen_id)
    actor = Column(String, nullable=False)
    action = Column(String, nullable=False)            # e.g. remediation.execute
    target = Column(String, nullable=True)
    outcome = Column(String, nullable=False)           # success | failure | simulated
    detail = Column(Text, nullable=True)
    dry_run = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    def to_contract(self) -> dict:
        return {
            "id": self.id,
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "outcome": self.outcome,
            "detail": self.detail,
            "created_at": iso(self.created_at),
        }


class DemoMutation(Base):
    """A change applied to the demo estate by an approved remediation.

    Kept so a restart does not resurrect a problem someone already fixed. Only
    ever touches the demo overlay — the seed file itself is shared team state
    and is never written to.
    """

    __tablename__ = "demo_mutations"

    id = Column(String, primary_key=True, default=gen_id)
    provider = Column(String, nullable=False)
    asset_id = Column(String, nullable=False)
    patch = Column(Text, nullable=False)               # JSON object
    applied_by = Column(String, nullable=False)
    applied_at = Column(DateTime, default=utcnow, nullable=False)


class RemediationRecord(Base):
    """A change CLARA made to a real cloud account, and how to undo it.

    The before-state is captured at apply time and stored here, which is what
    makes "every change is reversible" a property of the system rather than a
    hope. A record with `rolled_back_at` set has been undone; the row stays,
    because the audit trail is about what happened, not what is currently true.
    """

    __tablename__ = "remediation_records"

    id = Column(String, primary_key=True, default=gen_id)
    finding_id = Column(String, nullable=False)
    title = Column(String, nullable=False)
    provider = Column(String, nullable=False)
    account_ref = Column(String, nullable=False)
    before_state = Column(Text, nullable=False)        # JSON, replayed by rollback
    steps = Column(Text, nullable=False)               # JSON, the calls that ran
    applied_by = Column(String, nullable=False)
    applied_at = Column(DateTime, default=utcnow, nullable=False)
    rolled_back_at = Column(DateTime, nullable=True)
    rolled_back_by = Column(String, nullable=True)

    def to_contract(self) -> dict:
        try:
            steps = json.loads(self.steps)
        except (TypeError, ValueError):
            # A record whose steps cannot be read is still a record of a change;
            # losing the whole row over a formatting problem would be worse.
            steps = []
        return {
            "id": self.id,
            "finding_id": self.finding_id,
            "title": self.title,
            "provider": self.provider,
            "account_ref": self.account_ref,
            "steps": steps,
            "applied_by": self.applied_by,
            "applied_at": iso(self.applied_at),
            "rolled_back_at": iso(self.rolled_back_at),
            "rolled_back_by": self.rolled_back_by,
            "reversible": self.rolled_back_at is None,
        }


class ChatTurn(Base):
    __tablename__ = "chat_turns"

    id = Column(String, primary_key=True, default=gen_id)
    conversation_id = Column(String, index=True, nullable=False)
    role = Column(String, nullable=False)              # user | assistant
    content = Column(Text, nullable=False)
    agent = Column(String, nullable=True)
    cited_finding_ids = Column(Text, nullable=True)    # JSON list
    created_at = Column(DateTime, default=utcnow, nullable=False)


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.replace(microsecond=0).isoformat().replace("+00:00", "Z")
