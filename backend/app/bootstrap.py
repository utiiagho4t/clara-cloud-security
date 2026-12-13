"""First-boot seeding.

A fresh deployment with an empty database is unusable: you cannot sign in, and
you cannot connect an account without signing in. So the first boot creates the
analyst account and the three sandbox connections, then runs one scan so the
read endpoints have something to return.

This runs once. If a user already exists the database is somebody's real state
and nothing here touches it.
"""
from __future__ import annotations

import logging
import os

from sqlalchemy.orm import Session

from app import models
from app.connections import apply_decisions, load_demo_mutations, record, run_scan
from app.core.security import hash_password

logger = logging.getLogger("clara.bootstrap")

DEMO_EMAIL = os.getenv("CLARA_DEMO_EMAIL", "analyst@clara.demo")
DEMO_PASSWORD = os.getenv("CLARA_DEMO_PASSWORD", "clara1234")
#: The name shown in the sidebar, on Organisation and in the Command Center
#: greeting. Set CLARA_ANALYST_NAME to your own name if you like.
ANALYST_NAME = os.getenv("CLARA_ANALYST_NAME", "").strip() or "Analyst"
#: What earlier builds called the seeded account. Renamed on boot.
_OLD_NAMES = {"Demo Analyst"}

DEMO_CONNECTIONS = (
    {"provider": "aws", "display_name": "Production (us-east-1)", "account_ref": "912-445-8810"},
    {"provider": "azure", "display_name": "clara-prod-subscription", "account_ref": "clara-prod-subscription"},
    {"provider": "gcp", "display_name": "clara-prod-project", "account_ref": "clara-prod-project"},
)


def bootstrap(db: Session) -> None:
    if db.query(models.User).count() > 0:
        # Somebody's real state. Re-apply their triage and scan; seed nothing —
        # except keeping the seeded account's display name current.
        _rename_seeded_analyst(db)
        _rescan(db)
        return

    if os.getenv("CLARA_SKIP_DEMO_SEED") == "1":
        logger.info("Demo seed skipped by CLARA_SKIP_DEMO_SEED.")
        return

    db.add(
        models.User(
            email=DEMO_EMAIL,
            full_name=ANALYST_NAME,
            hashed_password=hash_password(DEMO_PASSWORD),
        )
    )
    for spec in DEMO_CONNECTIONS:
        db.add(models.Connection(mode="demo", status="connected", **spec))

    record(
        db, actor="system", action="bootstrap.seed", outcome="success",
        target=DEMO_EMAIL, detail=f"Created the analyst account and {len(DEMO_CONNECTIONS)} sandbox connections.",
    )
    db.commit()
    logger.info("Seeded demo tenant as %s", DEMO_EMAIL)

    _rescan(db)


def _rename_seeded_analyst(db: Session) -> None:
    """Give the seeded account its current display name.

    Only the account bootstrap itself created is touched, and only while it
    still carries a name bootstrap gave it — a name someone chose stays.
    """
    user = db.query(models.User).filter(models.User.email == DEMO_EMAIL).first()
    if user is None or user.full_name == ANALYST_NAME:
        return
    if user.full_name in _OLD_NAMES or os.getenv("CLARA_ANALYST_NAME"):
        user.full_name = ANALYST_NAME
        db.commit()
        logger.info("Seeded analyst renamed to %s", ANALYST_NAME)


def _rescan(db: Session) -> None:
    load_demo_mutations(db)
    if db.query(models.Connection).filter(models.Connection.status != "disconnected").count() == 0:
        logger.info("No connections yet — skipping the boot scan.")
        return
    run_scan(db, actor="system")
    apply_decisions(db)
