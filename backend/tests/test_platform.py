"""Tests for the platform layer (M3).

These cover the promises that are easy to break silently: that nothing changes
without an authenticated human, that CLARA never claims to have fixed something
it did not fix, that credentials are refused rather than stored, and that the
audit trail is append-only.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

# The throwaway database is configured in conftest.py, which pytest imports
# before any test module — early enough to beat app.core.config.


@pytest.fixture(scope="module")
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def token(client):
    r = client.post("/api/auth/login", json={"email": "analyst@clara.demo", "password": "clara1234"})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture
def auth(token):
    return {"Authorization": f"Bearer {token}"}


# ------------------------------------------------------------------ bootstrap

def test_a_fresh_deployment_is_usable(client):
    """An empty database with no way to sign in would be a dead deployment."""
    r = client.post("/api/auth/login", json={"email": "analyst@clara.demo", "password": "clara1234"})
    assert r.status_code == 200
    assert r.json()["user"]["has_connections"] is True

    connections = client.get("/api/connections").json()["connections"]
    assert {c["provider"] for c in connections} == {"aws", "azure", "gcp"}
    assert all(c["last_scan_at"] for c in connections), "boot should leave a completed scan behind"


def test_has_connections_is_answered_by_the_server(client):
    """The client must never guess whether to show onboarding."""
    user = client.post(
        "/api/auth/login", json={"email": "analyst@clara.demo", "password": "clara1234"}
    ).json()["user"]
    assert set(user) >= {"id", "email", "full_name", "role", "has_connections"}


# ----------------------------------------------------------------------- auth

def test_wrong_password_and_unknown_account_are_indistinguishable(client):
    a = client.post("/api/auth/login", json={"email": "analyst@clara.demo", "password": "nope"})
    b = client.post("/api/auth/login", json={"email": "nobody@clara.demo", "password": "nope"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json(), "the response must not reveal which accounts exist"


def test_errors_use_the_contract_shape(client):
    body = client.post("/api/auth/login", json={"email": "analyst@clara.demo", "password": "nope"}).json()
    assert set(body) == {"error"}
    assert set(body["error"]) >= {"code", "message"}


def test_a_long_password_is_rejected_not_silently_truncated(client):
    r = client.post(
        "/api/auth/register",
        json={"email": "long@clara.demo", "password": "x" * 200, "full_name": "Long"},
    )
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "password_too_long"


# ---------------------------------------------------------------- connections

def test_access_keys_are_refused_not_stored(client, auth):
    r = client.post(
        "/api/connections",
        json={
            "provider": "aws", "mode": "live", "display_name": "Prod",
            "account_ref": "111122223333", "credentials": {"access_key_id": "AKIAEXAMPLE"},
        },
        headers=auth,
    )
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "credentials_not_accepted"


def test_a_live_aws_connection_needs_a_role(client, auth):
    r = client.post(
        "/api/connections",
        json={"provider": "aws", "mode": "live", "display_name": "Prod", "account_ref": "111122223333"},
        headers=auth,
    )
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "role_arn_required"


def test_a_live_azure_connection_needs_no_role(client, auth):
    """Unlike AWS, a live Azure connection authenticates as the deployment's
    own service principal (AZURE_TENANT_ID/CLIENT_ID/CLIENT_SECRET) — there is
    no per-connection role to supply, only which subscription to scan."""
    r = client.post(
        "/api/connections",
        json={"provider": "azure", "mode": "live", "display_name": "Sub", "account_ref": "sub-1"},
        headers=auth,
    )
    assert r.status_code == 201
    assert r.json()["mode"] == "live"


def test_connecting_the_same_account_twice_is_a_conflict(client, auth):
    r = client.post(
        "/api/connections",
        json={"provider": "aws", "mode": "demo", "display_name": "Dup", "account_ref": "912-445-8810"},
        headers=auth,
    )
    assert r.status_code == 409


def test_writes_require_an_authenticated_human(client):
    for method, path, body in [
        ("post", "/api/connections", {"provider": "aws", "mode": "demo", "display_name": "x", "account_ref": "y"}),
        ("post", "/api/scans", {}),
        ("post", "/api/chat", {"message": "hello"}),
        ("post", "/api/findings/f_whatever/status", {"status": "acknowledged"}),
    ]:
        r = getattr(client, method)(path, json=body)
        assert r.status_code == 401, f"{path} should require a token"


# ------------------------------------------------------- remediation and audit

def _actions(client):
    return client.get("/api/remediation/actions").json()["actions"]


def test_approval_is_required_before_anything_runs(client):
    action = _actions(client)[0]
    r = client.post(f"/api/remediation/actions/{action['id']}/approve", json={"dry_run": False})
    assert r.status_code == 401


def test_a_simulation_changes_nothing(client, auth):
    action = next(a for a in _actions(client) if "Block public access" in a["title"])
    before = client.get("/api/dashboard/summary").json()["posture_score"]

    r = client.post(f"/api/remediation/actions/{action['id']}/approve", json={"dry_run": True}, headers=auth)
    assert r.status_code == 200
    assert r.json()["simulated"] is True

    after = client.get("/api/dashboard/summary").json()["posture_score"]
    assert before == after, "a dry run must not move the score"


def test_executing_actually_changes_the_estate(client, auth):
    """The finding has to stop being detected, not just be flagged resolved."""
    action = next(a for a in _actions(client) if "Block public access" in a["title"])
    target = action["title"].rsplit(" ", 1)[-1]
    before = client.get("/api/dashboard/summary").json()["posture_score"]

    r = client.post(f"/api/remediation/actions/{action['id']}/approve", json={"dry_run": False}, headers=auth)
    assert r.status_code == 200
    assert r.json()["status"] == "executed"

    after = client.get("/api/dashboard/summary").json()["posture_score"]
    assert after > before, "fixing something should improve the score"

    remaining = client.get("/api/findings", params={"q": target}).json()["findings"]
    assert not any("Publicly exposed" in f["title"] for f in remaining)


def test_a_capability_finding_is_refused_rather_than_faked(client, auth):
    """Nothing to change means nothing to claim."""
    action = next(a for a in _actions(client) if a["title"].startswith("Narrow the grant"))
    r = client.post(f"/api/remediation/actions/{action['id']}/approve", json={"dry_run": False}, headers=auth)
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "no_demo_effect"


def test_every_action_taken_lands_in_the_audit_trail(client, auth):
    before = client.get("/api/audit").json()["total"]
    action = _actions(client)[0]
    client.post(f"/api/remediation/actions/{action['id']}/approve", json={"dry_run": True}, headers=auth)

    body = client.get("/api/audit").json()
    assert body["total"] == before + 1
    newest = body["entries"][0]
    assert newest["actor"] == "analyst@clara.demo", "the audit records the human, not the service"
    assert newest["outcome"] == "simulated"


def test_the_audit_trail_has_no_way_to_be_edited(client):
    """Append-only is a property of the published API, not just good intentions."""
    paths = client.get("/openapi.json").json()["paths"]
    audit = {p: spec for p, spec in paths.items() if p.startswith("/api/audit")}
    assert audit, "the audit trail should be exposed"
    for path, spec in audit.items():
        assert set(spec) <= {"get", "head"}, f"{path} must not accept writes"


# ------------------------------------------------------------------ triage

def test_acknowledging_persists_and_survives_a_rescan(client, auth):
    findings = client.get("/api/findings").json()["findings"]
    target = findings[0]["id"]

    assert client.post(f"/api/findings/{target}/status", json={"status": "acknowledged"}, headers=auth).status_code == 200
    assert client.post("/api/scans", json={}, headers=auth).status_code == 200

    detail = client.get(f"/api/findings/{target}").json()
    assert detail["finding"]["status"] == "acknowledged"


def test_chat_is_recorded_and_replayable(client, auth):
    r = client.post("/api/chat", json={"message": "what is exposed?"}, headers=auth)
    assert r.status_code == 200
    conversation = r.json()["conversation_id"]

    history = client.get("/api/chat/history", params={"conversation_id": conversation}).json()["messages"]
    assert [m["role"] for m in history] == ["user", "assistant"]


# ---------------------------------------------------------------- settings

def test_the_deployment_screen_reports_what_is_configured(client, auth):
    r = client.get("/api/settings", headers=auth)
    assert r.status_code == 200
    body = r.json()

    assert body["user"]["email"] == "analyst@clara.demo"
    assert body["connections"]["total"] == body["connections"]["live"] + body["connections"]["demo"]
    assert body["deployment"]["database"] in ("sqlite", "postgresql")
    assert body["deployment"]["azure_mode"] in ("live", "demo")


def test_azure_mode_reflects_configured_credentials(client, auth, monkeypatch):
    """The flag is informational — it mirrors whether a service principal is
    configured, the same way the phrasing layer's key_configured flag does."""
    from app.core import config

    monkeypatch.setattr(config.settings, "AZURE_MODE", "live")
    body = client.get("/api/settings", headers=auth).json()
    assert body["deployment"]["azure_mode"] == "live"


def test_settings_never_carries_a_key(client, auth, monkeypatch):
    """The one thing this endpoint must never do.

    It exists so a screen can say whether a model is configured, and the
    temptation in that shape of endpoint is to return the value so the UI can
    show a masked version of it. Nothing here may carry a secret at all, so the
    test sets a recognisable key and asserts it appears nowhere in the response.
    """
    from app.core import config

    monkeypatch.setattr(config.settings, "LLM_PROVIDER", "gemini")
    monkeypatch.setattr(config.settings, "GEMINI_API_KEY", "SECRET-THAT-MUST-NOT-APPEAR")

    r = client.get("/api/settings", headers=auth)
    assert r.status_code == 200
    assert "SECRET-THAT-MUST-NOT-APPEAR" not in r.text

    phrasing = r.json()["deployment"]["phrasing"]
    assert phrasing["key_configured"] is True
    assert phrasing["active"] is True
    assert phrasing["provider"] == "gemini"


def test_a_provider_with_no_key_is_not_reported_as_active(client, auth, monkeypatch):
    """The state that looks like the feature being broken.

    Selecting a provider and forgetting the key leaves replies deterministic
    with nothing to say why. The screen distinguishes it from "no model
    configured", so the API has to as well.
    """
    from app.core import config

    monkeypatch.setattr(config.settings, "LLM_PROVIDER", "gemini")
    monkeypatch.setattr(config.settings, "GEMINI_API_KEY", "")

    phrasing = client.get("/api/settings", headers=auth).json()["deployment"]["phrasing"]
    assert phrasing["provider"] == "gemini"
    assert phrasing["key_configured"] is False
    assert phrasing["active"] is False


def test_settings_needs_a_signed_in_user(client):
    assert client.get("/api/settings").status_code == 401


def test_the_sandbox_can_be_reset_after_fixes(client, auth):
    """A sandbox fix is permanent until someone asks for the seed back."""
    client.post("/api/scans", json={}, headers=auth)
    before = client.get("/api/dashboard/summary", headers=auth).json()["open_findings"]
    action = next(
        a for a in client.get("/api/remediation/actions", headers=auth).json()["actions"]
        if a["mode"] == "demo" and a["title"].startswith("Block public access")
    )
    assert client.post(f"/api/remediation/actions/{action['id']}/approve",
                       json={"dry_run": False}, headers=auth).status_code == 200
    assert client.get("/api/dashboard/summary", headers=auth).json()["open_findings"] < before

    r = client.post("/api/demo/reset", headers=auth)
    assert r.status_code == 200, r.text
    assert r.json()["changes_cleared"] >= 1
    assert client.get("/api/dashboard/summary", headers=auth).json()["open_findings"] == before
    assert any(e["action"] == "demo.reset" for e in client.get("/api/audit", headers=auth).json()["entries"])


def test_resetting_the_sandbox_needs_a_signed_in_user(client):
    assert client.post("/api/demo/reset").status_code == 401


def test_the_seeded_account_is_not_called_demo_analyst(client, auth):
    me = client.get("/api/auth/me", headers=auth).json()
    assert me["full_name"] == "Analyst"


def test_an_old_demo_analyst_name_is_renamed_on_boot():
    from app import bootstrap, models
    from app.core.database import SessionLocal

    with SessionLocal() as db:
        user = db.query(models.User).filter(models.User.email == bootstrap.DEMO_EMAIL).first()
        user.full_name = "Demo Analyst"
        db.commit()
        bootstrap._rename_seeded_analyst(db)
        db.refresh(user)
        assert user.full_name == "Analyst"
