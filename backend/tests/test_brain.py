"""Tests for the analysis layer (M2).

These check the promises M1 and M3 are relying on, not incidental behaviour:
the shape of what agents emit, that finding identity is stable, that triage
survives a re-scan, that nullable connector fields are respected, and that no
number in a chat reply is invented.
"""
from __future__ import annotations

import pytest

from app.agents import rbac_agent, threat_agent
from app.agents.base import ScanContext, AccountSnapshot
from app.connectors.base import (
    Connector,
    ConnectorError,
    NormalizedIdentity,
    NormalizedResource,
)
from app.connectors.demo import DemoConnector, demo_workspace
from app.orchestrator import SCAN_STEPS, Orchestrator
from app.scoring import posture_score

CONTRACT_FIELDS = {
    "id", "provider", "mode", "resource_type", "resource_id", "category",
    "severity", "title", "description", "recommendation", "status", "created_at",
}
SEVERITIES = {"critical", "high", "medium", "low"}
CATEGORIES = {"threat", "rbac", "policy"}
STATUSES = {"open", "acknowledged", "remediated"}


@pytest.fixture
def scanned() -> Orchestrator:
    o = Orchestrator()
    o.run_scan(demo_workspace())
    return o


# --------------------------------------------------------------- contract 1

def test_findings_match_the_contract_exactly(scanned: Orchestrator):
    findings = scanned.findings
    assert findings, "the demo estate should produce findings"

    for f in findings:
        payload = f.to_contract()
        assert set(payload) == CONTRACT_FIELDS, f"unexpected keys: {set(payload) ^ CONTRACT_FIELDS}"
        assert payload["severity"] in SEVERITIES
        assert payload["category"] in CATEGORIES
        assert payload["status"] in STATUSES
        assert payload["provider"] in {"aws", "azure", "gcp"}
        assert payload["mode"] in {"live", "demo"}
        assert payload["created_at"].endswith("Z")
        assert payload["description"] and payload["recommendation"]


def test_scan_steps_are_the_five_the_ui_renders(scanned: Orchestrator):
    result = scanned.run_scan(demo_workspace())
    assert [s["key"] for s in result.steps] == [k for k, _ in SCAN_STEPS]


def test_dashboard_summary_renders_the_home_screen_in_one_request(scanned: Orchestrator):
    summary = scanned.dashboard_summary()
    assert 0 <= summary["posture_score"] <= 100
    assert summary["open_findings"] == len(scanned.open_findings())
    assert sum(summary["severity_counts"].values()) == summary["open_findings"]
    assert len(summary["top_findings"]) <= 5
    assert summary["resources_monitored"] > 0


# ------------------------------------------------------- identity and triage

def test_finding_ids_are_stable_across_scans():
    o = Orchestrator()
    first = {f.id for f in o.run_scan(demo_workspace()).findings}
    second = {f.id for f in o.run_scan(demo_workspace()).findings}
    assert first == second


def test_acknowledging_a_finding_survives_a_rescan(scanned: Orchestrator):
    target = scanned.open_findings()[0]
    scanned.set_status(target.id, "acknowledged")

    scanned.run_scan(demo_workspace())

    after = next(f for f in scanned.findings if f.id == target.id)
    assert after.status == "acknowledged", "triage must not be wiped by the next scan"
    assert after.created_at == target.created_at, "original detection time should be preserved"


def test_a_fixed_problem_becomes_remediated():
    o = Orchestrator()
    o.run_scan([DemoConnector("aws")])
    exposed = [f for f in o.open_findings() if f.rule_key == "public_exposure"]
    assert exposed

    class Fixed(DemoConnector):
        def list_resources(self):
            return [
                NormalizedResource(**{**r.__dict__, "public_exposure": False})
                for r in super().list_resources()
            ]

    o.run_scan([Fixed("aws")])
    still_open = [f.id for f in o.open_findings() if f.rule_key == "public_exposure"]
    assert not still_open
    assert all(f.status == "remediated" for f in o.findings if f.rule_key == "public_exposure")


def test_a_fix_rescans_only_its_own_cloud():
    reads: list[str] = []

    class Counting(DemoConnector):
        def list_resources(self):
            reads.append(self.provider)
            return super().list_resources()

    o = Orchestrator()
    before = {f.id for f in o.run_scan([Counting("aws"), Counting("azure")]).findings}
    reads.clear()

    after = {f.id for f in o.run_scan([Counting("aws"), Counting("azure")], only_provider="aws").findings}
    assert reads == ["aws"], "azure should come from the last snapshot, not a fresh read"
    assert after == before, "reusing a snapshot must not drop the other cloud's findings"


# --------------------------------------------------- nullable fields (contract 2)

def _ctx(resources=(), identities=()):
    return ScanContext(
        accounts=[
            AccountSnapshot(
                provider="aws", mode="demo", account_ref="acct",
                resources=list(resources), identities=list(identities),
            )
        ]
    )


def test_encryption_rule_ignores_resources_where_encryption_does_not_apply():
    not_applicable = NormalizedResource("aws", "demo", "security_group", "sg-1", encrypted=None)
    genuinely_off = NormalizedResource("aws", "demo", "s3_bucket", "b-1", encrypted=False)

    keys = {f.rule_key for f in threat_agent.detect(_ctx(resources=[not_applicable]))}
    assert "unencrypted_at_rest" not in keys

    keys = {f.rule_key for f in threat_agent.detect(_ctx(resources=[genuinely_off]))}
    assert "unencrypted_at_rest" in keys


def test_mfa_rule_ignores_identities_where_mfa_is_not_a_concept():
    role = NormalizedIdentity("aws", "demo", "role", "some-role", mfa_enabled=None)
    human = NormalizedIdentity("aws", "demo", "user", "someone", mfa_enabled=False)

    assert "mfa_missing" not in {f.rule_key for f in rbac_agent.detect(_ctx(identities=[role]))}
    assert "mfa_missing" in {f.rule_key for f in rbac_agent.detect(_ctx(identities=[human]))}


def test_stale_rule_does_not_fire_on_unknown_last_use():
    unknown = NormalizedIdentity("aws", "demo", "user", "someone", last_used_days_ago=None)
    assert "stale_identity" not in {f.rule_key for f in rbac_agent.detect(_ctx(identities=[unknown]))}


def test_active_admin_grant_outranks_a_dormant_one():
    active = NormalizedIdentity("aws", "demo", "user", "live-bot", permissions=("*:*",), last_used_days_ago=2)
    dormant = NormalizedIdentity("aws", "demo", "user", "old-bot", permissions=("*:*",), last_used_days_ago=300)

    def severity_of(identity):
        hits = [f for f in rbac_agent.detect(_ctx(identities=[identity])) if f.rule_key == "over_privileged"]
        return hits[0].severity

    assert severity_of(active) == "critical"
    assert severity_of(dormant) == "high"


# ------------------------------------------------------------------ scoring

def test_posture_score_is_deterministic_and_bounded(scanned: Orchestrator):
    a = scanned.dashboard_summary()["posture_score"]
    b = scanned.dashboard_summary()["posture_score"]
    assert a == b
    assert 0 <= a <= 100


def test_posture_improves_when_findings_go_away(scanned: Orchestrator):
    before = posture_score(scanned.findings, 16)
    cleaned = [f for f in scanned.findings if f.severity != "critical"]
    after = posture_score(cleaned, 16)
    assert after > before


def test_a_clean_estate_scores_full_marks():
    assert posture_score([], 10) == 100


def test_compliance_scores_only_testable_controls(scanned: Orchestrator):
    result = scanned.compliance()
    assert 0 <= result["overall_score"] <= 100
    assert result["frameworks"]
    for framework in result["frameworks"]:
        assert 0 <= framework["score"] <= 100
        for check in framework["checks"]:
            assert 0 <= check["passed_assets"] <= check["total_assets"]
            assert check["passed"] == (not check["failing_findings"])
    assert "documentary evidence" in result["coverage_note"]


# --------------------------------------------------------------------- chat

@pytest.mark.parametrize(
    "question, expected_agent",
    [
        ("Is anything exposed to the public internet?", "threat_agent"),
        ("Which identities are over-privileged?", "rbac_agent"),
        ("What's the Azure equivalent of iam:*?", "policy_agent"),
        ("How are we doing against CIS?", "compliance_agent"),
        ("What should I fix first?", "remediation_agent"),
        ("Give me a summary for this week", "report_agent"),
    ],
)
def test_questions_route_to_the_owning_agent(scanned: Orchestrator, question, expected_agent):
    assert scanned.answer(question)["agent"] == expected_agent


@pytest.mark.parametrize("greeting", ["hi", "Hello!", "hey", "thanks", "why?", "explain"])
def test_smalltalk_does_not_dump_the_overview(scanned: Orchestrator, greeting):
    """A greeting or a bare 'why' used to get the exact same posture dump as a
    real question — indistinguishable from CLARA not having heard it."""
    answer = scanned.answer(greeting)
    assert answer["cited_finding_ids"] == []
    assert "open findings" not in answer["reply"]


def test_explain_more_resolves_against_what_was_just_cited(scanned: Orchestrator):
    """The actual chatbot behaviour: "it" means whatever the previous turn
    cited, not a fresh question CLARA has to guess at."""
    first = scanned.answer("is anything exposed to the public internet?")
    assert first["cited_finding_ids"], "the threat question has to cite something to follow up on"

    followup = scanned.answer("explain more about it", last_cited=first["cited_finding_ids"])
    assert followup["cited_finding_ids"] == first["cited_finding_ids"]
    lead = next(f for f in scanned.findings if f.id == first["cited_finding_ids"][0])
    assert lead.resource_id in followup["reply"]
    assert lead.recommendation in followup["reply"]


def test_a_followup_with_no_prior_citation_falls_back_to_the_redirect(scanned: Orchestrator):
    """The first message in a conversation has nothing to point "it" at."""
    answer = scanned.answer("explain more about it", last_cited=[])
    assert answer["cited_finding_ids"] == []
    assert "open findings" not in answer["reply"]


def test_a_followup_citing_a_finding_that_no_longer_exists_falls_back(scanned: Orchestrator):
    """A remediated or re-scanned-away finding can't be elaborated on."""
    answer = scanned.answer("tell me more", last_cited=["f_does_not_exist"])
    assert answer["cited_finding_ids"] == []


def test_a_followup_sentence_asking_for_elaboration_is_not_the_overview(scanned: Orchestrator):
    """The exact phrasing that motivated this: a longer sentence still just
    asking "why", not asking a new question."""
    answer = scanned.answer("can you provide the reason?")
    assert answer["cited_finding_ids"] == []
    assert "open findings" not in answer["reply"]


def test_smalltalk_does_not_match_a_real_question_that_contains_the_word(scanned: Orchestrator):
    """The smalltalk check is anchored to the whole message, not a substring —
    a real question that happens to contain "why" must still route normally."""
    answer = scanned.answer("why are my S3 buckets exposed to the public internet?")
    assert answer["agent"] == "threat_agent"


def test_every_cited_finding_actually_exists(scanned: Orchestrator):
    known = {f.id for f in scanned.findings}
    for question in [
        "what's my biggest risk",
        "anything public?",
        "who has too much access",
        "what should I fix first",
    ]:
        cited = scanned.answer(question)["cited_finding_ids"]
        assert set(cited) <= known, "chat must not cite a finding that does not exist"


def test_chat_reports_the_same_counts_the_findings_show(scanned: Orchestrator):
    reply = scanned.answer("what's my biggest risk right now?")["reply"]
    assert str(len(scanned.open_findings())) in reply


def test_remediation_never_proposes_without_a_plan(scanned: Orchestrator):
    for action in scanned.remediation_actions():
        assert action["plan"], "an action with no steps is not something a human can approve"
        assert action["status"] == "pending"
        assert action["finding_id"] in {f.id for f in scanned.findings}


# --------------------------------------------------------------- connectors

def test_demo_connector_satisfies_the_protocol():
    connector = DemoConnector("aws")
    assert isinstance(connector, Connector)
    assert connector.list_resources()
    assert connector.list_identities()


def test_no_agent_imports_a_cloud_sdk():
    """Contract 2's central promise: provider specifics stop at the connector."""
    import pathlib

    agents_dir = pathlib.Path(__file__).resolve().parents[1] / "app" / "agents"
    for path in agents_dir.glob("*.py"):
        source = path.read_text()
        for forbidden in ("import boto3", "from boto3", "azure.mgmt", "botocore"):
            assert forbidden not in source, f"{path.name} reaches past the connector layer"


def test_one_unreachable_account_does_not_abort_the_scan():
    class Broken:
        provider = "azure"
        mode = "live"
        account_ref = "unreachable-sub"

        def list_resources(self):
            raise ConnectorError("credentials rejected")

        def list_identities(self):
            raise ConnectorError("credentials rejected")

    o = Orchestrator()
    result = o.run_scan([DemoConnector("aws"), Broken()])

    assert result.errors, "the failure should be reported, not swallowed"
    assert result.findings, "the healthy account should still have been scanned"
    assert all(f.provider == "aws" for f in result.findings)
