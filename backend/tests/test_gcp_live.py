"""Tests for the live GCP path, against hand-built fakes of Google's API clients.

There's no GCP equivalent of moto, so — like test_azure_live.py — these fake
only the calls this build makes: buckets (list/get/getIamPolicy/setIamPolicy/
patch), firewalls (list/get/patch), globalOperations.wait, Cloud SQL
instances.list and the project IAM policy. The fakes behave closely enough to
catch real bugs in how gcp.py and gcp_executor.py use them (which field is
changed, what a rollback restores, whether a long-running operation is waited
on). They do not validate against Google's real API contract, and nothing here
touches a network.

The last section drives the same fakes through the HTTP API, so connecting a
live project, scanning it, approving a fix and undoing it are proven wired
together end to end.
"""
from __future__ import annotations

import copy
import json
import sys
import types

import pytest

from app.agents import compliance_agent, policy_agent, rbac_agent
from app.agents.base import AccountSnapshot, ScanContext
from app.connectors.base import Connector, ConnectorError
from app.connectors.gcp import GcpConnector, other_open_traffic, world_open_ports
from app.orchestrator import Orchestrator
from app.remediation import gcp_executor
from app.remediation.aws_executor import NotFixableLive, serialise_before

PROJECT = "clara-lab-project"


# ------------------------------------------------------------------- fakes

class _Request:
    def __init__(self, fn):
        self._fn = fn

    def execute(self):
        return self._fn()


class _HttpError(Exception):
    """Shaped like googleapiclient.errors.HttpError where it matters."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.resp = types.SimpleNamespace(status=status)


class _Buckets:
    def __init__(self, state, fail_reads=False):
        self.state = state
        self.fail_reads = fail_reads
        self.fail_patch = False
        self.writes: list[tuple[str, str]] = []

    def list(self, project):
        return _Request(lambda: {"items": [
            {"name": n, "iamConfiguration": {"publicAccessPrevention": b["pap"]}, "labels": {"env": "lab"}}
            for n, b in self.state.items()
        ]})

    def list_next(self, request, response):
        return None

    def get(self, bucket):
        def run():
            if self.fail_reads:
                raise _HttpError(403, "storage.buckets.get denied")
            return {"name": bucket, "iamConfiguration": {"publicAccessPrevention": self.state[bucket]["pap"]}}
        return _Request(run)

    def getIamPolicy(self, bucket, optionsRequestedPolicyVersion=None):
        def run():
            if self.fail_reads:
                raise _HttpError(403, "storage.buckets.getIamPolicy denied")
            return copy.deepcopy(self.state[bucket]["policy"])
        return _Request(run)

    def setIamPolicy(self, bucket, body):
        def run():
            # Real GCP refuses public members while prevention is enforced.
            members = {m for b in body.get("bindings", []) for m in b.get("members", [])}
            if self.state[bucket]["pap"] == "enforced" and members & {"allUsers", "allAuthenticatedUsers"}:
                raise _HttpError(412, "public access prevention is enforced")
            self.state[bucket]["policy"] = copy.deepcopy(body)
            self.writes.append(("setIamPolicy", bucket))
            return body
        return _Request(run)

    def patch(self, bucket, body):
        def run():
            if self.fail_patch:
                raise _HttpError(403, "storage.buckets.update denied")
            self.state[bucket]["pap"] = body["iamConfiguration"]["publicAccessPrevention"]
            self.writes.append(("patch", bucket))
            return {"name": bucket}
        return _Request(run)


class _Storage:
    def __init__(self, buckets):
        self._buckets = buckets

    def buckets(self):
        return self._buckets


class _Firewalls:
    def __init__(self, rules, list_error=None, op_error=None):
        self.rules = rules
        self.list_error = list_error
        self.op_error = op_error
        self.patches: list[tuple[str, dict]] = []

    def list(self, project):
        def run():
            if self.list_error:
                raise self.list_error
            return {"items": copy.deepcopy(list(self.rules.values()))}
        return _Request(run)

    def list_next(self, request, response):
        return None

    def get(self, project, firewall):
        return _Request(lambda: copy.deepcopy(self.rules[firewall]))

    def patch(self, project, firewall, body):
        def run():
            self.rules[firewall].update(body)
            self.patches.append((firewall, body))
            return {"name": f"op-{len(self.patches)}", "status": "RUNNING"}
        return _Request(run)


class _GlobalOperations:
    def __init__(self, error=None):
        self.waited: list[str] = []
        self.error = error

    def wait(self, project, operation):
        def run():
            self.waited.append(operation)
            done = {"name": operation, "status": "DONE"}
            if self.error:
                done["error"] = {"errors": [{"message": self.error}]}
            return done
        return _Request(run)


class _Compute:
    def __init__(self, firewalls, operations):
        self._firewalls = firewalls
        self._operations = operations

    def firewalls(self):
        return self._firewalls

    def globalOperations(self):
        return self._operations


class _SqlInstances:
    def __init__(self, items, error=None):
        self.items = items
        self.error = error

    def list(self, project):
        def run():
            if self.error:
                raise self.error
            return {"items": self.items}
        return _Request(run)

    def list_next(self, request, response):
        return None


class _SqlAdmin:
    def __init__(self, instances):
        self._instances = instances

    def instances(self):
        return self._instances


class _Projects:
    def __init__(self, policy):
        self.policy = policy

    def getIamPolicy(self, resource, body):
        return _Request(lambda: copy.deepcopy(self.policy))


class _ResourceManager:
    def __init__(self, policy):
        self._projects = _Projects(policy)

    def projects(self):
        return self._projects


def _world_rule(name, ports=("22",), proto="tcp", **overrides):
    rule = {
        "name": name, "network": f"projects/{PROJECT}/global/networks/default",
        "direction": "INGRESS", "disabled": False, "sourceRanges": ["0.0.0.0/0"],
        "allowed": [{"IPProtocol": proto, "ports": list(ports)} if ports is not None else {"IPProtocol": proto}],
    }
    rule.update(overrides)
    return rule


class FakeGcp(GcpConnector):
    """GcpConnector with the four API clients swapped for fakes."""

    def __init__(self, *, buckets=None, rules=None, sql=None, iam=None,
                 fail_bucket_reads=False, firewall_list_error=None, sql_error=None, op_error=None):
        super().__init__(PROJECT)
        self.bucket_state = buckets if buckets is not None else {
            "clara-lab-public": {"pap": "inherited", "policy": {"version": 1, "etag": "e1", "bindings": [
                {"role": "roles/storage.objectViewer", "members": ["allUsers", "user:owner@lab.dev"]},
                {"role": "roles/storage.legacyBucketOwner", "members": ["projectOwner:clara-lab-project"]},
            ]}},
            "clara-lab-private": {"pap": "inherited", "policy": {"bindings": [
                {"role": "roles/storage.objectViewer", "members": ["user:owner@lab.dev"]},
            ]}},
            "clara-lab-prevented": {"pap": "enforced", "policy": {"bindings": [
                {"role": "roles/storage.objectViewer", "members": ["allUsers"]},
            ]}},
        }
        self.fake_buckets = _Buckets(self.bucket_state, fail_reads=fail_bucket_reads)
        self.fake_firewalls = _Firewalls(rules if rules is not None else {
            "clara-lab-allow-ssh-rdp": _world_rule("clara-lab-allow-ssh-rdp", ports=("22", "3389")),
            "clara-lab-allow-web": _world_rule("clara-lab-allow-web", ports=("80", "443")),
        }, list_error=firewall_list_error)
        self.fake_ops = _GlobalOperations(error=op_error)
        self.fake_sql = _SqlInstances(sql if sql is not None else [
            {"name": "clara-lab-sql", "databaseVersion": "POSTGRES_15", "settings": {"ipConfiguration": {
                "ipv4Enabled": True, "authorizedNetworks": [{"value": "0.0.0.0/0"}]}}},
            {"name": "clara-lab-sql-private", "settings": {"ipConfiguration": {"ipv4Enabled": False}}},
        ], error=sql_error)
        self.fake_iam = iam if iam is not None else {"bindings": [
            {"role": "roles/owner", "members": ["user:owner@lab.dev"]},
            {"role": "roles/editor", "members": ["serviceAccount:ci@clara-lab-project.iam.gserviceaccount.com"]},
            {"role": "roles/viewer", "members": ["user:owner@lab.dev", "group:auditors@lab.dev", "domain:lab.dev"]},
        ]}

    def storage(self):
        return _Storage(self.fake_buckets)

    def compute(self):
        return _Compute(self.fake_firewalls, self.fake_ops)

    def sqladmin(self):
        return _SqlAdmin(self.fake_sql)

    def resource_manager(self):
        return _ResourceManager(self.fake_iam)


def _finding(connector, resource_id, rule_key):
    o = Orchestrator()
    o.run_scan([connector])
    match = [f for f in o.findings if f.resource_id == resource_id and f.rule_key == rule_key]
    assert match, f"no {rule_key} finding for {resource_id}: {[(f.resource_id, f.rule_key) for f in o.findings]}"
    return match[0]


def _resources(connector):
    return {r.resource_id: r for r in connector.list_resources()}


# --------------------------------------------------------------- connector

def test_the_connector_satisfies_contract_2():
    assert isinstance(FakeGcp(), Connector)
    assert GcpConnector(PROJECT).provider == "gcp"
    assert GcpConnector(PROJECT).mode == "live"


def test_a_bucket_is_public_only_when_anyone_can_read_it():
    r = _resources(FakeGcp())
    assert r["clara-lab-public"].public_exposure is True
    assert r["clara-lab-public"].raw["public_members"] == ["allUsers"]
    assert r["clara-lab-private"].public_exposure is False
    # An allUsers grant that GCP refuses to honour isn't exposure.
    assert r["clara-lab-prevented"].public_exposure is False
    assert all(x.encrypted is True for x in r.values() if x.resource_type == "gcs_bucket")


@pytest.mark.parametrize(
    "rule, expected",
    [
        (_world_rule("ssh"), {22}),
        (_world_rule("range", ports=("20-25", "3380-3390")), {22, 3389}),
        (_world_rule("everything", ports=None, proto="all"), {22, 3389, 3306, 5432, 1433}),
        (_world_rule("ipv6", sourceRanges=["::/0"]), {22}),
        (_world_rule("web", ports=("80", "443")), set()),
        (_world_rule("office", sourceRanges=["203.0.113.0/24"]), set()),
        (_world_rule("off", disabled=True), set()),
        (_world_rule("out", direction="EGRESS"), set()),
        (_world_rule("ping", ports=None, proto="icmp"), set()),
    ],
)
def test_world_open_ports(rule, expected):
    assert world_open_ports(rule) == expected


def test_a_firewall_rule_is_one_resource_with_its_open_ports():
    r = _resources(FakeGcp())
    fw = r["clara-lab-allow-ssh-rdp"]
    assert fw.resource_type == "gcp_firewall"
    assert fw.open_ports == (22, 3389)
    assert fw.public_exposure is True
    assert fw.encrypted is None, "encryption is not a concept for a firewall rule"
    assert r["clara-lab-allow-web"].public_exposure is False


def test_cloud_sql_is_public_only_with_a_world_authorised_network():
    r = _resources(FakeGcp())
    assert r["clara-lab-sql"].public_exposure is True
    assert r["clara-lab-sql-private"].public_exposure is False


def test_an_api_that_was_never_enabled_means_no_resources_not_an_error():
    disabled = _HttpError(403, "Compute Engine API has not been used in project ... SERVICE_DISABLED")
    connector = FakeGcp(firewall_list_error=disabled, sql_error=_HttpError(403, "accessNotConfigured"))
    types_seen = {r.resource_type for r in connector.list_resources()}
    assert types_seen == {"gcs_bucket"}


def test_any_other_failure_raises_rather_than_reporting_a_clean_project():
    with pytest.raises(ConnectorError):
        FakeGcp(firewall_list_error=_HttpError(403, "compute.firewalls.list denied")).list_resources()
    with pytest.raises(ConnectorError):
        FakeGcp(fail_bucket_reads=True).list_resources()


def test_a_scan_marks_an_unreachable_project_failed_instead_of_inventing_data():
    snapshot = AccountSnapshot.capture(FakeGcp(fail_bucket_reads=True))
    assert snapshot.error and not snapshot.resources


def test_missing_credentials_are_a_connector_error(monkeypatch):
    class DefaultCredentialsError(Exception):
        pass

    def default(scopes=None):
        raise DefaultCredentialsError("Could not automatically determine credentials.")

    auth = types.ModuleType("google.auth")
    auth.default = default
    exceptions = types.ModuleType("google.auth.exceptions")
    exceptions.DefaultCredentialsError = DefaultCredentialsError
    auth.exceptions = exceptions
    google = types.ModuleType("google")
    google.auth = auth
    monkeypatch.setitem(sys.modules, "google", google)
    monkeypatch.setitem(sys.modules, "google.auth", auth)
    monkeypatch.setitem(sys.modules, "google.auth.exceptions", exceptions)

    with pytest.raises(ConnectorError, match="GOOGLE_APPLICATION_CREDENTIALS"):
        GcpConnector(PROJECT).credentials()


def test_identities_come_from_the_project_policy_and_claim_nothing_they_cannot_see():
    ids = {i.entity_name: i for i in FakeGcp().list_identities()}
    assert set(ids) == {"owner@lab.dev", "ci@clara-lab-project.iam.gserviceaccount.com", "auditors@lab.dev"}
    assert ids["owner@lab.dev"].permissions == ("roles/owner", "roles/viewer")
    assert ids["ci@clara-lab-project.iam.gserviceaccount.com"].entity_type == "service_account"
    assert ids["auditors@lab.dev"].entity_type == "group"
    for identity in ids.values():
        assert identity.mfa_enabled is None, "the IAM API doesn't report MFA; None, never False"
        assert identity.last_used_days_ago is None


# ------------------------------------------------------------------ agents

def test_a_live_project_produces_findings_and_a_cis_gcp_score():
    o = Orchestrator()
    o.run_scan([FakeGcp()])
    found = {(f.resource_id, f.rule_key) for f in o.findings}
    assert ("clara-lab-public", "public_exposure") in found
    assert ("clara-lab-allow-ssh-rdp", "management_port_open") in found
    assert ("clara-lab-sql", "public_exposure") in found
    assert ("owner@lab.dev", "over_privileged") in found
    assert not any(rule == "mfa_missing" or rule == "stale_identity" for _, rule in found), (
        "MFA and last-use are unknown on GCP, so those rules must not fire"
    )

    frameworks = {f["key"]: f for f in o.compliance()["frameworks"]}
    assert "cis_gcp" in frameworks
    assert {c["id"] for c in frameworks["cis_gcp"]["checks"]} >= {"5.1", "3.6", "1.5"}


def test_gcp_admin_roles_count_as_over_privileged():
    def ident(*perms):
        from app.connectors.base import NormalizedIdentity
        return NormalizedIdentity("gcp", "live", "user", "x@lab.dev", permissions=perms)

    assert rbac_agent.is_over_privileged(ident("roles/owner"))
    assert rbac_agent.is_over_privileged(ident("roles/editor"))
    assert rbac_agent.is_over_privileged(ident("roles/storage.admin"))
    assert rbac_agent.is_over_privileged(ident("roles/iam.securityAdmin"))
    assert not rbac_agent.is_over_privileged(ident("roles/viewer", "roles/storage.objectViewer"))


def test_policy_mapping_names_the_same_authority_in_all_three_clouds():
    table = policy_agent.mapping_table()
    assert all(row["gcp_action"] for row in table), "every row needs a GCP equivalent"
    owner = next(r for r in table if r["aws_action"] == "*:*")
    assert owner["gcp_action"] == "roles/owner" and owner["azure_action"] == "Owner"

    snapshot = AccountSnapshot.capture(FakeGcp())
    findings = policy_agent.detect(ScanContext(accounts=[snapshot]))
    full = next(f for f in findings if f.resource_id == "roles/owner")
    assert full.severity == "critical"
    evidence = {e.label: e.value for e in full.evidence}
    assert evidence["AWS equivalent"] == "*:*"
    assert evidence["Azure equivalent"] == "Owner"


def test_compliance_scores_cis_gcp_only_over_gcp_assets():
    from app.connectors.demo import demo_workspace

    o = Orchestrator()
    o.run_scan(demo_workspace())
    gcp = next(f for f in o.compliance()["frameworks"] if f["key"] == "cis_gcp")
    for check in gcp["checks"]:
        for fid in check["failing_findings"]:
            assert o._findings[fid].provider == "gcp"


def test_cis_gcp_names_every_control_it_scores():
    gcp_controls = {c for rule in compliance_agent.ALL_RULES for c in rule.controls if c.startswith("cis_gcp:")}
    assert gcp_controls
    assert gcp_controls <= set(compliance_agent.CONTROL_NAMES)


# --------------------------------------------------------------- executor

def test_a_public_bucket_dry_run_changes_nothing_then_apply_then_rollback():
    connector = FakeGcp()
    finding = _finding(connector, "clara-lab-public", "public_exposure")

    dry = gcp_executor.apply(finding, connector, dry_run=True)
    assert dry["applied"] is False and dry["reversible"] is True
    assert [s["describes"] for s in dry["steps"]] == [
        "Remove allUsers from clara-lab-public's IAM policy",
        "Enforce public access prevention on clara-lab-public",
    ]
    assert connector.fake_buckets.writes == [], "a dry run must not write anything"

    done = gcp_executor.apply(finding, connector, dry_run=False)
    assert done["applied"] is True
    state = connector.bucket_state["clara-lab-public"]
    assert state["pap"] == "enforced"
    members = {m for b in state["policy"]["bindings"] for m in b["members"]}
    assert "allUsers" not in members
    assert "user:owner@lab.dev" in members, "only the public members go; everyone else keeps access"
    assert _resources(connector)["clara-lab-public"].public_exposure is False

    # What act.py stores must survive a JSON round trip.
    before = json.loads(serialise_before(done["before"]))
    gcp_executor.rollback(before, connector)
    state = connector.bucket_state["clara-lab-public"]
    assert state["pap"] == "inherited"
    viewer = next(b for b in state["policy"]["bindings"] if b["role"] == "roles/storage.objectViewer")
    assert "allUsers" in viewer["members"]
    assert _resources(connector)["clara-lab-public"].public_exposure is True


def test_a_bucket_whose_settings_cannot_be_read_is_not_touched():
    connector = FakeGcp()
    finding = _finding(connector, "clara-lab-public", "public_exposure")
    connector.fake_buckets.fail_reads = True
    with pytest.raises(NotFixableLive, match="nothing was changed"):
        gcp_executor.apply(finding, connector, dry_run=False)
    assert connector.fake_buckets.writes == []


def test_an_already_private_bucket_is_refused_with_a_reason():
    connector = FakeGcp()
    finding = _finding(connector, "clara-lab-public", "public_exposure")
    connector.bucket_state["clara-lab-public"] = {"pap": "enforced", "policy": {"bindings": []}}
    with pytest.raises(NotFixableLive, match="already private"):
        gcp_executor.plan(finding, connector)


def test_an_open_firewall_rule_is_disabled_and_re_enabled():
    connector = FakeGcp()
    finding = _finding(connector, "clara-lab-allow-ssh-rdp", "management_port_open")

    dry = gcp_executor.apply(finding, connector, dry_run=True)
    assert dry["steps"] == [{"describes": "Disable firewall rule clara-lab-allow-ssh-rdp (allows 22, 3389 from 0.0.0.0/0)"}]
    assert connector.fake_firewalls.patches == []

    done = gcp_executor.apply(finding, connector, dry_run=False)
    assert done["applied"] is True
    assert connector.fake_firewalls.rules["clara-lab-allow-ssh-rdp"]["disabled"] is True
    assert connector.fake_ops.waited == ["op-1"], "the long-running operation has to be waited on"
    assert _resources(connector)["clara-lab-allow-ssh-rdp"].open_ports == ()

    gcp_executor.rollback(json.loads(serialise_before(done["before"])), connector)
    assert connector.fake_firewalls.rules["clara-lab-allow-ssh-rdp"]["disabled"] is False
    assert _resources(connector)["clara-lab-allow-ssh-rdp"].open_ports == (22, 3389)


def test_disabling_a_rule_that_also_serves_other_traffic_says_so_first():
    rules = {"mixed": _world_rule("mixed", ports=("22", "443"))}
    connector = FakeGcp(rules=rules)
    finding = _finding(connector, "mixed", "management_port_open")
    assert other_open_traffic(rules["mixed"]) == ["tcp 443"]
    assert "tcp 443" in gcp_executor.plan(finding, connector).summary


def test_a_failed_operation_is_reported_not_claimed():
    connector = FakeGcp(op_error="Quota exceeded")
    finding = _finding(connector, "clara-lab-allow-ssh-rdp", "management_port_open")
    result = gcp_executor.apply(finding, connector, dry_run=False)
    assert result["applied"] is False
    assert "Quota exceeded" in result["error"]
    assert result["failed_at"].startswith("Disable firewall rule")


def test_a_public_cloud_sql_instance_is_refused_with_a_reason():
    connector = FakeGcp()
    finding = _finding(connector, "clara-lab-sql", "public_exposure")
    with pytest.raises(NotFixableLive, match="authorised networks"):
        gcp_executor.plan(finding, connector)


def test_identity_fixes_are_refused_on_gcp():
    connector = FakeGcp()
    finding = _finding(connector, "owner@lab.dev", "over_privileged")
    with pytest.raises(NotFixableLive):
        gcp_executor.plan(finding, connector)


def test_an_unknown_rollback_kind_is_refused():
    with pytest.raises(NotFixableLive):
        gcp_executor.rollback({"kind": "something_else"}, FakeGcp())


# ------------------------------------------------------- through the API

@pytest.fixture
def live_gcp(monkeypatch):
    """A signed-in client with one live GCP project connected, its API calls
    answered by the fakes above."""
    from fastapi.testclient import TestClient

    from app import connections
    from app.routers import act

    fake = FakeGcp()
    real_build = connections.build_connector

    def build(row):
        if row.provider == "gcp" and row.mode == "live":
            return fake
        return real_build(row)

    monkeypatch.setattr(connections, "build_connector", build)
    monkeypatch.setattr(act, "build_connector", build)

    from app.main import app

    with TestClient(app) as client:
        token = client.post("/api/auth/login", json={
            "email": "analyst@clara.demo", "password": "clara1234"}).json()["access_token"]
        auth = {"Authorization": f"Bearer {token}"}
        created = client.post("/api/connections", headers=auth, json={
            "provider": "gcp", "mode": "live", "display_name": "Lab project", "account_ref": PROJECT,
        })
        assert created.status_code == 201, created.text
        yield client, auth, fake
        client.delete(f"/api/connections/{created.json()['id']}", headers=auth)

    # The test database is shared across modules, and other suites count the
    # execution history; leave it as we found it.
    from app import models
    from app.core.database import SessionLocal

    with SessionLocal() as db:
        db.query(models.RemediationRecord).filter(models.RemediationRecord.provider == "gcp").delete()
        db.commit()


def test_a_live_project_is_scanned_fixed_and_undone_through_the_api(live_gcp):
    client, auth, fake = live_gcp
    assert client.post("/api/scans", headers=auth).status_code == 200

    findings = client.get("/api/findings", headers=auth).json()["findings"]
    assert any(f["provider"] == "gcp" and f["mode"] == "live" and f["resource_id"] == "clara-lab-public"
               for f in findings), "findings must name the real bucket"

    actions = client.get("/api/remediation/actions", headers=auth).json()["actions"]
    action = next(a for a in actions if a["mode"] == "live" and a["title"].endswith("clara-lab-public"))

    sim = client.post(f"/api/remediation/actions/{action['id']}/approve", headers=auth, json={"dry_run": True})
    assert sim.status_code == 200, sim.text
    assert sim.json()["live"] is True and fake.fake_buckets.writes == []

    applied = client.post(f"/api/remediation/actions/{action['id']}/approve", headers=auth, json={"dry_run": False})
    assert applied.status_code == 200, applied.text
    assert applied.json()["status"] == "executed"
    assert fake.bucket_state["clara-lab-public"]["pap"] == "enforced"

    executions = client.get("/api/remediation/executions", headers=auth).json()["executions"]
    mine = next(e for e in executions if e["provider"] == "gcp" and not e.get("rolled_back_at"))
    undone = client.post(f"/api/remediation/executions/{mine['id']}/rollback", headers=auth)
    assert undone.status_code == 200, undone.text
    assert fake.bucket_state["clara-lab-public"]["pap"] == "inherited"

    audit = [e["action"] for e in client.get("/api/audit", headers=auth).json()["entries"]]
    assert {"remediation.simulate", "remediation.execute", "remediation.rollback"} <= set(audit)


def test_a_refused_gcp_fix_is_a_409_with_the_reason(live_gcp):
    client, auth, _ = live_gcp
    client.post("/api/scans", headers=auth)
    actions = client.get("/api/remediation/actions", headers=auth).json()["actions"]
    sql = next(a for a in actions if a["mode"] == "live" and a["title"].endswith("clara-lab-sql"))
    r = client.post(f"/api/remediation/actions/{sql['id']}/approve", headers=auth, json={"dry_run": False})
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "not_fixable_live"


def test_a_live_gcp_connection_needs_a_real_project_id(live_gcp):
    client, auth, _ = live_gcp
    r = client.post("/api/connections", headers=auth, json={
        "provider": "gcp", "mode": "live", "display_name": "x", "account_ref": "My Project",
    })
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "invalid_project_id"


def test_the_deployment_screen_reports_gcp_mode_without_a_secret(live_gcp):
    client, auth, _ = live_gcp
    deployment = client.get("/api/settings", headers=auth).json()["deployment"]
    assert deployment["gcp_mode"] in {"live", "demo"}
    assert "credentials" not in json.dumps(deployment).lower()


def test_a_fix_that_fails_half_way_can_still_be_undone(live_gcp):
    client, auth, fake = live_gcp
    client.post("/api/scans", headers=auth)
    actions = client.get("/api/remediation/actions", headers=auth).json()["actions"]
    action = next(a for a in actions if a["mode"] == "live" and a["title"].endswith("clara-lab-public"))

    # Step 1 (drop allUsers) succeeds, step 2 (enforce prevention) is refused.
    fake.fake_buckets.fail_patch = True
    r = client.post(f"/api/remediation/actions/{action['id']}/approve", headers=auth, json={"dry_run": False})
    assert r.status_code == 502
    assert "Execution history" in r.json()["error"]["message"]
    members = {m for b in fake.bucket_state["clara-lab-public"]["policy"]["bindings"] for m in b["members"]}
    assert "allUsers" not in members, "the first step really ran"

    executions = client.get("/api/remediation/executions", headers=auth).json()["executions"]
    partial = next(e for e in executions if e["title"].endswith("(partly applied)"))
    assert [s["describes"] for s in partial["steps"]] == ["Remove allUsers from clara-lab-public's IAM policy"]

    fake.fake_buckets.fail_patch = False
    undone = client.post(f"/api/remediation/executions/{partial['id']}/rollback", headers=auth)
    assert undone.status_code == 200, undone.text
    viewer = next(b for b in fake.bucket_state["clara-lab-public"]["policy"]["bindings"]
                  if b["role"] == "roles/storage.objectViewer")
    assert "allUsers" in viewer["members"]
