"""The whole live path, through the API, the way the setup guide describes it.

The unit tests in test_aws_live.py prove the connector reads AWS and the
executor changes it. This proves the parts in between are wired together: that
connecting an account by role ARN, scanning it, approving a fix and undoing it
work as HTTP calls made by a signed-in person — which is the only way anyone
will ever actually use them.

It runs against moto, so "live" here means the live code path, not a live
account. Every call in it is the same call docs/aws-setup.md walks you through.
"""
from __future__ import annotations

import json
import os

import boto3
import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

from moto import mock_aws  # noqa: E402

ACCOUNT = "123456789012"
REGION = "us-east-1"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/CLARARole"

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:root"},
                   "Action": "sts:AssumeRole"}],
})


@pytest.fixture
def live():
    """A signed-in client with one live AWS account connected, exactly as the
    setup guide leaves you: a role to assume and a public bucket to find."""
    with mock_aws():
        iam = boto3.client("iam", region_name=REGION)
        iam.create_role(RoleName="CLARARole", AssumeRolePolicyDocument=_TRUST)

        s3 = boto3.client("s3", region_name=REGION)
        s3.create_bucket(Bucket="clara-lab-public-logs")
        s3.put_bucket_acl(Bucket="clara-lab-public-logs", ACL="public-read")

        ec2 = boto3.client("ec2", region_name=REGION)
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        sg = ec2.create_security_group(GroupName="clara-lab-wide-open",
                                       Description="lab", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

        admin = iam.create_policy(PolicyName="clara-lab-too-much", PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        }))["Policy"]["Arn"]
        iam.create_user(UserName="clara-lab-deploy-bot")
        iam.attach_user_policy(UserName="clara-lab-deploy-bot", PolicyArn=admin)

        from app.main import app

        with TestClient(app) as client:
            token = client.post("/api/auth/login", json={
                "email": "analyst@clara.demo", "password": "clara1234"}).json()["access_token"]
            auth = {"Authorization": f"Bearer {token}"}

            created = client.post("/api/connections", headers=auth, json={
                "provider": "aws", "mode": "live", "display_name": "Lab account",
                "account_ref": ACCOUNT, "role_arn": ROLE_ARN, "region": REGION,
            })
            assert created.status_code == 201, created.text

            yield client, auth, sg

            client.delete(f"/api/connections/{created.json()['id']}", headers=auth)


def _live_action(client, auth, rule_fragment: str) -> dict:
    scan = client.post("/api/scans", headers=auth)
    assert scan.status_code in (200, 201), scan.text
    actions = client.get("/api/remediation/actions", headers=auth).json()["actions"]
    live = [a for a in actions if a["mode"] == "live"]
    assert live, "the live account produced no remediable findings"
    match = [a for a in live if rule_fragment in a["title"].lower()]
    assert match, f"no live action mentioning {rule_fragment!r} in {[a['title'] for a in live]}"
    return match[0]


def test_a_live_account_can_be_connected_and_scanned(live):
    client, auth, _ = live
    client.post("/api/scans", headers=auth)

    findings = client.get("/api/findings", headers=auth).json()["findings"]
    live_findings = [f for f in findings if f["mode"] == "live"]
    assert live_findings, "a live connection has to produce live findings"
    assert any(f["resource_id"] == "clara-lab-public-logs" for f in live_findings), (
        "findings must name the real resource, not a seeded stand-in"
    )


def test_a_simulation_names_the_real_calls_and_changes_nothing(live):
    client, auth, _ = live
    action = _live_action(client, auth, "public")

    r = client.post(f"/api/remediation/actions/{action['id']}/approve",
                    headers=auth, json={"dry_run": True})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["simulated"] is True and body["live"] is True
    assert body["steps"][0]["operation"] == "put_public_access_block"

    assert not [
        e for e in client.get("/api/remediation/executions", headers=auth).json()["executions"]
        if e["finding_id"] == action["finding_id"]
    ], "a simulation is not an execution and must not be recorded as one"


def test_approving_a_fix_changes_aws_and_can_be_undone(live):
    client, auth, _ = live
    action = _live_action(client, auth, "public")

    applied = client.post(f"/api/remediation/actions/{action['id']}/approve",
                          headers=auth, json={"dry_run": False})
    assert applied.status_code == 200, applied.text
    assert applied.json()["simulated"] is False

    block = boto3.client("s3", region_name=REGION).get_public_access_block(
        Bucket="clara-lab-public-logs")["PublicAccessBlockConfiguration"]
    assert block["BlockPublicAcls"] is True, "the change has to reach AWS itself"

    executions = client.get("/api/remediation/executions", headers=auth).json()["executions"]
    assert len(executions) == 1
    entry = executions[0]
    assert entry["account_ref"] == ACCOUNT
    assert entry["reversible"] is True
    assert entry["steps"], "the history screen needs the calls that ran"

    undone = client.post(f"/api/remediation/executions/{entry['id']}/rollback", headers=auth)
    assert undone.status_code == 200, undone.text

    after = client.get("/api/remediation/executions", headers=auth).json()["executions"][0]
    assert after["reversible"] is False
    assert after["rolled_back_by"] == "analyst@clara.demo"


def test_a_change_cannot_be_undone_twice(live):
    client, auth, _ = live
    action = _live_action(client, auth, "public")
    client.post(f"/api/remediation/actions/{action['id']}/approve",
                headers=auth, json={"dry_run": False})
    entry = client.get("/api/remediation/executions", headers=auth).json()["executions"][0]

    client.post(f"/api/remediation/executions/{entry['id']}/rollback", headers=auth)
    again = client.post(f"/api/remediation/executions/{entry['id']}/rollback", headers=auth)
    assert again.status_code == 409
    assert "already" in again.json()["error"]["message"].lower()


def test_an_over_privileged_grant_can_be_narrowed_through_the_api(live):
    """Over-privilege now has a real fix — narrowing the wildcard grant — and
    the whole HTTP path (approve, execution history, audit) reflects that."""
    client, auth, _ = live
    client.post("/api/scans", headers=auth)
    findings = client.get("/api/findings", headers=auth).json()["findings"]
    over = [f for f in findings if f["mode"] == "live" and f["title"] == "Over-privileged user"]
    assert over, "the lab's admin user has to raise an over-privilege finding"

    actions = client.get("/api/remediation/actions", headers=auth).json()["actions"]
    risky = [a for a in actions if a["finding_id"] == over[0]["id"]]
    assert risky, "an over-privilege finding should propose an action"

    r = client.post(f"/api/remediation/actions/{risky[0]['id']}/approve",
                    headers=auth, json={"dry_run": False})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "executed"

    audit = client.get("/api/audit", headers=auth).json()["entries"]
    assert any(e["action"] == "remediation.execute" and e["outcome"] == "success" for e in audit)

    executions = client.get("/api/remediation/executions", headers=auth).json()["executions"]
    assert executions, "a real live fix has to leave a rollback-able record behind"


def test_clara_does_not_report_its_own_role(live):
    """CLARA's own role needs its grants, and fixing them would lock CLARA out,
    so it must not show up as a finding — while other identities still do."""
    client, auth, _ = live
    iam = boto3.client("iam", region_name=REGION)
    too_much = iam.list_policies(Scope="Local")["Policies"][0]["Arn"]
    iam.attach_role_policy(RoleName="CLARARole", PolicyArn=too_much)

    client.post("/api/scans", headers=auth)
    findings = client.get("/api/findings?limit=200", headers=auth).json()["findings"]
    named = {f["resource_id"] for f in findings if f["mode"] == "live"}
    assert "CLARARole" not in named
    assert "clara-lab-deploy-bot" in named
