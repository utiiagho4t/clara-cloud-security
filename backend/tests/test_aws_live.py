"""Tests for the live AWS path, against a simulated AWS.

These matter more than most of the suite, because this is the only code in
CLARA that reads a real account and the only code that changes one. moto
implements the actual AWS APIs, so these exercise the same boto3 calls that run
against a real account — without needing credentials, and without anyone's
infrastructure being at risk if a test is wrong.

Two bugs found by writing them are covered explicitly: a missing response key
that took the whole scan down, and IAM permissions arriving as policy *names*
where the agents expect *actions*.
"""
from __future__ import annotations

import json
import os
from types import SimpleNamespace

import boto3
import pytest

os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SECURITY_TOKEN", "testing")
os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

from moto import mock_aws  # noqa: E402

from app.connectors.aws import AwsConnector  # noqa: E402
from app.connectors.base import Connector, ConnectorError  # noqa: E402
from app.orchestrator import Orchestrator  # noqa: E402
from app.remediation import aws_executor  # noqa: E402

REGION = "us-east-1"


def build_estate():
    """A small account with one of each problem CLARA claims to detect."""
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="clara-open-logs")
    s3.put_bucket_acl(Bucket="clara-open-logs", ACL="public-read")

    s3.create_bucket(Bucket="clara-locked")
    s3.put_public_access_block(
        Bucket="clara-locked",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
    )

    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="wide-open", Description="test", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
             "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
        ],
    )

    iam = boto3.client("iam")
    iam.create_user(UserName="svc-deploy-bot")
    admin = iam.create_policy(
        PolicyName="TooMuch",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "*", "Resource": "*"}]}),
    )["Policy"]["Arn"]
    iam.attach_user_policy(UserName="svc-deploy-bot", PolicyArn=admin)

    iam.create_user(UserName="jane.doe")
    iam.put_user_policy(
        UserName="jane.doe", PolicyName="ReadOnly",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": "*"}]}),
    )
    return {"security_group": sg}


@pytest.fixture
def aws():
    with mock_aws():
        ids = build_estate()
        yield AwsConnector("123456789012", region=REGION), ids


# ------------------------------------------------------------------ scanning

def test_the_connector_satisfies_contract_2():
    assert isinstance(AwsConnector("123456789012"), Connector)


def test_it_reads_a_real_account(aws):
    connector, _ = aws
    resources = connector.list_resources()
    kinds = {r.resource_type for r in resources}
    assert {"s3_bucket", "security_group"} <= kinds

    by_id = {r.resource_id: r for r in resources}
    assert by_id["clara-open-logs"].public_exposure is True
    assert by_id["clara-locked"].public_exposure is False, (
        "a bucket behind a full public access block is not public, whatever its ACL says"
    )


def test_a_missing_response_key_does_not_kill_the_scan(aws):
    """get_bucket_policy_status returned no PolicyStatus and raised KeyError,
    taking every bucket down with it. Exposure is now layered and defensive."""
    connector, _ = aws
    assert connector.list_resources(), "the scan must survive an incomplete S3 response"


def test_permissions_arrive_as_actions_not_policy_names(aws):
    """The bug that would only ever have shown up against a real account.

    AWS reports permissions as attached policy names; the agents reason about
    actions. Returning names means the over-privilege rule silently never fires
    on live data while passing every demo test.
    """
    connector, _ = aws
    identities = {i.entity_name: i for i in connector.list_identities()}

    assert "*" in identities["svc-deploy-bot"].permissions
    assert "TooMuch" not in identities["svc-deploy-bot"].permissions

    assert set(identities["jane.doe"].permissions) == {"s3:GetObject", "s3:ListBucket"}


def test_a_wide_port_range_is_reported_by_its_notable_ports(aws):
    """A rule covering 20-25 opens SSH, and has to be reported that way."""
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="range", Description="t", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 20, "ToPort": 25, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    connector, _ = aws
    group = next(r for r in connector.list_resources() if sg in r.resource_id)
    assert 22 in group.open_ports


def test_the_agents_run_over_real_aws_data(aws):
    connector, _ = aws
    result = Orchestrator().run_scan([connector])
    assert not result.errors
    titles = {f.title for f in result.findings}
    assert "Publicly exposed S3 bucket" in titles
    assert "Management port open to the internet" in titles
    assert "Over-privileged user" in titles, "policy resolution has to reach the RBAC agent"


def test_bad_credentials_raise_rather_than_returning_demo_data():
    """The failure the old connector hid. An error is recoverable; fiction is not."""
    connector = AwsConnector("123456789012", region=REGION, role_arn="arn:aws:iam::999:role/nope")
    with pytest.raises(ConnectorError):
        connector.list_resources()


# --------------------------------------------------------------- remediation

def test_a_dry_run_names_the_exact_calls_and_changes_nothing(aws):
    connector, _ = aws
    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings()
                   if f.rule_key == "public_exposure" and f.resource_type == "s3_bucket")

    result = aws_executor.apply(finding, connector, dry_run=True)

    assert result["applied"] is False
    assert result["steps"][0]["operation"] == "put_public_access_block"
    assert result["reversible"] is True

    after = Orchestrator(); after.run_scan([AwsConnector("123456789012", region=REGION)])
    assert any(f.rule_key == "public_exposure" for f in after.open_findings()), (
        "a dry run must leave the account exactly as it was"
    )


def test_blocking_public_access_actually_fixes_the_finding(aws):
    connector, _ = aws
    o = Orchestrator(); before = o.run_scan([connector])
    finding = next(f for f in o.open_findings()
                   if f.rule_key == "public_exposure" and f.resource_type == "s3_bucket")

    result = aws_executor.apply(finding, connector, dry_run=False)
    assert result["applied"] is True

    after = Orchestrator().run_scan([AwsConnector("123456789012", region=REGION)])
    assert after.posture_score > before.posture_score
    assert not [f for f in after.findings
                if f.rule_key == "public_exposure" and f.resource_id == "clara-open-logs"
                and f.status != "remediated"]


def test_revoking_ingress_leaves_the_restricted_rule_alone(aws):
    """Only the world-open rule goes. Removing the 10.0.0.0/8 rule would break
    whatever legitimately depends on it."""
    connector, ids = aws
    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings() if f.rule_key == "management_port_open")

    aws_executor.apply(finding, connector, dry_run=False)

    remaining = boto3.client("ec2", region_name=REGION).describe_security_groups(
        GroupIds=[ids["security_group"]]
    )["SecurityGroups"][0]["IpPermissions"]
    assert len(remaining) == 1
    assert remaining[0]["FromPort"] == 443


def test_a_change_can_be_put_back_exactly(aws):
    connector, ids = aws
    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings() if f.rule_key == "management_port_open")

    applied = aws_executor.apply(finding, connector, dry_run=False)
    aws_executor.rollback(applied["before"], connector)

    restored = Orchestrator().run_scan([AwsConnector("123456789012", region=REGION)])
    assert any(f.rule_key == "management_port_open" for f in restored.findings
               if f.status != "remediated"), "rolling back should bring the problem back"


def test_the_before_state_survives_json(aws):
    """EC2 rule structures can carry values json.dumps refuses by default, and a
    before-state that cannot be stored is a change that cannot be undone."""
    connector, _ = aws
    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings() if f.rule_key == "management_port_open")

    plan = aws_executor.plan(finding, connector)
    round_tripped = json.loads(aws_executor.serialise_before(plan.before))
    assert round_tripped["group_id"] == plan.before["group_id"]


def test_over_privileged_can_be_narrowed_and_put_back(aws):
    """Removing the wildcard grant is real now, and reversible."""
    connector, _ = aws
    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings()
                   if f.rule_key == "over_privileged" and f.resource_id == "svc-deploy-bot")

    applied = aws_executor.apply(finding, connector, dry_run=False)
    assert applied["applied"] is True

    after = Orchestrator().run_scan([AwsConnector("123456789012", region=REGION)])
    assert not [f for f in after.findings
                if f.rule_key == "over_privileged" and f.resource_id == "svc-deploy-bot"
                and f.status != "remediated"]

    aws_executor.rollback(applied["before"], connector)
    restored = Orchestrator().run_scan([AwsConnector("123456789012", region=REGION)])
    assert any(f.rule_key == "over_privileged" and f.resource_id == "svc-deploy-bot"
               for f in restored.findings if f.status != "remediated"), (
        "putting the policy back should bring the finding back"
    )


def test_high_risk_action_granted_fixes_every_holder(aws):
    """The finding names a capability, not an identity — every holder gets fixed."""
    connector, _ = aws
    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings() if f.rule_key == "high_risk_action_granted")

    applied = aws_executor.apply(finding, connector, dry_run=False)
    assert applied["applied"] is True
    assert "svc-deploy-bot" in applied["summary"]


def test_over_privileged_refuses_to_narrow_its_own_identity(aws, monkeypatch):
    """The exact bug this guard exists to close: applying this against CLARA's
    own live identity detached its own operating policy from itself, leaving
    nothing in the account able to reattach it short of a root-account login."""
    connector, _ = aws
    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings() if f.rule_key == "over_privileged")

    monkeypatch.setattr(aws_executor, "_self_identity_names", lambda c: {finding.resource_id})
    with pytest.raises(aws_executor.NotFixableLive) as exc:
        aws_executor.plan(finding, connector)
    assert "own" in str(exc.value).lower() or "revoke" in str(exc.value).lower()

    iam = boto3.client("iam", region_name=REGION)
    assert iam.list_attached_user_policies(UserName=finding.resource_id)["AttachedPolicies"], (
        "refusing to plan must leave the grant untouched"
    )


def test_high_risk_action_granted_skips_self_but_still_fixes_other_holders(aws, monkeypatch):
    """Same guard, multi-holder shape: CLARA's own identity is left alone even
    when it isn't the only one holding the grant — everyone else still gets
    fixed rather than the whole finding being refused."""
    connector, _ = aws
    iam = boto3.client("iam", region_name=REGION)
    admin = iam.list_attached_user_policies(UserName="svc-deploy-bot")["AttachedPolicies"][0]["PolicyArn"]
    iam.create_user(UserName="svc-deploy-bot-2")
    iam.attach_user_policy(UserName="svc-deploy-bot-2", PolicyArn=admin)

    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings() if f.rule_key == "high_risk_action_granted")

    monkeypatch.setattr(aws_executor, "_self_identity_names", lambda c: {"svc-deploy-bot"})
    applied = aws_executor.apply(finding, connector, dry_run=False)

    assert applied["applied"] is True
    assert "svc-deploy-bot-2" in applied["summary"]
    assert "svc-deploy-bot" in applied["summary"], "left-alone identity should still be named, not silently dropped"

    assert "TooMuch" in [
        p["PolicyArn"].rsplit("/", 1)[-1]
        for p in iam.list_attached_user_policies(UserName="svc-deploy-bot")["AttachedPolicies"]
    ], "CLARA's own identity must still hold the grant — it was skipped, not fixed"
    assert not iam.list_attached_user_policies(UserName="svc-deploy-bot-2")["AttachedPolicies"], (
        "the other holder should have been narrowed normally"
    )


def test_high_risk_action_granted_refuses_when_self_is_the_only_holder(aws, monkeypatch):
    connector, _ = aws
    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings() if f.rule_key == "high_risk_action_granted")

    monkeypatch.setattr(aws_executor, "_self_identity_names", lambda c: {"svc-deploy-bot"})
    with pytest.raises(aws_executor.NotFixableLive) as exc:
        aws_executor.plan(finding, connector)
    assert "own" in str(exc.value).lower() or "revoke" in str(exc.value).lower()


def test_mfa_can_be_required_and_undone(aws):
    connector, _ = aws
    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings()
                   if f.rule_key == "mfa_missing" and f.resource_id == "jane.doe")

    applied = aws_executor.apply(finding, connector, dry_run=False)
    assert applied["applied"] is True

    iam = boto3.client("iam", region_name=REGION)
    assert "clara-require-mfa" in iam.list_user_policies(UserName="jane.doe")["PolicyNames"]

    aws_executor.rollback(applied["before"], connector)
    assert "clara-require-mfa" not in iam.list_user_policies(UserName="jane.doe")["PolicyNames"]


def test_mfa_refuses_to_lock_out_its_own_identity(aws, monkeypatch):
    """The one guard that stays absolute: never cut off the credentials making
    the change. This is a self-preservation check, not the old blanket ban."""
    connector, _ = aws
    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings()
                   if f.rule_key == "mfa_missing" and f.resource_id == "jane.doe")

    monkeypatch.setattr(aws_executor, "_self_identity_names", lambda c: {"jane.doe"})
    with pytest.raises(aws_executor.NotFixableLive) as exc:
        aws_executor.plan(finding, connector)
    assert "own" in str(exc.value).lower() or "revoke" in str(exc.value).lower()


def test_stale_identity_refuses_to_disable_its_own_identity(aws, monkeypatch):
    """moto can't simulate "last used 90 days ago" (a fresh key has no
    LastUsedDate at all, and the rule correctly declines to guess — see
    test_stale_rule_does_not_fire_on_unknown_last_use in test_brain.py), so
    this calls the planner directly with a stand-in finding rather than
    routing a real one through the detector."""
    connector, _ = aws
    finding = SimpleNamespace(resource_type="user", resource_id="jane.doe")

    monkeypatch.setattr(aws_executor, "_self_identity_names", lambda c: {"jane.doe"})
    with pytest.raises(aws_executor.NotFixableLive) as exc:
        aws_executor._plan_disable_identity(finding, connector)
    assert "own" in str(exc.value).lower() or "revoke" in str(exc.value).lower()


# --------------------------------------------- the bug that caused a real lockout
#
# CLARARemediate was detached from CLARARole itself on 2026-09-06 by CLARA's
# own high_risk_action_granted fix, applied for real against account
# 111122223333. `_self_identity_names` already existed at the time, but its
# ARN parsing (`arn.rsplit("/", 1)[-1]`) took the *session* name off an
# assumed-role ARN, not the role's own name — "clara-scan", not "CLARARole" —
# so the guard never recognized CLARARole as an identity it was itself
# running as. These tests pin the fix: the role's own name, not just its
# session name, and it's built from an assumed-role ARN, not derived from
# `_self_identity_names` in a way that could quietly regress the same way.

class _FakeStsClient:
    def __init__(self, arn):
        self._arn = arn

    def get_caller_identity(self):
        return {"Arn": self._arn}


class _FakeIamClient:
    def __init__(self, trust_document=None, raises=None):
        self._trust = trust_document
        self._raises = raises

    def get_role(self, RoleName):  # noqa: N803 — matches boto3's parameter casing
        if self._raises:
            raise self._raises
        return {"Role": {"AssumeRolePolicyDocument": self._trust}}


class _FakeSession:
    def __init__(self, arn, trust_document=None, raises_on_get_role=None):
        self._sts = _FakeStsClient(arn)
        self._iam = _FakeIamClient(trust_document, raises_on_get_role)

    def client(self, name):
        return {"sts": self._sts, "iam": self._iam}[name]


class _FakeConnector:
    def __init__(self, arn, trust_document=None, raises_on_get_role=None):
        self._session = _FakeSession(arn, trust_document, raises_on_get_role)

    def session(self):
        return self._session


def test_names_in_arn_takes_the_role_not_the_session():
    """The exact bug: rsplit("/", 1) on an assumed-role ARN returns the
    session name. A wildcard/action-grant fix never targets a session — it
    targets the role — so the role's own name has to be the one recognized."""
    assert aws_executor._names_in_arn(
        "arn:aws:sts::111122223333:assumed-role/CLARARole/clara-scan"
    ) == {"CLARARole"}
    assert aws_executor._names_in_arn(
        "arn:aws:iam::111122223333:user/Kenzo"
    ) == {"Kenzo"}


_CLARA_ROLE_ARN = "arn:aws:sts::111122223333:assumed-role/CLARARole/clara-scan"


class _FakeBoto3Session:
    """Stands in for `boto3.session.Session()` — the *base* credentials on
    whatever machine is running CLARA, with no role assumed."""

    def __init__(self, arn=_CLARA_ROLE_ARN):
        self._arn = arn

    def client(self, name):
        assert name == "sts"
        return _FakeStsClient(self._arn)


def _patch_boto3(monkeypatch, base_session=None):
    fake_boto3 = type("boto3", (), {})()
    fake_boto3.session = type("session_module", (), {})()
    fake_boto3.session.Session = base_session or _FakeBoto3Session
    monkeypatch.setitem(__import__("sys").modules, "boto3", fake_boto3)


def test_self_identity_names_recognizes_the_assumed_roles_own_name(monkeypatch):
    """End to end through `_self_identity_names`: given a connector whose
    session is CLARARole, "CLARARole" must come out of the result — this is
    what execution 71f17aff needed and didn't have."""
    connector = _FakeConnector(_CLARA_ROLE_ARN)
    _patch_boto3(monkeypatch)

    assert "CLARARole" in aws_executor._self_identity_names(connector)


def test_self_identity_names_also_reads_the_trust_policy_when_permitted(monkeypatch):
    """Defense in depth: even if this session happens to be running as some
    other role, anyone the trust policy itself names as an allowed principal
    is just as able to self-lock the account, so they count too."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::111122223333:user/Kenzo"},
            "Action": "sts:AssumeRole",
        }],
    }
    connector = _FakeConnector(_CLARA_ROLE_ARN, trust_document=trust)
    _patch_boto3(monkeypatch)

    names = aws_executor._self_identity_names(connector)
    assert "Kenzo" in names
    assert "CLARARole" in names


def test_self_identity_names_degrades_gracefully_without_get_role(monkeypatch):
    """CLARAScan may not (yet) grant iam:GetRole in every deployment. Losing
    that one read must not break the base checks that don't need it."""
    from botocore.exceptions import ClientError

    denied = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "no identity-based policy allows iam:GetRole"}},
        "GetRole",
    )
    connector = _FakeConnector(_CLARA_ROLE_ARN, raises_on_get_role=denied)
    _patch_boto3(monkeypatch)

    names = aws_executor._self_identity_names(connector)
    assert "CLARARole" in names  # the base checks still work


def test_encryption_can_be_turned_on_for_a_bucket(aws):
    connector, _ = aws
    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings()
                   if f.rule_key == "unencrypted_at_rest" and f.resource_type == "s3_bucket")

    applied = aws_executor.apply(finding, connector, dry_run=False)
    assert applied["applied"] is True

    s3 = boto3.client("s3", region_name=REGION)
    rules = s3.get_bucket_encryption(Bucket=finding.resource_id)["ServerSideEncryptionConfiguration"]["Rules"]
    assert rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "AES256"


def test_encryption_on_a_database_still_needs_a_human():
    """The one refusal left here is a technical one: there is no in-place API
    for this, on any provider — not a policy choice CLARA is making."""
    from app.agents.base import Finding

    finding = Finding(
        id="f_x", rule_key="unencrypted_at_rest", category="threat", severity="high",
        provider="aws", mode="live",
        resource_type="rds_instance", resource_id="clara-prod-db",
        title="x", description="x", recommendation="x", evidence=(),
        created_at="2026-01-01T00:00:00Z", status="open",
    )
    with pytest.raises(aws_executor.NotFixableLive):
        aws_executor.plan(finding, object())


def test_fixing_something_already_fixed_says_so(aws):
    connector, _ = aws
    o = Orchestrator(); o.run_scan([connector])
    finding = next(f for f in o.open_findings() if f.rule_key == "management_port_open")

    aws_executor.apply(finding, connector, dry_run=False)
    with pytest.raises(aws_executor.NotFixableLive) as exc:
        aws_executor.plan(finding, connector)
    assert "already" in str(exc.value).lower() or "no longer" in str(exc.value).lower()


def test_a_bucket_public_only_by_policy_is_detected(aws):
    """The gap that current AWS defaults made important.

    Since 2023 a new bucket has ACLs disabled ("bucket owner enforced"), so
    `put_bucket_acl` is rejected outright and a policy is the only way most
    public buckets are public. CLARA used to rely on AWS's own IsPublic verdict
    and fall through to the ACL when it was absent — which reported a bucket
    whose policy says Principal "*" as private.
    """
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="clara-policy-public")
    s3.put_public_access_block(
        Bucket="clara-policy-public",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False, "IgnorePublicAcls": False,
            "BlockPublicPolicy": False, "RestrictPublicBuckets": False,
        },
    )
    s3.put_bucket_policy(Bucket="clara-policy-public", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::clara-policy-public/*",
        }],
    }))

    connector, _ = aws
    bucket = next(r for r in connector.list_resources() if r.resource_id == "clara-policy-public")
    assert bucket.public_exposure is True
    assert "polic" in bucket.raw["exposure"]


@pytest.mark.parametrize("principal", ["*", {"AWS": "*"}, {"AWS": ["*", "arn:aws:iam::1:root"]}])
def test_every_spelling_of_everyone_counts(aws, principal):
    """AWS accepts three spellings for the same Principal and console-generated
    policies use the dict forms, not the bare string."""
    name = f"clara-spelling-{abs(hash(str(principal))) % 10000}"
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket=name)
    s3.put_bucket_policy(Bucket=name, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": principal, "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{name}/*",
        }],
    }))

    connector, _ = aws
    bucket = next(r for r in connector.list_resources() if r.resource_id == name)
    assert bucket.public_exposure is True


def test_a_deny_statement_for_everyone_is_not_exposure(aws):
    """An explicit Deny to Principal "*" is a lockdown, not a hole — reading
    only the Principal and not the Effect would invert its meaning."""
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="clara-denied")
    s3.put_bucket_policy(Bucket="clara-denied", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Deny", "Principal": "*", "Action": "s3:*",
            "Resource": "arn:aws:s3:::clara-denied/*",
        }],
    }))

    connector, _ = aws
    bucket = next(r for r in connector.list_resources() if r.resource_id == "clara-denied")
    assert bucket.public_exposure is False
