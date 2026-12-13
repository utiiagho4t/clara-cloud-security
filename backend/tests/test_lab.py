"""Tests for scripts/lab.py — the deliberately-misconfigured practice estate.

This script is the one piece of CLARA that creates a public bucket and an
internet-open security group on purpose, so two properties matter more than
anything else it does:

  * `build` has to create things CLARA actually detects. A lab that produces a
    clean scan is worse than no lab, because it looks like the scanner is broken.
  * `destroy` has to remove exactly what `build` created and nothing else. It
    runs against an account with other resources in it, and a teardown that
    over-reaches would be the most damaging bug in the project.
"""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path

import boto3
import pytest

os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_SESSION_TOKEN", "testing")
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

from moto import mock_aws  # noqa: E402

from app.connectors.aws import AwsConnector  # noqa: E402
from app.orchestrator import Orchestrator  # noqa: E402

_LAB = Path(__file__).resolve().parents[2] / "scripts" / "lab.py"
_spec = importlib.util.spec_from_file_location("clara_lab", _LAB)
lab = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lab)  # type: ignore[union-attr]

REGION = "us-east-1"


@pytest.fixture
def session():
    with mock_aws():
        yield boto3.session.Session(region_name=REGION)


def test_build_creates_exactly_the_problems_clara_claims_to_find(session):
    lab.build(session)

    result = Orchestrator().run_scan([AwsConnector(lab.account_id(session), region=REGION)])
    assert not result.errors, result.errors

    titles = {f.title for f in result.findings}
    assert "Publicly exposed S3 bucket" in titles
    assert "Management port open to the internet" in titles
    assert "Over-privileged user" in titles, (
        "the admin user is the point of the lab — it is what makes the RBAC screen non-empty"
    )


def test_rebuild_rebreaks_what_clara_fixed(session):
    lab.build(session)
    ec2, iam = session.client("ec2"), session.client("iam")
    sg = ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": [lab.SG_NAME]}])["SecurityGroups"][0]
    # What CLARA's fixes do: revoke the open ports, detach the * grant.
    ec2.revoke_security_group_ingress(GroupId=sg["GroupId"], IpPermissions=sg["IpPermissions"])
    arn = f"arn:aws:iam::{lab.account_id(session)}:policy/{lab.POLICY_NAME}"
    iam.detach_user_policy(UserName=lab.USER_ADMIN, PolicyArn=arn)

    lab.build(session)

    result = Orchestrator().run_scan([AwsConnector(lab.account_id(session), region=REGION)])
    titles = {f.title for f in result.findings}
    assert "Management port open to the internet" in titles
    assert "Over-privileged user" in titles


def test_status_reports_what_build_made_and_destroy_clears_it(session, capsys):
    lab.build(session)
    capsys.readouterr()

    lab.status(session)
    listed = capsys.readouterr().out
    assert lab.SG_NAME in listed
    assert lab.USER_ADMIN in listed

    lab.destroy(session)
    assert "Account is clean" in capsys.readouterr().out

    lab.status(session)
    assert "No lab resources found" in capsys.readouterr().out


def test_destroy_touches_nothing_it_did_not_create(session, capsys):
    """The failure mode worth being paranoid about: a teardown run in the wrong
    account, or one that matches on something broader than its own prefix."""
    s3, ec2, iam = session.client("s3"), session.client("ec2"), session.client("iam")
    s3.create_bucket(Bucket="someones-real-bucket")
    vpc = ec2.create_vpc(CidrBlock="10.9.0.0/16")["Vpc"]["VpcId"]
    ec2.create_security_group(GroupName="prod-web", Description="real", VpcId=vpc)
    iam.create_user(UserName="real-person")

    lab.build(session)
    lab.destroy(session)
    capsys.readouterr()

    assert s3.head_bucket(Bucket="someones-real-bucket")
    assert ec2.describe_security_groups(
        Filters=[{"Name": "group-name", "Values": ["prod-web"]}]
    )["SecurityGroups"]
    assert iam.get_user(UserName="real-person")


def test_destroy_is_safe_to_run_twice(session, capsys):
    """People run teardown when they are not sure whether they already did."""
    lab.destroy(session)
    assert "Nothing to remove" in capsys.readouterr().out
