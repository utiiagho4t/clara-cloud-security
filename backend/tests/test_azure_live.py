"""Tests for the live Azure path, against hand-built fakes of the Azure SDK.

There's no Azure equivalent of moto (the AWS simulator test_aws_live.py runs
against), so these fake only the two operation groups this build actually
calls — storage_accounts and network_security_groups/security_rules — closely
enough to catch real bugs in how azure.py and azure_executor.py call them
(argument order, which field gets mutated, what a rollback has to restore).
They do not validate against Azure's real API contract; nothing here talks to
a network.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.connectors.azure import AzureConnector, _is_world_open, _ports_in_rule
from app.connectors.base import Connector, ConnectorError
from app.remediation import azure_executor

SUBSCRIPTION = "sub-1"


# ------------------------------------------------------------------- fakes

def _rule(name, **overrides):
    fields = dict(
        protocol="Tcp", access="Allow", direction="Inbound", priority=100, description=None,
        source_port_range="*", destination_port_range="3389",
        source_port_ranges=None, destination_port_ranges=None,
        source_address_prefix="*", destination_address_prefix="*",
        source_address_prefixes=None, destination_address_prefixes=None,
    )
    fields.update(overrides)
    return SimpleNamespace(name=name, **fields)


class _FakeStorageAccount:
    def __init__(self, name, allow_blob_public_access, resource_group="clara-lab-rg"):
        self.name = name
        self.allow_blob_public_access = allow_blob_public_access
        self.id = (
            f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{resource_group}"
            f"/providers/Microsoft.Storage/storageAccounts/{name}"
        )


class _FakeStorageAccountsOps:
    def __init__(self, accounts):
        self._accounts = {a.name: a for a in accounts}

    def list(self):
        return list(self._accounts.values())

    def update(self, resource_group, name, parameters):
        self._accounts[name].allow_blob_public_access = parameters.allow_blob_public_access


class _FakeStorageClient:
    def __init__(self, accounts):
        self.storage_accounts = _FakeStorageAccountsOps(accounts)


class _FakeNsg:
    def __init__(self, name, rules, resource_group="clara-lab-rg"):
        self.name = name
        self.security_rules = rules
        self.id = (
            f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{resource_group}"
            f"/providers/Microsoft.Network/networkSecurityGroups/{name}"
        )


class _FakePoller:
    def result(self):
        return None


class _FakeSecurityRulesOps:
    def __init__(self, nsgs_by_name):
        self._nsgs = nsgs_by_name

    def begin_delete(self, resource_group, nsg_name, rule_name):
        nsg = self._nsgs[nsg_name]
        nsg.security_rules = [r for r in nsg.security_rules if r.name != rule_name]
        return _FakePoller()

    def begin_create_or_update(self, resource_group, nsg_name, rule_name, rule_parameters):
        nsg = self._nsgs[nsg_name]
        rule_parameters.name = rule_name
        nsg.security_rules = [r for r in nsg.security_rules if r.name != rule_name] + [rule_parameters]
        return _FakePoller()


class _FakeNetworkSecurityGroupsOps:
    def __init__(self, nsgs):
        self._nsgs = nsgs

    def list_all(self):
        return list(self._nsgs)


class _FakeNetworkClient:
    def __init__(self, nsgs):
        self.network_security_groups = _FakeNetworkSecurityGroupsOps(nsgs)
        self.security_rules = _FakeSecurityRulesOps({n.name: n for n in nsgs})


def _connector(storage=None, network=None) -> AzureConnector:
    connector = AzureConnector(SUBSCRIPTION)
    if storage is not None:
        connector.storage_client = lambda: storage
    if network is not None:
        connector.network_client = lambda: network
    return connector


# ------------------------------------------------------------------ scanning

def test_the_connector_satisfies_contract_2():
    assert isinstance(AzureConnector(SUBSCRIPTION), Connector)


def test_missing_credentials_raise_rather_than_returning_demo_data(monkeypatch):
    for var in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"):
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(ConnectorError):
        AzureConnector(SUBSCRIPTION).credential()


def test_public_blob_access_is_reported_as_exposure():
    storage = _FakeStorageClient([
        _FakeStorageAccount("claraopen", allow_blob_public_access=True),
        _FakeStorageAccount("claralocked", allow_blob_public_access=False),
    ])
    connector = _connector(storage=storage)
    by_id = {r.resource_id: r for r in connector._storage_accounts()}
    assert by_id["claraopen"].public_exposure is True
    assert by_id["claralocked"].public_exposure is False


def test_unset_public_access_reads_as_exposed():
    """Azure's own default when the flag has never been touched is public
    access allowed — treating None as private would under-report exactly the
    accounts CIS Azure 3.1 exists to catch."""
    storage = _FakeStorageClient([_FakeStorageAccount("claradefault", allow_blob_public_access=None)])
    connector = _connector(storage=storage)
    assert connector._storage_accounts()[0].public_exposure is True


def test_a_world_open_rdp_rule_is_reported_by_its_open_port():
    nsg = _FakeNsg("clara-nsg", [_rule("AllowRDP", destination_port_range="3389")])
    connector = _connector(network=_FakeNetworkClient([nsg]))
    resource = connector._network_security_groups()[0]
    assert resource.public_exposure is True
    assert 3389 in resource.open_ports


def test_a_restricted_source_is_not_reported_as_open():
    nsg = _FakeNsg("clara-nsg", [_rule("AllowVnet", source_address_prefix="10.0.0.0/8", destination_port_range="443")])
    connector = _connector(network=_FakeNetworkClient([nsg]))
    resource = connector._network_security_groups()[0]
    assert resource.public_exposure is False
    assert resource.open_ports == ()


@pytest.mark.parametrize("port_range,expected", [("*", {22, 3389}), ("20-25", {22}), ("3389", {3389})])
def test_port_ranges_expand_to_notable_ports(port_range, expected):
    rule = _rule("r", destination_port_range=port_range)
    assert _ports_in_rule(rule) & {22, 3389} == expected


def test_multiple_source_prefixes_are_all_checked():
    rule = _rule("r", source_address_prefix=None, source_address_prefixes=["10.0.0.0/8", "0.0.0.0/0"])
    assert _is_world_open(rule) is True


def test_list_identities_returns_nothing_rather_than_a_guess():
    """Out of scope for this connector — see the module docstring. Empty is
    honest; it must never be mistaken for "every identity was checked"."""
    assert AzureConnector(SUBSCRIPTION).list_identities() == []


# --------------------------------------------------------------- remediation

def test_public_exposure_dry_run_changes_nothing_then_apply_then_rollback():
    account = _FakeStorageAccount("claraopen", allow_blob_public_access=True)
    storage = _FakeStorageClient([account])
    connector = _connector(storage=storage)
    finding = SimpleNamespace(rule_key="public_exposure", resource_type="storage_account", resource_id="claraopen")

    dry = azure_executor.apply(finding, connector, dry_run=True)
    assert dry["applied"] is False
    assert account.allow_blob_public_access is True

    applied = azure_executor.apply(finding, connector, dry_run=False)
    assert applied["applied"] is True
    assert account.allow_blob_public_access is False

    outcome = azure_executor.rollback(applied["before"], connector)
    assert account.allow_blob_public_access is True
    assert "claraopen" in outcome["restored"]


def test_public_exposure_refuses_a_resource_type_it_cannot_fix():
    finding = SimpleNamespace(rule_key="public_exposure", resource_type="sql_database", resource_id="clara-sql-db")
    with pytest.raises(azure_executor.NotFixableLive):
        azure_executor.plan(finding, _connector())


def test_public_exposure_says_so_when_already_fixed():
    storage = _FakeStorageClient([_FakeStorageAccount("clarafixed", allow_blob_public_access=False)])
    finding = SimpleNamespace(rule_key="public_exposure", resource_type="storage_account", resource_id="clarafixed")
    with pytest.raises(azure_executor.NotFixableLive) as exc:
        azure_executor.plan(finding, _connector(storage=storage))
    assert "already" in str(exc.value).lower()


def test_revoking_ingress_leaves_the_restricted_rule_alone():
    world = _rule("AllowRDP", destination_port_range="3389")
    restricted = _rule("AllowVnet", source_address_prefix="10.0.0.0/8", destination_port_range="443", priority=110)
    nsg = _FakeNsg("clara-nsg", [world, restricted])
    connector = _connector(network=_FakeNetworkClient([nsg]))
    finding = SimpleNamespace(rule_key="management_port_open", resource_type="nsg", resource_id="clara-nsg")

    applied = azure_executor.apply(finding, connector, dry_run=False)
    assert applied["applied"] is True
    assert [r.name for r in nsg.security_rules] == ["AllowVnet"]


def test_a_change_can_be_put_back_exactly():
    world = _rule("AllowRDP", destination_port_range="3389")
    nsg = _FakeNsg("clara-nsg", [world])
    connector = _connector(network=_FakeNetworkClient([nsg]))
    finding = SimpleNamespace(rule_key="management_port_open", resource_type="nsg", resource_id="clara-nsg")

    applied = azure_executor.apply(finding, connector, dry_run=False)
    assert nsg.security_rules == []

    azure_executor.rollback(applied["before"], connector)
    assert [r.name for r in nsg.security_rules] == ["AllowRDP"]
    assert nsg.security_rules[0].destination_port_range == "3389"


def test_revoking_ingress_says_so_when_already_fixed():
    nsg = _FakeNsg("clara-nsg", [_rule("AllowVnet", source_address_prefix="10.0.0.0/8")])
    connector = _connector(network=_FakeNetworkClient([nsg]))
    finding = SimpleNamespace(rule_key="management_port_open", resource_type="nsg", resource_id="clara-nsg")
    with pytest.raises(azure_executor.NotFixableLive) as exc:
        azure_executor.plan(finding, connector)
    assert "already" in str(exc.value).lower()


def test_the_before_state_survives_json():
    world = _rule("AllowRDP", destination_port_range="3389")
    nsg = _FakeNsg("clara-nsg", [world])
    connector = _connector(network=_FakeNetworkClient([nsg]))
    finding = SimpleNamespace(rule_key="management_port_open", resource_type="nsg", resource_id="clara-nsg")

    p = azure_executor.plan(finding, connector)
    import json
    round_tripped = json.loads(azure_executor.serialise_before(p.before))
    assert round_tripped["nsg_name"] == p.before["nsg_name"]


def test_rollback_of_an_unrecognised_kind_refuses():
    with pytest.raises(azure_executor.NotFixableLive):
        azure_executor.rollback({"kind": "something_else"}, _connector())
