"""Live Azure connector — read-only.

Every call here is a list/get. Nothing in this module changes a subscription;
remediation lives in app/remediation/azure_executor.py behind a human approval.
Mirrors app/connectors/aws.py's shape and the same care about not inventing
data: a failure raises ConnectorError rather than falling back to anything
that looks like a real result.

**Authentication is ambient, the same way boto3's is on the AWS side.** This
module never reads a secret out of os.environ itself — azure-identity's
EnvironmentCredential does that internally from AZURE_TENANT_ID,
AZURE_CLIENT_ID and AZURE_CLIENT_SECRET. CLARA's own settings never see the
client secret's value.

**Scope is narrower than the AWS connector on purpose.** This build only has a
live fix for two findings — public storage access and an open management
port on a network security group — so that's all this connector scans for.
Identity/RBAC scanning (over_privileged, mfa_missing, stale_identity — the
Azure equivalents of what aws.py resolves through IAM) isn't implemented
here; `list_identities` returns nothing rather than a partial, misleading
answer. Extending it is a separate, larger piece of work than what this
connector was built for.
"""
from __future__ import annotations

import logging
import os

from app.connectors.base import (
    ConnectorError,
    Mode,
    NormalizedIdentity,
    NormalizedResource,
)

logger = logging.getLogger("clara.connectors.azure")

#: Ports the threat agent treats as sensitive — same set aws.py watches for,
#: so a resource isn't flagged on AWS and silently ignored on Azure.
NOTABLE_PORTS = (22, 3389, 3306, 5432, 1433)

_REQUIRED_ENV = ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET")

_WORLD_SOURCES = {"*", "0.0.0.0/0", "internet", "any"}


class AzureConnector:
    """One instance per connected Azure subscription."""

    mode: Mode = "live"
    provider = "azure"

    def __init__(self, account_ref: str):
        # account_ref is the subscription id — Azure resource listing is
        # subscription-scoped, so nothing else identifies "which account".
        self.account_ref = account_ref
        self._credential = None

    # ------------------------------------------------------------ clients

    def credential(self):
        if self._credential is not None:
            return self._credential

        missing = [v for v in _REQUIRED_ENV if not os.getenv(v)]
        if missing:
            raise ConnectorError(
                "Azure app credentials are not configured — missing " + ", ".join(missing) + "."
            )
        try:
            from azure.identity import EnvironmentCredential
        except ImportError as exc:
            raise ConnectorError(
                "azure-identity is not installed, so this subscription cannot be scanned."
            ) from exc

        try:
            self._credential = EnvironmentCredential()
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"Could not build an Azure credential: {exc}") from exc
        return self._credential

    def storage_client(self):
        try:
            from azure.mgmt.storage import StorageManagementClient
        except ImportError as exc:
            raise ConnectorError(
                "azure-mgmt-storage is not installed, so storage accounts cannot be scanned."
            ) from exc
        return StorageManagementClient(self.credential(), self.account_ref)

    def network_client(self):
        try:
            from azure.mgmt.network import NetworkManagementClient
        except ImportError as exc:
            raise ConnectorError(
                "azure-mgmt-network is not installed, so network security groups cannot be scanned."
            ) from exc
        return NetworkManagementClient(self.credential(), self.account_ref)

    # ----------------------------------------------------------- resources

    def list_resources(self) -> list[NormalizedResource]:
        return [*self._storage_accounts(), *self._network_security_groups()]

    def _storage_accounts(self) -> list[NormalizedResource]:
        client = self.storage_client()
        try:
            accounts = list(client.storage_accounts.list())
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"Could not list Azure storage accounts: {exc}") from exc

        out = []
        for acct in accounts:
            # None reads as "allowed" — Azure's own default when the setting
            # has never been touched is public access allowed, so treating an
            # unset value as private would under-report exactly the accounts
            # CIS Azure 3.1 exists to catch.
            public = acct.allow_blob_public_access is not False
            out.append(
                NormalizedResource(
                    provider="azure", mode=self.mode, resource_type="storage_account",
                    resource_id=acct.name, public_exposure=public,
                    encrypted=True,  # Azure Storage Service Encryption is always on, can't be disabled
                    raw={"id": acct.id},
                )
            )
        return out

    def _network_security_groups(self) -> list[NormalizedResource]:
        client = self.network_client()
        try:
            groups = list(client.network_security_groups.list_all())
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"Could not list Azure network security groups: {exc}") from exc

        out = []
        for nsg in groups:
            open_ports = set()
            for rule in nsg.security_rules or []:
                if rule.direction != "Inbound" or rule.access != "Allow":
                    continue
                if not _is_world_open(rule):
                    continue
                open_ports.update(p for p in NOTABLE_PORTS if p in _ports_in_rule(rule))
            out.append(
                NormalizedResource(
                    provider="azure", mode=self.mode, resource_type="nsg",
                    resource_id=nsg.name, public_exposure=bool(open_ports),
                    encrypted=None,           # not a concept for an NSG
                    open_ports=tuple(sorted(open_ports)),
                    raw={"id": nsg.id},
                )
            )
        return out

    # ---------------------------------------------------------- identities

    def list_identities(self) -> list[NormalizedIdentity]:
        # See the module docstring — RBAC/identity scanning isn't in scope for
        # this connector. Returning none is honest; it isn't a claim that
        # every identity was checked.
        return []


def _is_world_open(rule) -> bool:
    prefixes = list(rule.source_address_prefixes or [])
    if rule.source_address_prefix:
        prefixes.append(rule.source_address_prefix)
    return any((p or "").strip().lower() in _WORLD_SOURCES for p in prefixes)


def _ports_in_rule(rule) -> set[int]:
    ranges = list(rule.destination_port_ranges or [])
    if rule.destination_port_range:
        ranges.append(rule.destination_port_range)
    ports: set[int] = set()
    for r in ranges:
        ports |= _ports_in_range(r)
    return ports


def _ports_in_range(port_range: str) -> set[int]:
    port_range = (port_range or "").strip()
    if port_range == "*":
        return set(NOTABLE_PORTS)
    if "-" in port_range:
        lo_s, hi_s = port_range.split("-", 1)
        try:
            lo, hi = int(lo_s), int(hi_s)
        except ValueError:
            return set()
        return {p for p in NOTABLE_PORTS if lo <= p <= hi}
    try:
        p = int(port_range)
    except ValueError:
        return set()
    return {p} if p in NOTABLE_PORTS else set()
