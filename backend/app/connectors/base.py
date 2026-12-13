"""Contract 2 — the Connector protocol.

Agents consume the normalized objects defined here and nothing else. Anything
provider-specific stops at the connector, which is what makes a demo connector
and a live one interchangeable from the brain's point of view.

See contracts/connector.md for the agreed interface and the reasoning behind
the nullable fields.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Protocol, runtime_checkable

Provider = Literal["aws", "azure", "gcp"]
Mode = Literal["live", "demo"]
EntityType = Literal["user", "role", "group", "service_principal", "service_account"]

RESOURCE_TYPES = {
    "s3_bucket",
    "storage_account",
    "security_group",
    "nsg",
    "rds_instance",
    "sql_database",
    "ebs_volume",
    "key_vault",
    "gcs_bucket",
    "gcp_firewall",
    "cloud_sql_instance",
    "compute_disk",
}


class ConnectorError(RuntimeError):
    """Raised when a connector cannot reach its account.

    A live connector must never fall back to demo data — an analyst acting on
    seeded findings while believing them real is worse than a visible error.
    """


@dataclass(frozen=True)
class NormalizedResource:
    provider: Provider
    mode: Mode
    resource_type: str
    resource_id: str
    public_exposure: bool = False
    # Three-valued on purpose: False means "checked, it isn't"; None means the
    # concept does not apply to this resource type.
    encrypted: bool | None = None
    open_ports: tuple[int, ...] = ()
    tags: dict[str, str] = field(default_factory=dict)
    raw: dict = field(default_factory=dict)


@dataclass(frozen=True)
class NormalizedIdentity:
    provider: Provider
    mode: Mode
    entity_type: EntityType
    entity_name: str
    permissions: tuple[str, ...] = ()
    last_used_days_ago: float | None = None
    # None for identity types where MFA is not a concept (roles, service principals).
    mfa_enabled: bool | None = None
    raw: dict = field(default_factory=dict)


@runtime_checkable
class Connector(Protocol):
    """One instance represents one connected account."""

    provider: Provider
    mode: Mode
    account_ref: str

    def list_resources(self) -> list[NormalizedResource]: ...

    def list_identities(self) -> list[NormalizedIdentity]: ...
