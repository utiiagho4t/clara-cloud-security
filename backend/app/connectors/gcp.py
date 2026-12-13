"""Live GCP connector — read-only.

Every call here is a list/get. Nothing in this module changes a project;
remediation lives in app/remediation/gcp_executor.py behind a human approval.
Same rules as aws.py and azure.py: a failure raises ConnectorError rather than
falling back to anything that looks like a real result.

**One client library for all four APIs.** Cloud Storage, Compute Engine, Cloud
SQL and Resource Manager are all reached through google-api-python-client's
discovery clients, which return plain dicts. That keeps the before-state the
executor records JSON-serialisable without translation, and means the tests can
fake every call with one small shape instead of four SDKs.

**Authentication is ambient.** google.auth.default() finds the deployment's
credentials the usual way — GOOGLE_APPLICATION_CREDENTIALS pointing at a file
mounted read-only into the container, or gcloud's application-default login
when the API runs directly. A connection only ever carries which project to
scan, never a key.

**What it can and cannot see.**

- Cloud Storage buckets: public if the bucket's IAM policy grants anything to
  allUsers or allAuthenticatedUsers and public access prevention isn't
  enforced. Legacy bucket ACLs show up in the IAM policy as legacy roles, so
  they are covered; per-object ACLs are not inspected.
- VPC firewall rules: one resource per rule, since a GCP rule is the unit an
  analyst would change. World-open means an enabled ingress rule whose source
  ranges include 0.0.0.0/0 or ::/0.
- Cloud SQL instances: public if a public IP is enabled and 0.0.0.0/0 is an
  authorised network.
- Identities come from the project's IAM policy: each member and the roles
  bound to it. GCP's APIs don't report a user's MFA state (that lives in the
  Workspace or Cloud Identity admin console) or when a member last used its
  roles, so both are None — "not known", which the agents treat as out of
  scope rather than as a pass or a fail.

Google encrypts everything at rest by default and it can't be turned off, so
`encrypted` is True for buckets and SQL instances and None for firewall rules.
"""
from __future__ import annotations

import logging
from typing import Any, Iterator

from app.connectors.base import (
    ConnectorError,
    Mode,
    NormalizedIdentity,
    NormalizedResource,
)

logger = logging.getLogger("clara.connectors.gcp")

#: Same ports the threat agent treats as sensitive — kept in step with aws.py
#: and azure.py so a resource isn't flagged on one cloud and ignored on another.
NOTABLE_PORTS = (22, 3389, 3306, 5432, 1433)

#: The two IAM principals that mean "anyone".
PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}

WORLD_RANGES = {"0.0.0.0/0", "::/0"}

_SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]

#: IAM member prefix -> contract 2 entity type. Anything else (domain:,
#: deleted:, principal://) is not an identity CLARA can reason about.
_MEMBER_TYPES = {"user": "user", "serviceAccount": "service_account", "group": "group"}


class GcpConnector:
    """One instance per connected GCP project."""

    mode: Mode = "live"
    provider = "gcp"

    def __init__(self, account_ref: str):
        # account_ref is the project id — every resource listed here is
        # project-scoped, so nothing else identifies "which account".
        self.account_ref = account_ref
        self._credentials = None
        self._services: dict[str, Any] = {}

    # ------------------------------------------------------------ clients

    def credentials(self):
        if self._credentials is not None:
            return self._credentials
        try:
            import google.auth
            from google.auth.exceptions import DefaultCredentialsError
        except ImportError as exc:
            raise ConnectorError(
                "google-auth is not installed, so this project cannot be scanned."
            ) from exc
        try:
            self._credentials, _ = google.auth.default(scopes=_SCOPES)
        except DefaultCredentialsError as exc:
            raise ConnectorError(
                "No GCP credentials are configured for this deployment. Set "
                "GOOGLE_APPLICATION_CREDENTIALS to a credentials file the API can read — "
                f"see docs/gcp-setup.md. ({exc})"
            ) from exc
        return self._credentials

    def _service(self, name: str, version: str):
        key = f"{name}/{version}"
        if key not in self._services:
            try:
                from googleapiclient.discovery import build
            except ImportError as exc:
                raise ConnectorError(
                    "google-api-python-client is not installed, so this project cannot be scanned."
                ) from exc
            try:
                self._services[key] = build(
                    name, version, credentials=self.credentials(), cache_discovery=False
                )
            except ConnectorError:
                raise
            except Exception as exc:  # noqa: BLE001
                raise ConnectorError(f"Could not open the GCP {name} API: {exc}") from exc
        return self._services[key]

    def storage(self):
        return self._service("storage", "v1")

    def compute(self):
        return self._service("compute", "v1")

    def sqladmin(self):
        return self._service("sqladmin", "v1beta4")

    def resource_manager(self):
        return self._service("cloudresourcemanager", "v1")

    # ----------------------------------------------------------- resources

    def list_resources(self) -> list[NormalizedResource]:
        return [*self._buckets(), *self._firewalls(), *self._sql_instances()]

    def _buckets(self) -> list[NormalizedResource]:
        storage = self.storage()
        out = []
        try:
            buckets = [b for page in _paged(storage.buckets(), project=self.account_ref)
                       for b in page.get("items", [])]
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"Could not list Cloud Storage buckets in {self.account_ref}: {exc}") from exc

        for bucket in buckets:
            name = bucket["name"]
            try:
                policy = storage.buckets().getIamPolicy(
                    bucket=name, optionsRequestedPolicyVersion=3
                ).execute()
            except Exception as exc:  # noqa: BLE001
                # Not "assume private": a bucket we couldn't read is unknown,
                # and reporting it clean would be the confident fiction this
                # connector exists to avoid.
                raise ConnectorError(f"Could not read the IAM policy of bucket {name}: {exc}") from exc

            prevention = (bucket.get("iamConfiguration") or {}).get("publicAccessPrevention")
            public_members = public_members_of(policy)
            out.append(
                NormalizedResource(
                    provider="gcp", mode=self.mode, resource_type="gcs_bucket",
                    resource_id=name,
                    # Enforced prevention overrides any allUsers binding: GCP
                    # refuses public requests even if the policy names them.
                    public_exposure=bool(public_members) and prevention != "enforced",
                    encrypted=True,
                    tags=dict(bucket.get("labels") or {}),
                    raw={
                        "public_members": public_members,
                        "public_access_prevention": prevention,
                        "location": bucket.get("location"),
                    },
                )
            )
        return out

    def _firewalls(self) -> list[NormalizedResource]:
        compute = self.compute()
        try:
            rules = [r for page in _paged(compute.firewalls(), project=self.account_ref)
                     for r in page.get("items", [])]
        except Exception as exc:  # noqa: BLE001
            if service_disabled(exc):
                # A project that has never enabled Compute Engine has no VPC
                # and therefore no firewall rules — that is a fact, not a guess.
                logger.info("Compute Engine API is not enabled in %s; no firewall rules to scan.", self.account_ref)
                return []
            raise ConnectorError(f"Could not list VPC firewall rules in {self.account_ref}: {exc}") from exc

        out = []
        for rule in rules:
            ports = world_open_ports(rule)
            out.append(
                NormalizedResource(
                    provider="gcp", mode=self.mode, resource_type="gcp_firewall",
                    resource_id=rule["name"],
                    public_exposure=bool(ports),
                    encrypted=None,  # not a concept for a firewall rule
                    open_ports=tuple(sorted(ports)),
                    raw={
                        "network": (rule.get("network") or "").rsplit("/", 1)[-1],
                        "disabled": bool(rule.get("disabled", False)),
                        "source_ranges": list(rule.get("sourceRanges") or []),
                    },
                )
            )
        return out

    def _sql_instances(self) -> list[NormalizedResource]:
        sqladmin = self.sqladmin()
        try:
            instances = [i for page in _paged(sqladmin.instances(), project=self.account_ref)
                         for i in page.get("items", [])]
        except Exception as exc:  # noqa: BLE001
            if service_disabled(exc):
                logger.info("Cloud SQL Admin API is not enabled in %s; no instances to scan.", self.account_ref)
                return []
            raise ConnectorError(f"Could not list Cloud SQL instances in {self.account_ref}: {exc}") from exc

        out = []
        for instance in instances:
            ip = (instance.get("settings") or {}).get("ipConfiguration") or {}
            networks = [n.get("value") for n in ip.get("authorizedNetworks") or []]
            public = bool(ip.get("ipv4Enabled")) and any(v in WORLD_RANGES for v in networks)
            out.append(
                NormalizedResource(
                    provider="gcp", mode=self.mode, resource_type="cloud_sql_instance",
                    resource_id=instance["name"],
                    public_exposure=public,
                    encrypted=True,
                    raw={"database_version": instance.get("databaseVersion"), "authorized_networks": networks},
                )
            )
        return out

    # ---------------------------------------------------------- identities

    def list_identities(self) -> list[NormalizedIdentity]:
        try:
            policy = self.resource_manager().projects().getIamPolicy(
                resource=self.account_ref, body={"options": {"requestedPolicyVersion": 3}}
            ).execute()
        except ConnectorError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ConnectorError(f"Could not read the IAM policy of project {self.account_ref}: {exc}") from exc

        roles_by_member: dict[str, set[str]] = {}
        for binding in policy.get("bindings") or []:
            for member in binding.get("members") or []:
                roles_by_member.setdefault(member, set()).add(binding["role"])

        out = []
        for member, roles in sorted(roles_by_member.items()):
            kind, _, email = member.partition(":")
            entity_type = _MEMBER_TYPES.get(kind)
            if entity_type is None or not email:
                continue
            out.append(
                NormalizedIdentity(
                    provider="gcp", mode=self.mode, entity_type=entity_type,  # type: ignore[arg-type]
                    entity_name=email,
                    permissions=tuple(sorted(roles)),
                    last_used_days_ago=None,  # not reported by the IAM API
                    mfa_enabled=None,         # lives in Workspace/Cloud Identity, not here
                    raw={"member": member},
                )
            )
        return out


# --------------------------------------------------------------- helpers

def _paged(collection, **kwargs) -> Iterator[dict]:
    """Every page of a discovery-client list call."""
    request = collection.list(**kwargs)
    while request is not None:
        response = request.execute()
        yield response
        request = collection.list_next(request, response)


def service_disabled(exc: Exception) -> bool:
    """True when GCP refused because the API isn't enabled in the project."""
    status = getattr(getattr(exc, "resp", None), "status", None)
    text = str(exc)
    return status in (403, "403") and any(
        marker in text for marker in ("SERVICE_DISABLED", "accessNotConfigured", "has not been used")
    )


def public_members_of(policy: dict) -> list[str]:
    return sorted({
        member
        for binding in policy.get("bindings") or []
        for member in binding.get("members") or []
        if member in PUBLIC_MEMBERS
    })


def world_open_ports(rule: dict) -> set[int]:
    """The sensitive ports an enabled ingress rule opens to the whole internet."""
    if rule.get("disabled") or (rule.get("direction") or "INGRESS") != "INGRESS":
        return set()
    if not WORLD_RANGES & set(rule.get("sourceRanges") or []):
        return set()
    ports: set[int] = set()
    for allowed in rule.get("allowed") or []:
        if (allowed.get("IPProtocol") or "").lower() not in ("tcp", "udp", "all"):
            continue
        spec = allowed.get("ports")
        if not spec:
            # No port list means every port on that protocol.
            ports |= set(NOTABLE_PORTS)
            continue
        for item in spec:
            ports |= _ports_in_range(str(item))
    return ports


def other_open_traffic(rule: dict) -> list[str]:
    """Anything else the rule lets in besides the sensitive ports.

    Disabling a rule stops all of its traffic, so the plan an analyst approves
    has to say what else goes with it — a rule that opens 22 and 443 takes the
    website down too.
    """
    notable = set(NOTABLE_PORTS)
    out = []
    for allowed in rule.get("allowed") or []:
        proto = (allowed.get("IPProtocol") or "").lower()
        spec = allowed.get("ports")
        if not spec:
            out.append("all traffic" if proto == "all" else f"every {proto} port")
            continue
        out += [f"{proto} {item}" for item in spec if _span(str(item)) - notable]
    return out


def _span(port_range: str) -> set[int]:
    lo, _, hi = port_range.strip().partition("-")
    try:
        lo_i, hi_i = int(lo), int(hi or lo)
    except ValueError:
        return set()
    return set(range(lo_i, hi_i + 1))


def _ports_in_range(port_range: str) -> set[int]:
    return _span(port_range) & set(NOTABLE_PORTS)
