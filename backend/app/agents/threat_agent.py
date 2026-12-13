"""Threat agent — misconfigurations in the resources themselves.

Public exposure, missing encryption at rest, and management ports open to the
world. Everything it knows is declared in RULES; the code below only decides
which rule applies to which resource.
"""
from __future__ import annotations

from app.agents.base import (
    AccountSnapshot,
    Evidence,
    Finding,
    Rule,
    ScanContext,
    Severity,
    build_finding,
)
from app.connectors.base import NormalizedResource

name = "threat_agent"

#: Resource types where public reachability is a data-exposure problem rather
#: than a perimeter one, and therefore critical rather than high.
_DATA_BEARING = {
    "s3_bucket", "storage_account", "rds_instance", "sql_database",
    "gcs_bucket", "cloud_sql_instance",
}

#: How each resource type reads in a sentence. Without this, titles come out as
#: "Publicly exposed s3 bucket", which looks like a bug even though it isn't.
_DISPLAY_NAMES = {
    "s3_bucket": "S3 bucket",
    "storage_account": "storage account",
    "security_group": "security group",
    "nsg": "network security group",
    "rds_instance": "RDS instance",
    "sql_database": "SQL database",
    "ebs_volume": "EBS volume",
    "key_vault": "key vault",
    "gcs_bucket": "Cloud Storage bucket",
    "gcp_firewall": "VPC firewall rule",
    "cloud_sql_instance": "Cloud SQL instance",
    "compute_disk": "persistent disk",
}

#: Ports that should never accept traffic from 0.0.0.0/0.
_SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server"}

RULES: tuple[Rule, ...] = (
    Rule(
        key="public_exposure",
        category="threat",
        severity="high",
        summary="Resource is reachable from the public internet",
        controls=("cis_aws:1.1", "cis_azure:3.1", "cis_gcp:5.1", "iso27001:A.13.1"),
        plan=(
            "Disable public access at the resource policy level",
            "Restrict remaining access to trusted CIDR ranges or private endpoints",
            "Re-scan to confirm the resource is no longer reachable",
        ),
        reversible=True,
    ),
    Rule(
        key="unencrypted_at_rest",
        category="threat",
        severity="high",
        summary="Resource stores data without encryption at rest",
        controls=("cis_aws:2.1", "cis_azure:2.1", "iso27001:A.10.1"),
        plan=(
            "Enable default encryption (SSE-KMS on AWS, Storage Service Encryption or TDE on Azure)",
            "Re-encrypt existing data, or rebuild the resource from an encrypted snapshot",
        ),
        # Turning on encryption for an existing store usually means a rebuild.
        reversible=False,
    ),
    Rule(
        key="management_port_open",
        category="threat",
        severity="critical",
        summary="A management or database port accepts traffic from anywhere",
        controls=("cis_aws:4.1", "cis_azure:4.1", "cis_gcp:3.6", "iso27001:A.13.1"),
        plan=(
            "Remove the 0.0.0.0/0 inbound rule",
            "Allow the port only from a bastion host, a VPN range, or just-in-time access",
        ),
        reversible=True,
    ),
)

_BY_KEY = {rule.key: rule for rule in RULES}


def detect(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for account, resource in ctx.resources():
        findings.extend(_check(account, resource, ctx.timestamp))
    return findings


def _check(account: AccountSnapshot, r: NormalizedResource, created_at: str) -> list[Finding]:
    out: list[Finding] = []
    pretty = _DISPLAY_NAMES.get(r.resource_type, r.resource_type.replace("_", " "))

    if r.public_exposure:
        severity: Severity = "critical" if r.resource_type in _DATA_BEARING else "high"
        out.append(
            build_finding(
                rule=_BY_KEY["public_exposure"],
                account=account,
                resource_type=r.resource_type,
                resource_id=r.resource_id,
                severity=severity,
                title=f"Publicly exposed {pretty}",
                description=(
                    f"{r.resource_id} is reachable from the public internet. "
                    + (
                        "It holds data, so anyone who finds it can read what is inside."
                        if r.resource_type in _DATA_BEARING
                        else "It sits at the network perimeter and widens the attack surface."
                    )
                ),
                recommendation=(
                    "Disable public access at the resource policy level, then restrict what "
                    "remains to trusted CIDR ranges or private endpoints."
                ),
                created_at=created_at,
                evidence=(
                    Evidence("Public exposure", "reachable from 0.0.0.0/0"),
                    Evidence("Resource type", r.resource_type),
                ),
            )
        )

    # `encrypted is None` means the concept does not apply here — never report on it.
    if r.encrypted is False:
        out.append(
            build_finding(
                rule=_BY_KEY["unencrypted_at_rest"],
                account=account,
                resource_type=r.resource_type,
                resource_id=r.resource_id,
                title=f"Unencrypted {pretty} at rest",
                description=(
                    f"{r.resource_id} stores data without encryption at rest, so anyone who "
                    "reaches the underlying storage can read it directly."
                ),
                recommendation=(
                    "Enable default encryption. Existing data usually has to be re-encrypted or the "
                    "resource rebuilt from an encrypted snapshot, so plan a maintenance window."
                ),
                created_at=created_at,
                evidence=(Evidence("Encryption at rest", "disabled"),),
            )
        )

    risky = sorted(p for p in r.open_ports if p in _SENSITIVE_PORTS)
    if risky:
        named = ", ".join(f"{p} ({_SENSITIVE_PORTS[p]})" for p in risky)
        out.append(
            build_finding(
                rule=_BY_KEY["management_port_open"],
                account=account,
                resource_type=r.resource_type,
                resource_id=r.resource_id,
                title="Management port open to the internet",
                description=(
                    f"{r.resource_id} accepts inbound traffic from anywhere on {named}. "
                    "Ports like these are scanned continuously by automated attackers."
                ),
                recommendation=(
                    "Remove the 0.0.0.0/0 inbound rule and allow the port only from a bastion "
                    "host, a VPN range, or just-in-time access."
                ),
                created_at=created_at,
                evidence=(Evidence("Open to 0.0.0.0/0", named),),
            )
        )

    return out
