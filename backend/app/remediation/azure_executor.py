"""Applying real fixes to a real Azure subscription.

The Azure counterpart to app/remediation/aws_executor.py. It follows the same
two rules: nothing happens without reading the before-state first, so every
change can be undone, and plan() describes exactly what apply() will do — the
dry run an analyst approves is the fix itself, not executed.

**Scope is deliberately narrower than AWS.** This build only fixes the two
findings LIVE_FIXABLE names: a storage account with public blob access
allowed, and a network security group with an inbound rule open to the whole
internet. Both are single reversible ARM calls. Nothing here narrows an
identity's permissions the way aws_executor's IAM planners do, so there is no
Azure equivalent of aws_executor's self-lockout guard — that guard exists
specifically because revoking an identity's own grant can revoke the access
making the change, and no planner in this module touches an identity at all.

NotFixableLive and serialise_before are imported from aws_executor rather
than redefined — they're generic (a refusal message, a JSON dump), not
AWS-specific, and act.py's error handling only needs to catch one exception
type regardless of which cloud raised it.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable

from app.remediation.aws_executor import NotFixableLive, serialise_before  # noqa: F401 — re-exported

logger = logging.getLogger("clara.remediation.azure")

LIVE_FIXABLE = {"public_exposure", "management_port_open"}

_RULE_FIELDS = (
    "name", "protocol", "access", "direction", "priority", "description",
    "source_port_range", "destination_port_range",
    "source_port_ranges", "destination_port_ranges",
    "source_address_prefix", "destination_address_prefix",
    "source_address_prefixes", "destination_address_prefixes",
)

_WORLD_SOURCES = {"*", "0.0.0.0/0", "internet", "any"}


@dataclass
class Step:
    """One ARM call, described in plain language. Unlike AWS's Step, this
    carries a closure rather than a (service, operation, params) triple —
    the Azure SDK's calls aren't uniformly data-shaped the way boto3's are,
    so forcing that shape here would trade real robustness for a dry-run
    payload slightly richer than `describes` already is."""

    describes: str
    run: Callable[[], Any]

    def as_dict(self) -> dict:
        return {"describes": self.describes}


@dataclass
class Plan:
    steps: list[Step] = field(default_factory=list)
    before: dict[str, Any] = field(default_factory=dict)
    reversible: bool = True
    summary: str = ""


_PLANNERS = {
    "public_exposure": lambda f, c: _plan_public_exposure(f, c),
    "management_port_open": lambda f, c: _plan_revoke_ingress(f, c),
}


def plan(finding, connector) -> Plan:
    planner = _PLANNERS.get(finding.rule_key)
    if planner is None:
        raise NotFixableLive("CLARA has no live fix for this finding on Azure.")
    return planner(finding, connector)


def apply(finding, connector, dry_run: bool) -> dict:
    """Run the plan, or describe it. Same code path either way."""
    p = plan(finding, connector)

    if dry_run:
        return {
            "applied": False,
            "summary": p.summary,
            "steps": [s.as_dict() for s in p.steps],
            "before": p.before,
            "reversible": p.reversible,
        }

    results = []
    for step in p.steps:
        try:
            step.run()
        except Exception as exc:  # noqa: BLE001
            logger.error("Azure remediation step failed: %s — %s", step.describes, exc)
            return {
                "applied": False,
                "failed_at": step.describes,
                "error": str(exc),
                "completed_steps": results,
                "summary": p.summary,
                "before": p.before,
                "reversible": p.reversible,
            }
        results.append(step.describes)

    return {
        "applied": True,
        "summary": p.summary,
        "steps": [s.as_dict() for s in p.steps],
        "completed_steps": results,
        "before": p.before,
        "reversible": p.reversible,
    }


def rollback(before: dict, connector) -> dict:
    """Put back exactly what was there, using the state captured at apply time."""
    kind = before.get("kind")

    if kind == "storage_public_access":
        client = connector.storage_client()
        from azure.mgmt.storage.models import StorageAccountUpdateParameters

        previous = before["previous"]
        client.storage_accounts.update(
            before["resource_group"], before["account_name"],
            StorageAccountUpdateParameters(allow_blob_public_access=previous if previous is not None else True),
        )
        return {"restored": f"public blob access set back to {bool(previous)} on {before['account_name']}"}

    if kind == "nsg_ingress_rules":
        client = connector.network_client()
        for rule_dict in before["removed"]:
            client.security_rules.begin_create_or_update(
                before["resource_group"], before["nsg_name"], rule_dict["name"], _dict_to_rule(rule_dict),
            ).result()
        return {"restored": f"{len(before['removed'])} inbound rule(s) on {before['nsg_name']}"}

    raise NotFixableLive(f"Nothing recorded that can be rolled back for {kind!r}.")


# ------------------------------------------------------------------- plans

def _plan_public_exposure(finding, connector) -> Plan:
    if finding.resource_type != "storage_account":
        raise NotFixableLive(
            "CLARA can only close public access automatically on Azure storage accounts. For "
            f"{finding.resource_type.replace('_', ' ')} the change depends on how it is reached, "
            "so it needs a human."
        )
    return _plan_disable_public_access(finding, connector)


def _plan_disable_public_access(finding, connector) -> Plan:
    from azure.mgmt.storage.models import StorageAccountUpdateParameters

    name = finding.resource_id
    client = connector.storage_client()
    try:
        account = next((a for a in client.storage_accounts.list() if a.name == name), None)
    except Exception as exc:  # noqa: BLE001
        raise NotFixableLive(f"Couldn't list Azure storage accounts to find {name}: {exc}") from exc
    if account is None:
        raise NotFixableLive(f"Storage account {name} no longer exists.")

    resource_group = _resource_group_from_id(account.id)
    previous = account.allow_blob_public_access
    if previous is False:
        raise NotFixableLive(
            f"{name} no longer allows public blob access — it may already have been fixed. "
            "Re-scan to confirm."
        )

    def _run(client=client, resource_group=resource_group, name=name):
        client.storage_accounts.update(
            resource_group, name, StorageAccountUpdateParameters(allow_blob_public_access=False),
        )

    return Plan(
        steps=[Step(describes=f"Disable public blob access on storage account {name}", run=_run)],
        before={
            "kind": "storage_public_access",
            "account_name": name,
            "resource_group": resource_group,
            "previous": previous,
        },
        reversible=True,
        summary=(
            f"Turn off public blob access for {name}. This only removes the account-level "
            "permission that lets a container be made public at all — any container's own access "
            "level is untouched, and existing data is untouched, so this is undoable."
        ),
    )


def _plan_revoke_ingress(finding, connector) -> Plan:
    if finding.resource_type != "nsg":
        raise NotFixableLive(
            "CLARA can only close an open management port automatically on an Azure network "
            f"security group. For {finding.resource_type.replace('_', ' ')} the change needs a human."
        )
    return _plan_delete_open_rules(finding, connector)


def _plan_delete_open_rules(finding, connector) -> Plan:
    nsg_name = finding.resource_id
    client = connector.network_client()
    try:
        nsg = next((n for n in client.network_security_groups.list_all() if n.name == nsg_name), None)
    except Exception as exc:  # noqa: BLE001
        raise NotFixableLive(f"Couldn't list Azure network security groups to find {nsg_name}: {exc}") from exc
    if nsg is None:
        raise NotFixableLive(f"Network security group {nsg_name} no longer exists.")

    resource_group = _resource_group_from_id(nsg.id)
    doomed = [
        r for r in (nsg.security_rules or [])
        if r.direction == "Inbound" and r.access == "Allow" and _is_world_open(r)
    ]
    if not doomed:
        raise NotFixableLive(
            f"{nsg_name} no longer has an inbound rule open to the whole internet — it may "
            "already have been fixed. Re-scan to confirm."
        )

    steps = []
    removed = []
    for rule in doomed:
        rule_dict = _rule_to_dict(rule)
        steps.append(
            Step(
                describes=f"Remove inbound rule {rule.name} ({_describe_ports(rule)}) on {nsg_name}",
                run=_delete_rule_closure(client, resource_group, nsg_name, rule.name),
            )
        )
        removed.append(rule_dict)

    ports = ", ".join(sorted({_describe_ports(r) for r in doomed}))
    return Plan(
        steps=steps,
        before={
            "kind": "nsg_ingress_rules",
            "nsg_name": nsg_name,
            "resource_group": resource_group,
            "removed": removed,
        },
        reversible=True,
        summary=(
            f"Remove {len(doomed)} inbound rule(s) on {nsg_name} open to the internet ({ports}). "
            "Rules limited to specific ranges are left alone, and the exact rules removed are "
            "recorded so they can be put back."
        ),
    )


def _delete_rule_closure(client, resource_group: str, nsg_name: str, rule_name: str) -> Callable[[], Any]:
    # A separate function, not a lambda built inline in the loop above — a
    # closure over a loop variable captures the variable, not its value at
    # the time the closure was created, so every step would otherwise delete
    # whichever rule happened to be last.
    def _run():
        client.security_rules.begin_delete(resource_group, nsg_name, rule_name).result()

    return _run


# ------------------------------------------------------------------ helpers

def _resource_group_from_id(resource_id: str) -> str:
    parts = resource_id.split("/")
    try:
        idx = parts.index("resourceGroups")
    except ValueError:
        idx = -1
    if idx < 0 or idx + 1 >= len(parts):
        raise NotFixableLive(f"Couldn't determine the resource group for {resource_id!r}.")
    return parts[idx + 1]


def _is_world_open(rule) -> bool:
    prefixes = list(rule.source_address_prefixes or [])
    if rule.source_address_prefix:
        prefixes.append(rule.source_address_prefix)
    return any((p or "").strip().lower() in _WORLD_SOURCES for p in prefixes)


def _describe_ports(rule) -> str:
    if (rule.destination_port_range or "").strip() == "*":
        return "all ports"
    ranges = list(rule.destination_port_ranges or [])
    if rule.destination_port_range:
        ranges.append(rule.destination_port_range)
    return ", ".join(ranges) if ranges else "unspecified ports"


def _rule_to_dict(rule) -> dict:
    return {f: getattr(rule, f, None) for f in _RULE_FIELDS}


def _dict_to_rule(data: dict):
    from azure.mgmt.network.models import SecurityRule

    return SecurityRule(**{k: v for k, v in data.items() if v is not None})
