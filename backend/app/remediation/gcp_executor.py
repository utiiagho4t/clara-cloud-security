"""Applying real fixes to a real GCP project.

The GCP counterpart to aws_executor.py and azure_executor.py, under the same
two rules: nothing happens without reading the before-state first, so every
change can be undone, and plan() describes exactly what apply() will do — the
dry run an analyst approves is the fix itself, not executed.

**Scope matches Azure's: two fixes.**

- A public Cloud Storage bucket: remove allUsers / allAuthenticatedUsers from
  its IAM policy, then enforce public access prevention so a later grant
  can't quietly reopen it. Undo puts back exactly the members that were
  removed and the prevention setting that was there before.
- A VPC firewall rule open to the internet on a management port: disable the
  rule. GCP firewall rules have a `disabled` flag, so this is a toggle rather
  than a delete — the rule, its targets and its priority all survive, and undo
  is flipping it back. Disabling stops *everything* the rule allows, so when
  the rule also opens other ports the plan says so before anyone approves it.

Everything else is refused with a reason. A public Cloud SQL instance has a
plan to apply by hand: removing 0.0.0.0/0 from its authorised networks can cut
off every client at once, and choosing which network to allow instead is a
decision for a person, not a default. Nothing here touches an identity, so
there is no self-lockout guard to need.

NotFixableLive and serialise_before come from aws_executor, as in
azure_executor: act.py catches one exception type whatever cloud raised it.
"""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from app.connectors.gcp import (
    PUBLIC_MEMBERS,
    other_open_traffic,
    public_members_of,
    world_open_ports,
)
from app.remediation.aws_executor import NotFixableLive, serialise_before  # noqa: F401 — re-exported

logger = logging.getLogger("clara.remediation.gcp")

LIVE_FIXABLE = {"public_exposure", "management_port_open"}

#: How long to wait for a Compute Engine operation before calling it failed.
OPERATION_TIMEOUT_SECONDS = 120


@dataclass
class Step:
    """One API call, described in plain language. Carries a closure, as in
    azure_executor — the discovery clients' calls are chained builders, not a
    (service, operation, params) triple worth forcing into data."""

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


def plan(finding, connector) -> Plan:
    if finding.rule_key == "public_exposure":
        return _plan_public_exposure(finding, connector)
    if finding.rule_key == "management_port_open":
        return _plan_disable_firewall(finding, connector)
    raise NotFixableLive("CLARA has no live fix for this finding on GCP.")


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
            logger.error("GCP remediation step failed: %s — %s", step.describes, exc)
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

    if kind == "gcs_public_access":
        storage = connector.storage()
        bucket = before["bucket"]
        # Prevention first: while it is enforced, GCP refuses to add allUsers.
        storage.buckets().patch(
            bucket=bucket,
            body={"iamConfiguration": {"publicAccessPrevention": before.get("previous_prevention") or "inherited"}},
        ).execute()
        if before.get("removed"):
            policy = _bucket_policy(storage, bucket)
            for item in before["removed"]:
                binding = next((b for b in policy.setdefault("bindings", [])
                                if b["role"] == item["role"] and not b.get("condition")), None)
                if binding is None:
                    binding = {"role": item["role"], "members": []}
                    policy["bindings"].append(binding)
                if item["member"] not in binding["members"]:
                    binding["members"].append(item["member"])
            storage.buckets().setIamPolicy(bucket=bucket, body=policy).execute()
        restored = ", ".join(f"{i['member']} as {i['role']}" for i in before.get("removed", [])) or "no members"
        return {"restored": f"{restored} on {bucket}; public access prevention back to "
                            f"{before.get('previous_prevention') or 'inherited'}"}

    if kind == "gcp_firewall_disabled":
        compute = connector.compute()
        operation = compute.firewalls().patch(
            project=before["project"], firewall=before["firewall"],
            body={"disabled": bool(before.get("previous_disabled", False))},
        ).execute()
        _wait(compute, before["project"], operation)
        return {"restored": f"firewall rule {before['firewall']} re-enabled"}

    raise NotFixableLive(f"Nothing recorded that can be rolled back for {kind!r}.")


# ------------------------------------------------------------------- plans

def _plan_public_exposure(finding, connector) -> Plan:
    if finding.resource_type == "gcs_bucket":
        return _plan_close_bucket(finding, connector)
    if finding.resource_type == "cloud_sql_instance":
        raise NotFixableLive(
            f"CLARA won't change {finding.resource_id}'s authorised networks itself: removing "
            "0.0.0.0/0 cuts off every client at once, and which network to allow instead is a "
            "decision for whoever owns the database. Apply the plan by hand."
        )
    raise NotFixableLive(f"CLARA has no live fix for a public {finding.resource_type} on GCP.")


def _plan_close_bucket(finding, connector) -> Plan:
    storage = connector.storage()
    bucket = finding.resource_id
    try:
        meta = storage.buckets().get(bucket=bucket).execute()
        policy = _bucket_policy(storage, bucket)
    except Exception as exc:  # noqa: BLE001
        # No before-state, no change: an undo button that can't undo is worse
        # than no fix at all.
        raise NotFixableLive(
            f"Couldn't read {bucket}'s current access settings, so nothing was changed: {exc}"
        ) from exc

    previous = (meta.get("iamConfiguration") or {}).get("publicAccessPrevention")
    removed = [
        {"role": b["role"], "member": m}
        for b in policy.get("bindings") or []
        for m in b.get("members") or []
        if m in PUBLIC_MEMBERS
    ]
    if not removed and previous == "enforced":
        raise NotFixableLive(f"{bucket} is already private. Re-scan to clear the finding.")

    steps: list[Step] = []
    if removed:
        members = ", ".join(sorted({r["member"] for r in removed}))
        steps.append(Step(
            describes=f"Remove {members} from {bucket}'s IAM policy",
            run=lambda: _strip_public_members(storage, bucket),
        ))
    if previous != "enforced":
        steps.append(Step(
            describes=f"Enforce public access prevention on {bucket}",
            run=lambda: storage.buckets().patch(
                bucket=bucket, body={"iamConfiguration": {"publicAccessPrevention": "enforced"}}
            ).execute(),
        ))

    return Plan(
        steps=steps,
        before={"kind": "gcs_public_access", "bucket": bucket,
                "previous_prevention": previous, "removed": removed},
        reversible=True,
        summary=(
            f"Make {bucket} private: "
            + (f"drop {len(removed)} public grant{'s' if len(removed) != 1 else ''} and " if removed else "")
            + "enforce public access prevention so it can't be reopened by accident."
        ),
    )


def _plan_disable_firewall(finding, connector) -> Plan:
    compute = connector.compute()
    project = connector.account_ref
    name = finding.resource_id
    try:
        rule = compute.firewalls().get(project=project, firewall=name).execute()
    except Exception as exc:  # noqa: BLE001
        raise NotFixableLive(
            f"Couldn't read firewall rule {name} in {project}, so nothing was changed: {exc}"
        ) from exc

    ports = sorted(world_open_ports(rule))
    if not ports:
        raise NotFixableLive(
            f"{name} no longer allows a management port from the internet. Re-scan to clear the finding."
        )

    also = other_open_traffic(rule)
    caveat = (
        f" It also allows {', '.join(also)} from the same sources; that stops too, so re-create "
        "a narrower rule for it if it's needed."
        if also else ""
    )

    def run():
        operation = compute.firewalls().patch(project=project, firewall=name, body={"disabled": True}).execute()
        _wait(compute, project, operation)

    return Plan(
        steps=[Step(
            describes=f"Disable firewall rule {name} (allows {', '.join(map(str, ports))} from 0.0.0.0/0)",
            run=run,
        )],
        before={"kind": "gcp_firewall_disabled", "project": project, "firewall": name,
                "previous_disabled": bool(rule.get("disabled", False))},
        reversible=True,
        summary=f"Disable {name} so ports {', '.join(map(str, ports))} stop accepting traffic from anywhere.{caveat}",
    )


# ----------------------------------------------------------------- helpers

def _bucket_policy(storage, bucket: str) -> dict:
    return storage.buckets().getIamPolicy(bucket=bucket, optionsRequestedPolicyVersion=3).execute()


def _strip_public_members(storage, bucket: str) -> None:
    """Re-read the policy at run time, so its etag is current and nothing
    someone else changed since the plan was made gets overwritten."""
    policy = _bucket_policy(storage, bucket)
    kept = []
    for binding in policy.get("bindings") or []:
        members = [m for m in binding.get("members") or [] if m not in PUBLIC_MEMBERS]
        if members:
            kept.append({**binding, "members": members})
    policy["bindings"] = kept
    storage.buckets().setIamPolicy(bucket=bucket, body=policy).execute()
    if public_members_of(_bucket_policy(storage, bucket)):
        raise RuntimeError(f"{bucket} still grants public access after the policy update.")


def _wait(compute, project: str, operation: dict) -> None:
    """Block until a Compute Engine global operation finishes, and surface its error."""
    deadline = time.monotonic() + OPERATION_TIMEOUT_SECONDS
    while operation.get("status") != "DONE":
        if time.monotonic() > deadline:
            raise RuntimeError(f"Timed out waiting for {operation.get('name')} to finish.")
        operation = compute.globalOperations().wait(project=project, operation=operation["name"]).execute()
    errors = (operation.get("error") or {}).get("errors") or []
    if errors:
        raise RuntimeError("; ".join(e.get("message", str(e)) for e in errors))
