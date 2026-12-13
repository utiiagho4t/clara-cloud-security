"""Mutations applied to the demo estate.

Approving a remediation in demo mode used to just mark the finding resolved.
That was bookkeeping dressed as a fix: the seeded bucket was still public, so
the claim in the audit trail was false, and the only thing stopping the next
scan from re-detecting it was a stored decision suppressing it forever — which
would suppress a genuinely recurring problem too.

So a demo remediation now actually changes the demo estate. The overlay holds
patches on top of the committed seed; the connector applies them when it lists.
The next scan then genuinely does not detect the finding, the posture score
genuinely improves, and nothing anywhere has to lie about it.

The seed file itself is never written to — it is shared state for the whole
team, and one person's demo should not edit it.
"""
from __future__ import annotations

from typing import Any

#: (provider, asset_id) -> field patch. Process-level; rehydrated at boot from
#: the database so a restart does not resurrect problems someone has fixed.
_PATCHES: dict[tuple[str, str], dict[str, Any]] = {}

#: Assets removed entirely, e.g. a stale identity that was deleted.
_REMOVED: set[tuple[str, str]] = set()

#: What each rule changes when its remediation is applied. A rule absent from
#: here has no demo effect, and approving it is refused rather than faked.
RULE_EFFECTS: dict[str, dict[str, Any]] = {
    "public_exposure": {"public_exposure": False},
    "unencrypted_at_rest": {"encrypted": True},
    "management_port_open": {"open_ports": [], "public_exposure": False},
    "mfa_missing": {"mfa_enabled": True},
    "over_privileged": {"permissions": ["s3:GetObject", "s3:ListBucket"]},
    "stale_identity": {"__removed__": True},
}


#: Where a fix reads differently in a provider's own vocabulary. Scoping down a
#: GCP identity leaves it holding a GCP role, not an S3 action.
PROVIDER_EFFECTS: dict[tuple[str, str], dict[str, Any]] = {
    ("gcp", "over_privileged"): {"permissions": ["roles/viewer"]},
}


def effect_for(rule_key: str, provider: str | None = None) -> dict[str, Any] | None:
    if provider and (provider, rule_key) in PROVIDER_EFFECTS:
        return PROVIDER_EFFECTS[(provider, rule_key)]
    return RULE_EFFECTS.get(rule_key)


def apply(provider: str, asset_id: str, patch: dict[str, Any]) -> None:
    key = (provider, asset_id)
    if patch.get("__removed__"):
        _REMOVED.add(key)
        return
    _PATCHES.setdefault(key, {}).update(patch)


def patch_for(provider: str, asset_id: str) -> dict[str, Any]:
    return _PATCHES.get((provider, asset_id), {})


def is_removed(provider: str, asset_id: str) -> bool:
    return (provider, asset_id) in _REMOVED


def all_patches() -> list[tuple[str, str, dict[str, Any]]]:
    out = [(p, a, dict(patch)) for (p, a), patch in _PATCHES.items()]
    out += [(p, a, {"__removed__": True}) for (p, a) in _REMOVED]
    return out


def reset() -> None:
    """Back to the pristine seed — used by tests and by a demo reset."""
    _PATCHES.clear()
    _REMOVED.clear()
