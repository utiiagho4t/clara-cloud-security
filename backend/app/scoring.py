"""Posture scoring.

One number the analyst watches move, so it has to be deterministic and it has
to actually move. A flat "deduct N points per finding" model fails both tests
in practice: any real estate accumulates enough findings to floor the score at
zero, and once it is floored, fixing something changes nothing and the number
stops meaning anything.

So the score measures **how much of what you own is healthy**, not how many
findings exist. Each asset — a resource or an identity — is scored by its worst
open finding, and the posture score is the average health across the estate.
That gives a number that is bounded, comparable between environments of
different sizes, and that visibly improves when you fix one thing.

Policy findings are deliberately excluded from this calculation. They are a
cross-cloud view of grants the RBAC agent already flags on the identity itself;
counting both would penalise the same underlying problem twice.
"""
from __future__ import annotations

from app.agents.base import Finding

#: How much of an asset's health one finding of each severity consumes.
SEVERITY_IMPACT: dict[str, float] = {"critical": 1.0, "high": 0.7, "medium": 0.4, "low": 0.2}

#: Categories that describe a concrete asset. See the note above on `policy`.
ASSET_CATEGORIES = frozenset({"threat", "rbac"})


def posture_score(findings: list[Finding], asset_count: int) -> int:
    """0–100. 100 means every asset is clean; 0 means every asset is critical."""
    if asset_count <= 0:
        return 100

    worst: dict[tuple[str, str], float] = {}
    for f in findings:
        if f.status == "remediated" or f.category not in ASSET_CATEGORIES:
            continue
        key = (f.provider, f.resource_id)
        impact = SEVERITY_IMPACT.get(f.severity, 0.0)
        worst[key] = max(worst.get(key, 0.0), impact)

    damaged = sum(worst.values())
    # An estate can't be more than fully damaged, even if findings outnumber assets.
    health = max(0.0, asset_count - damaged)
    return round(100 * health / asset_count)


def posture_delta(current: int, previous: int | None) -> int:
    """Change since the previous scan. Zero when there is nothing to compare to."""
    if previous is None:
        return 0
    return current - previous


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        if f.status != "remediated":
            counts[f.severity] += 1
    return counts


def provider_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        if f.status != "remediated":
            counts[f.provider] = counts.get(f.provider, 0) + 1
    return counts
