"""Report agent — the Prove surface's summary.

Answers "what changed while I was looking after this", which is a different
question from "what is wrong right now" and needs history rather than a
snapshot.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.agents.base import Finding

name = "report_agent"


@dataclass(frozen=True)
class ScanRecord:
    """One completed scan, kept so deltas and reports have something to compare to."""

    scan_id: str
    completed_at: str
    posture_score: int
    open_count: int
    opened_ids: frozenset[str]


def summarize(
    findings: list[Finding],
    history: list[ScanRecord],
    *,
    generated_at: str,
    connected_providers: set[str] = frozenset(),
) -> dict:
    """The `/api/reports/summary` shape in contracts/api.md."""
    open_findings = [f for f in findings if f.status != "remediated"]
    remediated = [f for f in findings if f.status == "remediated"]

    first = history[0] if history else None
    last = history[-1] if history else None

    # Every currently connected provider gets a row — a clean cloud with zero
    # findings should read as "monitored and clean", not be missing entirely.
    by_provider: dict[str, dict[str, int]] = {p: {"opened": 0, "remediated": 0} for p in connected_providers}
    for f in findings:
        bucket = by_provider.setdefault(f.provider, {"opened": 0, "remediated": 0})
        bucket["remediated" if f.status == "remediated" else "opened"] += 1

    return {
        "generated_at": generated_at,
        "period": {
            "from": first.completed_at[:10] if first else generated_at[:10],
            "to": generated_at[:10],
        },
        "scans_run": len(history),
        "findings_opened": len(open_findings),
        "findings_remediated": len(remediated),
        "posture_start": first.posture_score if first else (last.posture_score if last else 100),
        "posture_end": last.posture_score if last else 100,
        "by_provider": by_provider,
    }
