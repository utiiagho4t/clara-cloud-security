"""The orchestrator — CLARA's brain.

Two jobs.

**Run a scan.** Capture a snapshot from every connector, run the detectors over
it, carry forward the status of findings the analyst has already triaged, and
score the result. The five steps it reports are exactly the five the scanning
UI renders, per contract 1.

**Answer a question.** Route a natural-language question to the agent that owns
it and answer from findings that actually exist, citing them by id. Every number
in a reply is computed here, not generated. The LLM layer may rephrase a reply
afterwards; it is never allowed to change the numbers or the citations, which is
why routing and phrasing are separate steps rather than one prompt.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.agents import (
    compliance_agent,
    policy_agent,
    rbac_agent,
    remediation_agent,
    report_agent,
    threat_agent,
)
from app.agents.base import AccountSnapshot, Finding, ScanContext, sort_findings
from app.agents.report_agent import ScanRecord
from app.connectors.base import Connector
from app.phrasing import rephrase
from app.scoring import posture_delta, posture_score, provider_counts, severity_counts

#: Fixed and shared with the frontend — the scanning screen renders all five
#: rows immediately and only updates their status.
SCAN_STEPS: tuple[tuple[str, str], ...] = (
    ("inventory", "Inventorying resources"),
    ("policy", "Analysing IAM policies"),
    ("rbac", "Mapping identities and privilege"),
    ("threat", "Scanning for public exposure"),
    ("score", "Scoring against CIS benchmarks"),
)

DETECTORS = (policy_agent, rbac_agent, threat_agent)


@dataclass
class ScanResult:
    scan_id: str
    status: str
    started_at: str
    completed_at: str | None
    steps: list[dict]
    findings: list[Finding]
    accounts: list[AccountSnapshot]
    posture_score: int
    posture_delta: int
    errors: list[str] = field(default_factory=list)

    @property
    def findings_count(self) -> int:
        return len([f for f in self.findings if f.status != "remediated"])


def _asset_count(accounts: list[AccountSnapshot]) -> int:
    """Everything the estate contains that a finding can attach to."""
    return sum(len(a.resources) + len(a.identities) for a in accounts)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class Orchestrator:
    """Holds the state a scan needs to be comparable to the one before it."""

    def __init__(self) -> None:
        self._findings: dict[str, Finding] = {}
        self._history: list[ScanRecord] = []
        self._accounts: list[AccountSnapshot] = []
        self._scan_seq = 0

    # ---------------------------------------------------------------- scanning

    def run_scan(self, connectors: list[Connector], only_provider: str | None = None) -> ScanResult:
        """`only_provider` re-reads just that cloud and reuses the last good snapshot of the
        others: a fix in one cloud can't change another, and each live read costs seconds."""
        started_at = _now()
        self._scan_seq += 1
        scan_id = f"scan_{self._scan_seq}"

        cached = {(a.provider, a.account_ref): a for a in self._accounts if not a.error}

        def snapshot(c: Connector) -> AccountSnapshot:
            key = (c.provider, c.account_ref)
            if only_provider and c.provider != only_provider and key in cached:
                return cached[key]
            return AccountSnapshot.capture(c)

        # Clouds are read in parallel: a scan takes as long as the slowest one, not the sum.
        with ThreadPoolExecutor() as pool:
            accounts = list(pool.map(snapshot, connectors))
        self._accounts = accounts
        errors = [f"{a.provider} {a.account_ref}: {a.error}" for a in accounts if a.error]
        ctx = ScanContext(accounts=accounts)

        detected: list[Finding] = []
        for detector in DETECTORS:
            detected.extend(detector.detect(ctx))

        findings = self._reconcile(detected)

        score = posture_score(findings, _asset_count(accounts))
        previous = self._history[-1].posture_score if self._history else None
        completed_at = _now()

        self._history.append(
            ScanRecord(
                scan_id=scan_id,
                completed_at=completed_at,
                posture_score=score,
                open_count=len([f for f in findings if f.status != "remediated"]),
                opened_ids=frozenset(f.id for f in findings),
            )
        )

        return ScanResult(
            scan_id=scan_id,
            status="complete",
            started_at=started_at,
            completed_at=completed_at,
            steps=[{"key": k, "label": label, "status": "complete"} for k, label in SCAN_STEPS],
            findings=findings,
            accounts=accounts,
            posture_score=score,
            posture_delta=posture_delta(score, previous),
            errors=errors,
        )

    def _reconcile(self, detected: list[Finding]) -> list[Finding]:
        """Carry triage decisions across scans.

        Because a finding's id is derived from the account, resource and rule
        rather than a row number, the same problem keeps the same id every scan.
        That lets an analyst's "acknowledged" survive a re-scan — without it,
        every scan would silently reopen everything they had already triaged.
        """
        reconciled: list[Finding] = []
        seen: set[str] = set()

        for f in detected:
            seen.add(f.id)
            previous = self._findings.get(f.id)
            if previous is not None:
                status = "acknowledged" if previous.status == "acknowledged" else f.status
                f = Finding(**{**f.__dict__, "status": status, "created_at": previous.created_at})
            reconciled.append(f)

        # A finding that stopped being detected is a problem that went away.
        for fid, old in self._findings.items():
            if fid not in seen and old.status != "remediated":
                reconciled.append(Finding(**{**old.__dict__, "status": "remediated"}))

        self._findings = {f.id: f for f in reconciled}
        return sort_findings(reconciled)

    # ------------------------------------------------------------------ state

    @property
    def findings(self) -> list[Finding]:
        return sort_findings(list(self._findings.values()))

    def open_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.status != "remediated"]

    def set_status(self, finding_id: str, status: str) -> Finding | None:
        existing = self._findings.get(finding_id)
        if existing is None:
            return None
        updated = Finding(**{**existing.__dict__, "status": status})
        self._findings[finding_id] = updated
        return updated

    @property
    def history(self) -> list[ScanRecord]:
        """Completed scans, oldest first. Read-only to callers."""
        return list(self._history)

    # ------------------------------------------------------------- aggregates

    def dashboard_summary(self) -> dict:
        """The `/api/dashboard/summary` shape — one request, whole home screen."""
        findings = self.findings
        open_findings = self.open_findings()
        score = posture_score(findings, _asset_count(self._accounts))
        previous = self._history[-2].posture_score if len(self._history) > 1 else None

        return {
            "posture_score": score,
            "posture_delta": posture_delta(score, previous),
            "open_findings": len(open_findings),
            "severity_counts": severity_counts(findings),
            "provider_counts": provider_counts(findings),
            "resources_monitored": sum(len(a.resources) for a in self._accounts),
            "last_scan_at": self._history[-1].completed_at if self._history else None,
            "top_findings": [f.to_contract() for f in open_findings[:5]],
            "trend": [
                {"date": r.completed_at[:10], "score": r.posture_score, "open_findings": r.open_count}
                for r in self._history[-14:]
            ],
        }

    def compliance(self) -> dict:
        return compliance_agent.evaluate(self.findings, ScanContext(accounts=self._accounts))

    def remediation_actions(self) -> list[dict]:
        return remediation_agent.propose(self.open_findings())

    def rbac_entities(self) -> list[dict]:
        return rbac_agent.entity_records(ScanContext(accounts=self._accounts))

    def report(self) -> dict:
        connected_providers = {a.provider for a in self._accounts}
        return report_agent.summarize(
            self.findings, self._history, generated_at=_now(), connected_providers=connected_providers
        )

    def chat_context(self) -> dict:
        """Everything the conversational chat model is grounded in.

        Same aggregates the dashboard shows — plus a fuller finding list than
        `dashboard_summary`'s top 5, since a free-form conversation gets asked
        about more than the headline items. Kept to plain dicts and a bounded
        size so the whole thing can go straight into a model's context window.
        """
        summary = self.dashboard_summary()
        compliance = self.compliance()
        actions = self.remediation_actions()
        return {
            "posture_score": summary["posture_score"],
            "posture_delta": summary["posture_delta"],
            "open_findings_count": summary["open_findings"],
            "severity_counts": summary["severity_counts"],
            "provider_counts": summary["provider_counts"],
            "resources_monitored": summary["resources_monitored"],
            "last_scan_at": summary["last_scan_at"],
            "findings": [f.to_contract() for f in self.open_findings()][:80],
            "compliance": {
                "frameworks": [
                    {"name": fw["name"], "score": fw["score"], "passed": fw["passed"], "failed": fw["failed"]}
                    for fw in compliance["frameworks"]
                ],
                "coverage_note": compliance["coverage_note"],
            },
            "remediation_actions": [
                {
                    "finding_id": a["finding_id"],
                    "title": a["title"],
                    "reversible": a["reversible"],
                    "mode": a["mode"],
                }
                for a in actions[:20]
            ],
        }

    # ------------------------------------------------------------------ chat

    #: Question patterns in priority order — first match wins, so the more
    #: specific intents are listed before the broader ones.
    ROUTES: tuple[tuple[str, str], ...] = (
        ("compliance_agent", r"complian|cis\b|iso\b|benchmark|posture|score"),
        ("remediation_agent", r"\bfix\b|remediat|resolve|what should i do"),
        ("policy_agent", r"polic|permission|action|grant|cross[- ]cloud|equivalent|mapping"),
        ("rbac_agent", r"identit|privileg|rbac|mfa|\brole\b|who can|stale|unused"),
        ("threat_agent", r"expos|public|internet|open port|encrypt|bucket|storage|misconfig"),
        ("report_agent", r"report|summar|this week|since last"),
    )

    #: A greeting or a bare "why"/"thanks" isn't a question about the estate —
    #: answering it with the same posture dump as a real query reads as CLARA
    #: not having heard the question at all.
    _SMALLTALK = re.compile(
        r"^\s*(hi|hey|hello|yo|sup|thanks|thank you|ok|okay|cool|why|why not|reason|explain)\b[\s?!.]*$"
    )

    #: A sentence that refers back to what was just said rather than asking a
    #: new question — "explain more about it", "tell me more", "what's the
    #: reason". Only consulted once a real category has already failed to
    #: match, so a genuine question that happens to contain "why" (e.g. "why
    #: are my buckets public?") is unaffected — that one matches threat_agent
    #: first and never reaches here.
    _FOLLOWUP = re.compile(
        r"\b(reason|explain|elaborat|clarify|why\b|more (about|on|info|detail)|tell me more|"
        r"what about it|go on|and\?|that one|those|it\b|them\b)"
    )

    def answer(self, question: str, last_cited: list[str] | None = None) -> dict:
        """The `POST /api/chat` shape. Deterministic: numbers come from findings.

        `last_cited` is the finding ids the *previous* assistant turn in this
        conversation cited, if any — the only piece of conversation state
        CLARA keeps. It exists for exactly one purpose: resolving "it"/"that
        one" in a follow-up back to a real finding already on screen, not for
        letting a model reason freely over chat history.
        """
        q = question.strip().lower()
        agent = self._route(question)
        is_followup = agent == "orchestrator" and self._FOLLOWUP.search(q)

        if is_followup and last_cited:
            reply, cited = self._answer_followup(last_cited)
        elif self._SMALLTALK.match(q) or is_followup:
            reply, cited = self._answer_smalltalk()
        else:
            handler = {
                "threat_agent": self._answer_threat,
                "rbac_agent": self._answer_rbac,
                "policy_agent": self._answer_policy,
                "compliance_agent": self._answer_compliance,
                "remediation_agent": self._answer_remediation,
                "report_agent": self._answer_report,
            }.get(agent, self._answer_overview)
            reply, cited = handler()

        # The phrasing layer may rewrite the wording and nothing else. It runs
        # after the answer is settled, on the finished text, and it cannot see
        # or change the citations — which is why a model can improve how CLARA
        # reads without being able to change what CLARA claims.
        return {
            "reply": rephrase(reply),
            "agent": agent,
            "cited_finding_ids": [f.id for f in cited],
            "created_at": _now(),
        }

    def _route(self, question: str) -> str:
        q = question.lower()
        for agent, pattern in self.ROUTES:
            if re.search(pattern, q):
                return agent
        return "orchestrator"

    def _by_category(self, category: str) -> list[Finding]:
        return [f for f in self.open_findings() if f.category == category]

    def _answer_followup(self, last_cited: list[str]) -> tuple[str, list[Finding]]:
        """Resolve "it"/"that one"/"tell me more" against what was just cited.

        This is not the model reasoning over history — `last_cited` is a list
        of finding ids the previous turn already put on screen, and everything
        below is read straight off those Finding objects. A model never sees
        the conversation and never decides what "it" refers to.
        """
        by_id = {f.id: f for f in self.findings}
        found = [by_id[fid] for fid in last_cited if fid in by_id]
        if not found:
            # The findings cited last time are gone (re-scanned, remediated) —
            # there's nothing left for "it" to point at.
            return self._answer_smalltalk()

        lead = found[0]
        parts = [f'"{lead.title}" on {lead.resource_id}: {lead.description}']
        if lead.evidence:
            parts.append(
                "Evidence — " + "; ".join(f"{e.label}: {e.value}" for e in lead.evidence) + "."
            )
        parts.append(lead.recommendation)
        if len(found) > 1:
            others = ", ".join(f'"{f.title}" on {f.resource_id}' for f in found[1:])
            parts.append(f"The others I mentioned: {others}.")
        return (" ".join(parts), found)

    def _answer_smalltalk(self) -> tuple[str, list[Finding]]:
        return (
            "I answer questions about your connected accounts — posture, exposure, "
            "identities, policy, compliance, and remediation. Try \"what's exposed to "
            "the internet?\" or \"which identities are over-privileged?\". I don't keep "
            "track of earlier messages, so ask each question in full rather than as a "
            "follow-up.",
            [],
        )

    def _answer_overview(self) -> tuple[str, list[Finding]]:
        open_findings = self.open_findings()
        if not open_findings:
            return ("Nothing is open right now — the last scan found no issues CLARA can detect.", [])
        critical = [f for f in open_findings if f.severity == "critical"]
        # Point at a concrete asset rather than an abstract capability: "fix this
        # bucket" is actionable in a way "narrow this grant" is not.
        concrete = [f for f in (critical or open_findings) if f.category != "policy"]
        top = (concrete or critical or open_findings)[0]
        return (
            f"You have {len(open_findings)} open findings, {len(critical)} of them critical. "
            f'The one I would start with is "{top.title}" on {top.resource_id}.',
            critical[:3] or open_findings[:3],
        )

    def _answer_threat(self) -> tuple[str, list[Finding]]:
        hits = self._by_category("threat")
        if not hits:
            return ("Nothing is exposed or unencrypted in the accounts I can see.", [])
        public = [f for f in hits if f.rule_key == "public_exposure"]
        ports = [f for f in hits if f.rule_key == "management_port_open"]
        parts = [f"{len(hits)} misconfigurations are open."]
        if public:
            parts.append(
                f"{len(public)} resources are reachable from the public internet, "
                f"including {public[0].resource_id}."
            )
        if ports:
            parts.append(f"{len(ports)} have a management port open to the whole internet.")
        return (" ".join(parts), hits[:3])

    def _answer_rbac(self) -> tuple[str, list[Finding]]:
        hits = self._by_category("rbac")
        if not hits:
            return ("Every identity I can see is scoped reasonably and has MFA where it applies.", [])
        over = [f for f in hits if f.rule_key == "over_privileged"]
        stale = [f for f in hits if f.rule_key == "stale_identity"]
        no_mfa = [f for f in hits if f.rule_key == "mfa_missing"]
        parts = [f"{len(hits)} identity issues are open."]
        if over:
            parts.append(
                f"{len(over)} identities hold near-unlimited permissions; {over[0].resource_id} is "
                "the one to look at first."
            )
        if no_mfa:
            parts.append(f"{len(no_mfa)} human accounts can sign in without a second factor.")
        if stale:
            parts.append(
                f"{len(stale)} have not been used in over 90 days and can probably just be removed."
            )
        return (" ".join(parts), hits[:3])

    def _answer_policy(self) -> tuple[str, list[Finding]]:
        hits = self._by_category("policy")
        if not hits:
            return ("No high-risk actions from the mapping table are granted anywhere.", [])
        worst = hits[0]
        return (
            f"{len(hits)} high-risk capabilities are granted across your accounts; the broadest is "
            f"{worst.resource_id}. I compare AWS, Azure and GCP through a curated table of "
            f"{len(policy_agent.MAPPINGS)} equivalent actions, so these are the same authority you "
            "would audit in any of the three clouds. It does not try to generalise all of IAM.",
            hits[:3],
        )

    def _answer_compliance(self) -> tuple[str, list[Finding]]:
        result = self.compliance()
        score = posture_score(self.findings, _asset_count(self._accounts))
        parts = [f"Your posture score is {score} out of 100."]
        if result["frameworks"]:
            worst = min(result["frameworks"], key=lambda f: f["score"])
            total = worst["passed"] + worst["failed"]
            parts.append(
                f"{worst['name']} is the weakest at {worst['score']}%, with {worst['failed']} of "
                f"{total} testable controls failing."
            )
        parts.append(result["coverage_note"])
        return (" ".join(parts), self.open_findings()[:3])

    def _answer_remediation(self) -> tuple[str, list[Finding]]:
        actions = self.remediation_actions()
        if not actions:
            return ("There is nothing to fix — no open finding has a remediation plan attached.", [])
        reversible = [a for a in actions if a["reversible"]]
        first = actions[0]
        return (
            f"I can propose {len(actions)} remediations, {len(reversible)} of them reversible. The "
            f'first is "{first["title"]}", which takes {len(first["plan"])} steps. Nothing runs '
            "until you approve it, and you can simulate any of them first.",
            [f for f in self.open_findings() if f.id == first["finding_id"]],
        )

    def _answer_report(self) -> tuple[str, list[Finding]]:
        rep = self.report()
        return (
            f"Across {rep['scans_run']} scans your posture went from {rep['posture_start']} to "
            f"{rep['posture_end']}. {rep['findings_opened']} findings are open and "
            f"{rep['findings_remediated']} have been resolved.",
            self.open_findings()[:2],
        )

    # ---------------------------------------------------------------- detail

    def finding_detail(self, finding_id: str) -> dict | None:
        """The `/api/findings/{id}` shape — the finding plus why it matters."""
        finding = self._findings.get(finding_id)
        if finding is None:
            return None

        account = next(
            (a for a in self._accounts if a.provider == finding.provider), None
        )
        related = [
            f.id
            for f in self.open_findings()
            if f.id != finding.id and f.resource_id == finding.resource_id
        ]

        return {
            "finding": finding.to_contract(),
            "evidence": [{"label": e.label, "value": e.value} for e in finding.evidence],
            "blast_radius": self._blast_radius(finding, account),
            "related_finding_ids": related,
            "remediation_available": any(
                a["finding_id"] == finding.id for a in self.remediation_actions()
            ),
        }

    def _blast_radius(self, finding: Finding, account: AccountSnapshot | None) -> dict:
        """How far this one problem reaches.

        Deliberately conservative: it reports what can be established from the
        snapshot, not a simulated attack path. An identity holding a wildcard
        grant can reach everything in its account, which is a fact; guessing at
        lateral movement beyond that would be speculation dressed as analysis.
        """
        if account is None:
            return {"affected_resources": 0, "affected_identities": 0, "notes": "Account snapshot unavailable."}

        if finding.category == "rbac" and finding.rule_key == "over_privileged":
            return {
                "affected_resources": len(account.resources),
                "affected_identities": 1,
                "notes": (
                    f"{finding.resource_id} holds a wildcard grant, so every one of the "
                    f"{len(account.resources)} resources in this account is within its reach."
                ),
            }

        holders = [
            i.entity_name
            for i in account.identities
            if any(p.endswith(":*") or p in {"*:*", "*", "Owner", "roles/owner", "roles/editor"} for p in i.permissions)
        ]
        return {
            "affected_resources": 1,
            "affected_identities": len(holders),
            "notes": (
                f"{len(holders)} identities in this account hold broad enough permissions to reach "
                f"{finding.resource_id}."
                if holders
                else "No identity in this account holds a broad enough grant to reach it."
            ),
        }


#: The routers share one instance for the lifetime of the process.
orchestrator = Orchestrator()
