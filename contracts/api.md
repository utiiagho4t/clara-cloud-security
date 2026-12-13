# Contract 1 — REST response shapes

**Status:** frozen as of Sprint 0. Changing anything in this file requires a PR approved by all three members (M1, M2, M3), because it moves the ground under someone else's work.

**Why it exists:** M1 builds every screen against mock data typed from these shapes. M2 and M3 implement endpoints that return these shapes. Neither side waits for the other. When the frontend flips onto the live API in Sprint 4, a mismatch shows up as a TypeScript error, not as a demo-day surprise.

**Rules:**
- Every response is JSON. Every list response is an object with a named array — never a bare top-level array (so we can add pagination without breaking callers).
- Timestamps are ISO 8601 UTC strings with a `Z` suffix.
- Enum values are lowercase snake_case and are exhaustively listed here. Adding a value is a contract change.
- Money, counts, and scores are numbers, not strings.
- Errors use the shared error shape at the bottom.

---

## Shared enums

```
Severity   = "critical" | "high" | "medium" | "low"
Provider   = "aws" | "azure" | "gcp"
Mode       = "live" | "demo"          // is this data from a real cloud account, or seeded
Category   = "threat" | "rbac" | "policy"
Status     = "open" | "acknowledged" | "remediated"
```

## Shared objects

### `Finding`
The single most important object in CLARA. Every surface either lists these, explains one, or acts on one.

```jsonc
{
  "id": "f1",
  "provider": "aws",
  "mode": "demo",
  "resource_type": "s3_bucket",
  "resource_id": "clara-public-logs-bucket",
  "category": "threat",
  "severity": "critical",
  "title": "Publicly exposed S3 bucket",
  "description": "Human-readable explanation of what is wrong.",
  "recommendation": "Human-readable explanation of what to do about it.",
  "status": "open",
  "created_at": "2026-08-20T09:12:00Z"
}
```

`description` and `recommendation` may be phrased by the LLM layer, but the finding itself — its existence, its severity, its resource — is always produced deterministically by an agent. The LLM never invents a finding.

### `Connection`
A connected cloud account.

```jsonc
{
  "id": "conn_1",
  "provider": "aws",
  "mode": "demo",
  "display_name": "Production (us-east-1)",
  "account_ref": "1234-5678-9012",     // AWS account id, Azure subscription id or GCP project id
  "status": "connected",               // "connected" | "scanning" | "error" | "disconnected"
  "last_scan_at": "2026-08-22T06:00:00Z",
  "resource_count": 148,
  "error_message": null                // string when status === "error", otherwise null
}
```

---

## Auth

### `POST /api/auth/register` · `POST /api/auth/login`
Request: `{ "email": string, "password": string, "full_name"?: string }`

```jsonc
{
  "access_token": "eyJ…",
  "token_type": "bearer",
  "user": {
    "id": "u1",
    "email": "analyst@clara.demo",
    "full_name": "Demo Analyst",
    "role": "security_analyst",        // "security_analyst" | "admin" | "viewer"
    "has_connections": false           // drives the first-run branch in the UI
  }
}
```

`has_connections` is what the frontend uses to decide whether to send a user to Connect-cloud or straight to the Command Center. It is a server-side fact, not a client guess.

### `GET /api/auth/me`
Returns the `user` object above.

---

## Onboarding — connections and scanning

### `GET /api/connections`
```jsonc
{ "connections": [ Connection, … ] }
```

### `POST /api/connections`
Request: `{ "provider": Provider, "mode": Mode, "display_name": string, "credentials"?: object }`

`credentials` is omitted entirely when `mode` is `"demo"`. When `mode` is `"live"`, its contents are provider-specific and are never echoed back in any response.

Returns the created `Connection` with `status: "scanning"`.

### `DELETE /api/connections/{id}`
Returns `{ "deleted": true, "id": "conn_1" }`.

### `POST /api/scans`
Request: `{ "connection_ids"?: string[] }` — omit to scan everything connected.

```jsonc
{
  "scan_id": "scan_9",
  "status": "running",                 // "running" | "complete" | "error"
  "started_at": "2026-08-22T06:00:00Z"
}
```

### `GET /api/scans/{scan_id}`
Polled by the Scanning screen roughly every 1.5s.

```jsonc
{
  "scan_id": "scan_9",
  "status": "running",
  "started_at": "2026-08-22T06:00:00Z",
  "completed_at": null,                // ISO string once status === "complete"
  "progress": 0.45,                    // 0..1
  "current_step": "Analysing IAM policies",
  "steps": [
    { "key": "inventory", "label": "Inventorying resources", "status": "complete" },
    { "key": "policy",    "label": "Analysing IAM policies",  "status": "running"  },
    { "key": "rbac",      "label": "Mapping identities",      "status": "pending"  },
    { "key": "threat",    "label": "Scanning for exposure",   "status": "pending"  },
    { "key": "score",     "label": "Scoring compliance",      "status": "pending"  }
  ],
  "findings_count": 6                  // running total, so the UI can count up live
}
```

Step `status` is `"pending" | "running" | "complete" | "error"`. The step list is fixed by M2 and is the same for every scan, so the UI can render all five rows immediately.

---

## Command Center

### `GET /api/dashboard/summary`
Everything the home surface needs in one request. The Command Center must never need a second round trip to render.

```jsonc
{
  "posture_score": 68,                 // 0..100
  "posture_delta": -4,                 // change vs previous scan; negative is worse
  "open_findings": 12,
  "severity_counts": { "critical": 3, "high": 4, "medium": 3, "low": 2 },
  "provider_counts": { "aws": 8, "azure": 4 },
  "resources_monitored": 148,
  "last_scan_at": "2026-08-22T06:00:00Z",
  "top_findings": [ Finding, … ],      // max 5, ordered by severity then recency
  "trend": [                           // oldest first, max 14 points
    { "date": "2026-08-09", "score": 61, "open_findings": 18 }
  ]
}
```

### `POST /api/dashboard/rescan`
Returns the same shape as `POST /api/scans`.

---

## Investigate

### `GET /api/findings`
Query params: `severity`, `provider`, `category`, `status`, `q` (free text), `limit`, `offset`. All optional.

```jsonc
{ "findings": [ Finding, … ], "total": 12 }
```

### `GET /api/findings/{id}`
The finding plus the context needed to understand it — this is what makes Investigate more than a detail modal.

```jsonc
{
  "finding": Finding,
  "evidence": [
    { "label": "Bucket ACL", "value": "public-read", "raw": "{…}" }
  ],
  "blast_radius": {
    "affected_resources": 3,
    "affected_identities": 2,
    "notes": "Two service accounts can read this bucket."
  },
  "related_finding_ids": ["f7"],
  "remediation_available": true
}
```

### `GET /api/policies/mappings`
The curated AWS ↔ Azure ↔ GCP permission table. `gcp_action` was added additively for GCP support.

```jsonc
{
  "mappings": [
    { "aws_action": "s3:GetObject", "azure_action": "Microsoft.Storage/…/read",
      "gcp_action": "storage.objects.get",
      "category": "storage_read", "risk_level": Severity }
  ]
}
```

### `GET /api/rbac/entities`
```jsonc
{
  "entities": [
    { "id": "e1", "entity_name": "svc-deploy-bot", "entity_type": "service_account",
      "provider": "aws", "mode": "demo", "permissions": ["iam:*"],
      "unused_days": 47, "mfa_enabled": false, "over_privileged": true }
  ]
}
```

---

## Act

### `GET /api/remediation/actions`
```jsonc
{
  "actions": [
    { "id": "a1", "finding_id": "f1", "title": "Block public access on clara-public-logs-bucket",
      "provider": "aws", "mode": "demo", "risk": Severity,
      "status": "pending",              // "pending" | "approved" | "executed" | "rejected" | "failed"
      "plan": ["Set BlockPublicAcls=true", "Set IgnorePublicAcls=true"],
      "reversible": true,
      "created_at": "2026-08-22T06:01:00Z" }
  ]
}
```

### `POST /api/remediation/actions/{id}/approve`
Request: `{ "dry_run": boolean }` — `true` simulates, `false` executes.

```jsonc
{
  "action_id": "a1",
  "status": "executed",
  "dry_run": false,
  "result": "Public access blocked on clara-public-logs-bucket.",
  "audit_id": "log_44"
}
```

A human approval is always required. There is no endpoint that executes a remediation without one.

### `POST /api/remediation/actions/{id}/reject`
Returns the action with `status: "rejected"`.

---

## Prove

### `GET /api/compliance/results`
```jsonc
{
  "overall_score": 68,
  "frameworks": [
    { "key": "cis_aws", "name": "CIS AWS Foundations", "score": 71,
      "passed": 32, "failed": 13, "checks": [ { "id": "1.4", "name": "…", "passed": false, "severity": Severity } ] }
  ]
}
```

### `GET /api/audit`
```jsonc
{
  "entries": [
    { "id": "log_44", "actor": "analyst@clara.demo", "action": "remediation.execute",
      "target": "clara-public-logs-bucket", "outcome": "success",
      "detail": "Public access blocked.", "created_at": "2026-08-22T06:01:12Z" }
  ],
  "total": 44
}
```

### `GET /api/reports/summary`
```jsonc
{
  "generated_at": "2026-08-22T06:05:00Z",
  "period": { "from": "2026-08-01", "to": "2026-08-22" },
  "findings_opened": 24, "findings_remediated": 12,
  "posture_start": 55, "posture_end": 68,
  "by_provider": { "aws": { "opened": 16, "remediated": 9 }, "azure": { "opened": 8, "remediated": 3 } }
}
```

---

## Ask CLARA

### `POST /api/chat`
Request: `{ "message": string, "conversation_id"?: string }`

```jsonc
{
  "conversation_id": "c1",
  "reply": "You have three critical findings. The most urgent is…",
  "agent": "threat_agent",             // which agent the orchestrator routed to
  "cited_finding_ids": ["f1", "f2"],   // lets the UI render clickable finding chips
  "created_at": "2026-08-22T06:10:00Z"
}
```

`cited_finding_ids` is what turns chat from a novelty into part of the flow — every claim CLARA makes links back to a real finding the analyst can open.

### `GET /api/chat/history?conversation_id=c1`
```jsonc
{ "messages": [ { "role": "user" | "assistant", "content": "…", "created_at": "…" } ] }
```

---

## Settings

### `GET /api/settings`
```jsonc
{
  "organization": { "name": "Clara Demo Org", "id": "org_1" },
  "users": [ { "id": "u1", "email": "…", "full_name": "…", "role": "security_analyst" } ],
  "llm_enabled": true
}
```

---

## Errors

Every non-2xx response uses this shape. The UI renders `message` directly, so it must be written for a human, not a log file.

```jsonc
{
  "error": {
    "code": "connection_failed",
    "message": "We couldn't reach that AWS account. Check the role ARN and try again.",
    "field": "credentials.role_arn"    // present only for validation errors
  }
}
```

Status codes: `400` validation, `401` unauthenticated, `403` unauthorized, `404` not found, `409` conflict, `422` semantic validation, `500` server error.
