# Contract 2 — the Connector protocol

**Status:** drafted by M2 in Sprint 0. Needs M3's approval before it is frozen. Once frozen, changing it requires a PR approved by all three members.

**Why it exists:** the agents (M2) must never import `boto3`, an Azure SDK, or anything else that knows what a cloud is. They consume normalized objects and nothing else. That means a demo connector with seeded data and a live connector hitting a real account are interchangeable from the brain's point of view — M2 can build and test the entire analysis layer before a single real credential exists, and M3 can swap the implementation underneath without touching an agent.

**The rule:** anything provider-specific stops at the connector. If an agent needs to know the difference between an S3 bucket and an Azure storage account, that difference belongs in `resource_type` and the normalized fields — not in a branch inside the agent.

---

## The interface

```python
class Connector(Protocol):
    provider: Literal["aws", "azure", "gcp"]
    mode: Literal["live", "demo"]
    account_ref: str

    def list_resources(self) -> list[NormalizedResource]: ...
    def list_identities(self) -> list[NormalizedIdentity]: ...
```

Implementations live in `backend/app/connectors/`. One instance represents one connected account, so a workspace with two AWS accounts holds two `AwsConnector` instances — the brain never assumes one connector per provider.

Both methods must be safe to call repeatedly and must not mutate anything in the account. A connector is read-only; remediation goes through a separate path M3 owns.

### Failure behaviour

A connector that cannot reach its account raises `ConnectorError`. It must **not** silently return demo data in place of live data — a live connection that quietly degrades to seeded findings is worse than an error, because the analyst would act on fiction believing it was real. The orchestrator catches `ConnectorError`, marks that connection's scan step as `error`, and continues with the other connections.

---

## `NormalizedResource`

Any non-identity thing that can be misconfigured.

| Field | Type | Meaning |
|---|---|---|
| `provider` | `"aws" \| "azure" \| "gcp"` | Which cloud this came from |
| `mode` | `"live" \| "demo"` | Whether this describes a real resource. Carried onto every finding derived from it. |
| `resource_type` | `str` | Normalized type: `s3_bucket`, `storage_account`, `security_group`, `nsg`, `rds_instance`, `sql_database`, `ebs_volume`, `key_vault`. New types are a contract change. |
| `resource_id` | `str` | Human-recognisable identifier — a bucket name, not an ARN hash |
| `public_exposure` | `bool` | Reachable from the public internet |
| `encrypted` | `bool \| None` | Encrypted at rest. `None` means the concept does not apply to this type. |
| `open_ports` | `list[int]` | Inbound ports open to `0.0.0.0/0`. Empty when not applicable. |
| `tags` | `dict[str, str]` | Provider tags, passed through untouched |
| `raw` | `dict` | The provider's own response, for evidence display. Agents must not branch on it. |

`encrypted` is deliberately three-valued. `False` means "we checked and it isn't"; `None` means "this resource type has no such property". An agent must not report an unencrypted-at-rest finding on `None`.

## `NormalizedIdentity`

Anything that can hold permissions.

| Field | Type | Meaning |
|---|---|---|
| `provider` | `"aws" \| "azure" \| "gcp"` | |
| `mode` | `"live" \| "demo"` | |
| `entity_type` | `"user" \| "role" \| "group" \| "service_principal" \| "service_account"` | |
| `entity_name` | `str` | Human-recognisable name |
| `permissions` | `list[str]` | Granted actions in the provider's own vocabulary (`s3:GetObject`, `Owner`, `roles/storage.admin`). The Policy agent normalizes across clouds — the connector does not. |
| `last_used_days_ago` | `float \| None` | `None` when the provider cannot tell us |
| `mfa_enabled` | `bool \| None` | `None` for identity types where MFA is not a concept, such as roles and service principals |
| `raw` | `dict` | Provider response, for evidence |

`last_used_days_ago` and `mfa_enabled` are nullable for the same reason as `encrypted`: an agent must be able to distinguish "no MFA" from "MFA is meaningless here", and a stale-identity finding must not fire on missing data.

---

## What M3 owns

- `DemoConnector` — seeded resources and identities for all three providers, committed to `seed/` so all three of us see identical numbers.
- `AwsConnector` — live, read-only, via a cross-account role.
- `AzureConnector`: live and read-only, as the deployment's own service principal. It scans storage accounts and NSGs; it doesn't list identities.
- `GcpConnector`: live and read-only, using the deployment's application-default credentials. It scans Cloud Storage buckets, VPC firewall rules, Cloud SQL instances and the project IAM policy. GCP doesn't report MFA or last use, so both are `None`.

M2 currently ships a reference `DemoConnector` so the brain can be run and tested. **M3 should replace it**, keeping this interface; nothing in `app/agents/` or `app/orchestrator.py` should need to change when that happens.

## What M2 guarantees in return

- No agent imports a cloud SDK.
- No agent reads `raw` for decisions.
- Every finding carries the `provider` and `mode` of the resource it came from, so a live finding is never labelled demo or the reverse.
