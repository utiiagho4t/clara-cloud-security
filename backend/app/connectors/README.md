# Connectors — a note from M2 to M3

`base.py` is contract 2: the `Connector` protocol plus the normalized objects
agents consume. `demo.py` is a **reference implementation** so the brain could
be built and tested before real credentials existed. It is yours to replace.

Three things to know before you do:

**The nullable fields are load-bearing.** `encrypted`, `mfa_enabled`, and
`last_used_days_ago` are three-valued. `False` means "we checked and it isn't";
`None` means "this concept does not apply here, or the provider won't tell us".
The agents branch on that difference — an encryption rule must not fire on a
security group, and a stale-identity rule must not fire on an identity whose
last use is unknown. Returning `False` where you mean `None` produces confident
false findings, and the compliance scoring will also count those assets as
in-scope failures. There are tests covering this in `tests/test_brain.py`.

**Never fall back to demo data on a live connection.** The old
`aws_connector.py` did exactly that, and it is the reason this rule is written
down: an analyst acting on seeded findings while believing they are real is a
worse outcome than a visible error. Raise `ConnectorError` instead — the
orchestrator marks that account's scan step as failed and carries on with the
rest, and there is a test for that too.

**One instance is one account.** `demo_workspace()` returns two connectors, not
one connector that knows about two clouds. Finding ids are derived partly from
`account_ref`, so a workspace with two AWS accounts holding a same-named bucket
still produces two distinct findings.

## Still to port

`aws_connector.py` and `azure_connector.py` predate contract 2 — they are
module-level `scan_*()` functions returning the old `schema.py` dataclasses, and
nothing imports them any more. The live boto3 read logic inside
`aws_connector.py` is worth keeping; it needs wrapping in a class that satisfies
the protocol, and its silent demo fallback removed. `schema.py` is fully
superseded by `base.py` and can go once those two are ported.
