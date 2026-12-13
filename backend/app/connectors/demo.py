"""Demo connector — seeded resources and identities, read from `seed/`.

The seed lives in a committed JSON file rather than in this module so all three
of us see identical numbers. When M1 says "posture is 41" and M2 says "26
findings", those are facts about a file in the repo, not about whose laptop ran
the scan.

The seeded estate is deliberately unflattering: it contains at least one
instance of every condition the rule catalogue can detect, so a demo scan
exercises every agent rather than producing a thin, reassuring result.
"""
from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path

from app.connectors import overlay
from app.connectors.base import (
    Connector,
    ConnectorError,
    Mode,
    NormalizedIdentity,
    NormalizedResource,
    Provider,
)

#: Overridable so tests and deployments can point at a different estate.
SEED_PATH = Path(os.getenv("CLARA_SEED_PATH", Path(__file__).resolve().parents[3] / "seed" / "demo-tenant.json"))


@lru_cache(maxsize=4)
def _seed(path: str) -> dict:
    try:
        return json.loads(Path(path).read_text())
    except FileNotFoundError as exc:
        raise ConnectorError(
            f"Demo seed not found at {path}. It is committed to the repo at seed/demo-tenant.json."
        ) from exc
    except json.JSONDecodeError as exc:
        raise ConnectorError(f"Demo seed at {path} is not valid JSON: {exc}") from exc


class DemoConnector:
    """Satisfies the Connector protocol against the committed seed."""

    mode: Mode = "demo"

    def __init__(self, provider: Provider, account_ref: str = "demo-account", seed_path: Path | None = None):
        self.provider: Provider = provider
        self.account_ref = account_ref
        self._path = str(seed_path or SEED_PATH)

    def _section(self, key: str) -> list[dict]:
        seed = _seed(self._path)
        if self.provider not in seed:
            raise ConnectorError(f"The demo seed has no data for provider {self.provider!r}.")
        return seed[self.provider].get(key, [])

    def list_resources(self) -> list[NormalizedResource]:
        out = []
        for spec in self._section("resources"):
            asset_id = spec["resource_id"]
            if overlay.is_removed(self.provider, asset_id):
                continue
            merged = {**spec, **overlay.patch_for(self.provider, asset_id)}
            out.append(
                NormalizedResource(
                    provider=self.provider,
                    mode=self.mode,
                    **{**merged, "open_ports": tuple(merged.get("open_ports", ()))},
                )
            )
        return out

    def list_identities(self) -> list[NormalizedIdentity]:
        out = []
        for spec in self._section("identities"):
            asset_id = spec["entity_name"]
            if overlay.is_removed(self.provider, asset_id):
                continue
            merged = {**spec, **overlay.patch_for(self.provider, asset_id)}
            out.append(
                NormalizedIdentity(
                    provider=self.provider,
                    mode=self.mode,
                    **{**merged, "permissions": tuple(merged.get("permissions", ()))},
                )
            )
        return out


def demo_workspace() -> list[Connector]:
    """The three-account workspace the frontend's demo path expects."""
    return [
        DemoConnector("aws", "912-445-8810"),
        DemoConnector("azure", "clara-prod-subscription"),
        DemoConnector("gcp", "clara-prod-project"),
    ]
