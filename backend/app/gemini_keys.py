"""Several Gemini API keys, used one after another.

A free-tier key runs out: a per-minute or per-day quota answers 429, and a
key that was revoked or expired answers 400/401/403. With only one key, that
drops Ask CLARA back to the deterministic router until the quota resets.
With backups configured, the next key takes over on the same request and the
analyst never notices.

**Order is the order configured.** GEMINI_API_KEY is tried first, then each
key in GEMINI_API_KEYS (comma-separated) in turn. A key that fails for a key
reason is benched for a while — a quota failure for 15 minutes, an invalid
or expired key for a day — so later requests skip straight to one that
works instead of paying for the same refusal every time. If every key is
benched, they are all tried anyway: a benched key whose quota has quietly
reset is better than no answer.

**Only key failures rotate.** A retired model name (404), a malformed
request, a timeout or a safety block would fail identically on every key, so
those are raised at once for the caller's own fallback (another model, then
the deterministic reply). Nothing here ever logs a key — keys are named by
position, "#1", "#2".
"""
from __future__ import annotations

import logging
import re
import threading
import time
from typing import Callable, TypeVar

from app.core.config import settings

logger = logging.getLogger("clara.gemini_keys")

T = TypeVar("T")

#: How long a key sits out after each kind of key failure.
QUOTA_COOLDOWN_SECONDS = 15 * 60
INVALID_COOLDOWN_SECONDS = 24 * 60 * 60

_QUOTA = re.compile(r"^HTTP 429\b|RESOURCE_EXHAUSTED", re.IGNORECASE)
_INVALID = re.compile(
    r"^HTTP (401|403)\b|API_KEY_INVALID|API key (not valid|expired)|PERMISSION_DENIED",
    re.IGNORECASE,
)

_lock = threading.Lock()
#: key -> monotonic time until which it is benched.
_benched: dict[str, float] = {}


def configured_keys() -> list[str]:
    """Every key this deployment has, primary first, duplicates removed."""
    keys = [settings.GEMINI_API_KEY, *getattr(settings, "GEMINI_EXTRA_KEYS", [])]
    out: list[str] = []
    for key in keys:
        key = (key or "").strip()
        if key and key not in out:
            out.append(key)
    return out


def _ordered(keys: list[str]) -> list[str]:
    """Keys ready to use first, in configured order; benched ones after."""
    now = time.monotonic()
    with _lock:
        ready = [k for k in keys if _benched.get(k, 0) <= now]
        resting = [k for k in keys if _benched.get(k, 0) > now]
    return ready + resting


def _bench(key: str, seconds: float) -> None:
    with _lock:
        _benched[key] = time.monotonic() + seconds


def failure_kind(error: Exception) -> str | None:
    """'quota', 'invalid', or None when the failure isn't about the key."""
    text = str(error)
    if _QUOTA.search(text):
        return "quota"
    if _INVALID.search(text) or (text.startswith("HTTP 400") and "API key" in text):
        return "invalid"
    return None


def call(attempt: Callable[[str], T]) -> T:
    """Run `attempt(key)` with each key in turn until one isn't refused for a
    key reason. Re-raises the last key failure if every key was refused, and
    any other failure immediately."""
    keys = configured_keys()
    if not keys:
        raise RuntimeError("LLM_PROVIDER is gemini but GEMINI_API_KEY is not set.")

    position = {k: i + 1 for i, k in enumerate(keys)}
    last_error: Exception | None = None
    for key in _ordered(keys):
        try:
            result = attempt(key)
        except RuntimeError as exc:
            kind = failure_kind(exc)
            if kind is None:
                raise
            _bench(key, QUOTA_COOLDOWN_SECONDS if kind == "quota" else INVALID_COOLDOWN_SECONDS)
            logger.warning(
                "Gemini key #%d %s; %s",
                position[key],
                "is out of quota" if kind == "quota" else "was refused as invalid or expired",
                "trying the next key" if len(keys) > 1 else "no backup key configured",
            )
            last_error = exc
            continue
        with _lock:
            _benched.pop(key, None)
        return result
    assert last_error is not None
    raise last_error


def status() -> dict:
    """How many keys exist and how many are usable now — never the keys."""
    keys = configured_keys()
    now = time.monotonic()
    with _lock:
        resting = sum(1 for k in keys if _benched.get(k, 0) > now)
    return {"keys_configured": len(keys), "keys_resting": resting}


def reset() -> None:
    """Forget every bench — for tests."""
    with _lock:
        _benched.clear()
