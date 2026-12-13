"""The phrasing layer.

CLARA is a security tool, so the model is allowed to change *how* an answer
reads and nothing else. The orchestrator has already decided what is true —
which findings exist, how many, how severe, which ones to cite. This module
takes that finished reply and asks a model to say it better.

Two things make that safe rather than merely intended:

**The model never sees the question as a question.** It is given a written
answer and asked to rewrite it. There is no path where it produces a claim of
its own, because it is never asked to produce one.

**Every number has to survive.** After the rewrite, the numbers in the new text
are compared against the numbers in the original. If one has been dropped,
changed, or invented, the rewrite is discarded and the deterministic reply is
returned instead. A prompt saying "don't change the numbers" is a request; this
is a guarantee.

Anything unexpected — no key, no network, a timeout, a malformed response —
falls back to the deterministic reply. A phrasing layer is a nicety, and a
nicety must never be able to take the product down.
"""
from __future__ import annotations

import json
import logging
import re
import urllib.error
import urllib.request

from app import gemini_keys
from app.core.config import settings

logger = logging.getLogger("clara.phrasing")

#: Matches the numbers a reply can contain: counts, scores, percentages.
_NUMBER = re.compile(r"\d+(?:\.\d+)?")

_SYSTEM = """You rewrite short status messages for a cloud security console.

You will be given a message that is already correct and already complete. Your
only job is to make it read more naturally for a security analyst who is busy.

Rules, in order of importance:
1. Never change a number. Every digit in the original must appear in your
   rewrite, unchanged, in digit form. Do not spell numbers as words.
2. Never add a fact, a resource name, a severity, or a recommendation that is
   not in the original. You have no information beyond what you were given.
3. Never remove a fact that is in the original.
4. Keep it to at most three sentences. Plain language, no marketing tone, no
   bullet points, no preamble like "Sure" or "Here's".

Reply with the rewritten message only."""


def rephrase(reply: str) -> str:
    """Return a nicer wording of `reply`, or `reply` unchanged if anything is off."""
    provider = settings.LLM_PROVIDER
    if provider in ("", "none"):
        return reply

    try:
        candidate = _call_provider(provider, reply)
    except Exception as exc:  # noqa: BLE001 — a phrasing failure is never fatal
        logger.warning("Phrasing unavailable (%s), using the deterministic reply: %s", provider, exc)
        return reply

    if not candidate:
        return reply

    candidate = candidate.strip()
    if not _numbers_survived(reply, candidate):
        logger.warning(
            "Phrasing altered the numbers, discarding it. original=%r rewrite=%r", reply, candidate
        )
        return reply

    return candidate


def _numbers_survived(original: str, rewrite: str) -> bool:
    """Same numbers, same count. Not a subset check — an invented number is as
    bad as a dropped one, and 'up to 3 critical issues' from '3' is a different
    claim."""
    return sorted(_NUMBER.findall(original)) == sorted(_NUMBER.findall(rewrite))


def _call_provider(provider: str, reply: str) -> str | None:
    if provider == "gemini":
        return _gemini(reply)
    if provider == "anthropic":
        return _anthropic(reply)
    logger.warning("Unknown LLM_PROVIDER %r; using the deterministic reply.", provider)
    return None


def _post(url: str, payload: dict, headers: dict) -> dict:
    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=settings.LLM_TIMEOUT_SECONDS) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        # The body usually explains it (bad key, quota, model name). Read it
        # rather than reporting a bare status code.
        detail = exc.read().decode(errors="replace")[:300]
        raise RuntimeError(f"HTTP {exc.code}: {detail}") from exc


def _gemini(reply: str) -> str | None:
    if not gemini_keys.configured_keys():
        raise RuntimeError("LLM_PROVIDER is gemini but GEMINI_API_KEY is not set.")

    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        f"{settings.GEMINI_MODEL}:generateContent"
    )
    payload = {
        "systemInstruction": {"parts": [{"text": _SYSTEM}]},
        "contents": [{"role": "user", "parts": [{"text": reply}]}],
        # Gemini models spend part of maxOutputTokens on hidden "thinking"
        # tokens before writing anything visible, and how much (or whether
        # it can be disabled at all) varies by model generation — some
        # reject thinkingBudget: 0 outright with a 400. Rather than chase
        # that per-model, the budget here is generous enough to absorb
        # typical thinking overhead, and the finishReason check below is
        # what actually catches a truncated response either way.
        "generationConfig": {
            "temperature": 0.3,
            "maxOutputTokens": 1024,
        },
    }
    body = gemini_keys.call(lambda key: _post(url, payload, {"x-goog-api-key": key}))

    candidates = body.get("candidates") or []
    if not candidates:
        # Usually a safety block or an empty completion; both mean "no rewrite".
        raise RuntimeError(f"No candidate returned: {json.dumps(body)[:200]}")
    candidate = candidates[0]
    if candidate.get("finishReason") not in (None, "STOP"):
        # MAX_TOKENS (truncated), SAFETY, RECITATION — none of these are a
        # complete rewrite, and a cut-off sentence can still pass the number
        # check by accident if nothing after the cut point was a digit.
        raise RuntimeError(f"Incomplete response: finishReason={candidate.get('finishReason')}")
    parts = candidate.get("content", {}).get("parts") or []
    return "".join(part.get("text", "") for part in parts) or None


def _anthropic(reply: str) -> str | None:
    if not settings.ANTHROPIC_API_KEY:
        raise RuntimeError("LLM_PROVIDER is anthropic but ANTHROPIC_API_KEY is not set.")

    body = _post(
        "https://api.anthropic.com/v1/messages",
        {
            "model": settings.ANTHROPIC_MODEL,
            "max_tokens": 300,
            "temperature": 0.3,
            "system": _SYSTEM,
            "messages": [{"role": "user", "content": reply}],
        },
        {"x-api-key": settings.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01"},
    )
    if body.get("stop_reason") not in (None, "end_turn"):
        # "max_tokens" is a truncated reply that can still pass the number
        # check by accident; treat anything but a natural stop as no rewrite.
        raise RuntimeError(f"Incomplete response: stop_reason={body.get('stop_reason')}")
    return "".join(block.get("text", "") for block in body.get("content", [])) or None
