"""Tests for the real-chatbot path.

Unlike phrasing.py, this module has no numbers-must-survive guarantee to
check — the point of these tests is that a broken or incomplete provider
response never reaches the analyst, that a retired model or an exhausted
quota is recovered from automatically instead of failing the whole turn, and
that citations get reconstructed correctly from free-form text.
"""
from __future__ import annotations

import pytest

from app import chat_llm
from app.core.config import settings

FINDINGS = [
    {
        "id": "f_1", "title": "Publicly exposed S3 bucket", "resource_id": "clara-lab-public-logs",
        "resource_type": "s3_bucket", "severity": "critical", "description": "x", "recommendation": "Block it.",
    },
    {
        "id": "f_2", "title": "Over-privileged user", "resource_id": "Kenzo",
        "resource_type": "user", "severity": "critical", "description": "x", "recommendation": "Scope it down.",
    },
]

CONTEXT = {
    "posture_score": 62,
    "posture_delta": -3,
    "open_findings_count": 2,
    "severity_counts": {"critical": 2, "high": 0, "medium": 0, "low": 0},
    "provider_counts": {"aws": 2},
    "resources_monitored": 5,
    "last_scan_at": "2026-01-01T00:00:00Z",
    "findings": FINDINGS,
    "compliance": {"frameworks": [{"name": "CIS AWS Foundations", "score": 70, "passed": 7, "failed": 3}],
                   "coverage_note": "Covers 15 of many possible controls."},
    "remediation_actions": [{"finding_id": "f_1", "title": "Block public access on clara-lab-public-logs",
                              "reversible": True, "mode": "demo"}],
}


@pytest.fixture(autouse=True)
def restore_provider():
    before = settings.LLM_PROVIDER
    yield
    settings.LLM_PROVIDER = before


# --------------------------------------------------------------- converse

def test_no_provider_returns_none(monkeypatch):
    settings.LLM_PROVIDER = "none"
    assert chat_llm.converse("hi", CONTEXT, []) is None


def test_a_complete_gemini_reply_is_returned(monkeypatch):
    settings.LLM_PROVIDER = "gemini"
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(
        chat_llm, "_post",
        lambda *a, **k: {"candidates": [{"content": {"parts": [{"text": "Block clara-lab-public-logs."}]}}]},
    )
    assert chat_llm.converse("what should I fix?", CONTEXT, []) == "Block clara-lab-public-logs."


def test_a_truncated_gemini_reply_raises_after_exhausting_fallbacks(monkeypatch):
    """Same guard as phrasing.py — an incomplete reply is worse than none,
    because the caller would otherwise show half a sentence to the analyst.
    Truncation is retried against the fallback model too, so this only raises
    once both attempts come back incomplete."""
    settings.LLM_PROVIDER = "gemini"
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(
        chat_llm, "_post",
        lambda *a, **k: {"candidates": [{"finishReason": "MAX_TOKENS", "content": {"parts": [{"text": "Block cla"}]}}]},
    )
    with pytest.raises(RuntimeError):
        chat_llm.converse("what should I fix?", CONTEXT, [])


def test_a_missing_key_raises_rather_than_silently_answering(monkeypatch):
    settings.LLM_PROVIDER = "gemini"
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "")
    with pytest.raises(RuntimeError):
        chat_llm.converse("hi", CONTEXT, [])


def test_conversation_history_is_forwarded_in_order(monkeypatch):
    settings.LLM_PROVIDER = "gemini"
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-key")
    seen = {}

    def fake_post(url, payload, headers):
        seen["contents"] = payload["contents"]
        return {"candidates": [{"content": {"parts": [{"text": "ok"}]}}]}

    monkeypatch.setattr(chat_llm, "_post", fake_post)
    history = [{"role": "user", "content": "is anything exposed?"}, {"role": "assistant", "content": "yes, 2 things."}]
    chat_llm.converse("explain more", CONTEXT, history)

    texts = [p["parts"][0]["text"] for p in seen["contents"]]
    assert "is anything exposed?" in texts
    assert "yes, 2 things." in texts
    assert texts[-1] == "explain more"


def test_an_anthropic_reply_with_a_max_tokens_stop_raises(monkeypatch):
    settings.LLM_PROVIDER = "anthropic"
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setattr(
        chat_llm, "_post",
        lambda *a, **k: {"stop_reason": "max_tokens", "content": [{"text": "Block cla"}]},
    )
    with pytest.raises(RuntimeError):
        chat_llm.converse("what should I fix?", CONTEXT, [])


# ------------------------------------------------------------ model fallback

def test_a_retired_model_404_falls_back_to_the_second_model(monkeypatch):
    """The exact failure this project hit in production: a model name that
    404s because it was retired. A sibling model doesn't share that problem,
    so the turn should still succeed instead of dropping to the deterministic
    reply."""
    settings.LLM_PROVIDER = "gemini"
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(settings, "GEMINI_MODEL", "gemini-retired-model")
    calls = []

    def fake_post(url, payload, headers):
        calls.append(url)
        if len(calls) == 1:
            raise RuntimeError("HTTP 404: model not found")
        return {"candidates": [{"content": {"parts": [{"text": "Fallback model answered."}]}}]}

    monkeypatch.setattr(chat_llm, "_post", fake_post)
    assert chat_llm.converse("hi", CONTEXT, []) == "Fallback model answered."
    assert len(calls) == 2
    assert "gemini-retired-model" in calls[0]
    assert chat_llm._GEMINI_FALLBACK_MODEL in calls[1]


def test_a_quota_429_falls_back_to_the_second_model(monkeypatch):
    """The other failure this project hit: the configured model's free-tier
    quota exhausted mid-session. A different model has a different quota."""
    settings.LLM_PROVIDER = "gemini"
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-key")
    calls = []

    def fake_post(url, payload, headers):
        calls.append(url)
        if len(calls) == 1:
            raise RuntimeError("HTTP 429: quota exceeded")
        return {"candidates": [{"content": {"parts": [{"text": "Second model answered."}]}}]}

    monkeypatch.setattr(chat_llm, "_post", fake_post)
    assert chat_llm.converse("hi", CONTEXT, []) == "Second model answered."
    assert len(calls) == 2


def test_a_bad_request_is_not_retried_against_a_different_model(monkeypatch):
    """A 400 is a malformed request, not a model-specific outage — a sibling
    model would fail the exact same way, so retrying it would only waste the
    request's time budget for no chance of success."""
    settings.LLM_PROVIDER = "gemini"
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-key")
    calls = []

    def fake_post(url, payload, headers):
        calls.append(url)
        raise RuntimeError("HTTP 400: Request contains an invalid argument")

    monkeypatch.setattr(chat_llm, "_post", fake_post)
    with pytest.raises(RuntimeError):
        chat_llm.converse("hi", CONTEXT, [])
    assert len(calls) == 1


def test_when_the_configured_model_is_already_the_fallback_only_one_call_is_made(monkeypatch):
    settings.LLM_PROVIDER = "gemini"
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(settings, "GEMINI_MODEL", chat_llm._GEMINI_FALLBACK_MODEL)
    calls = []

    def fake_post(url, payload, headers):
        calls.append(url)
        raise RuntimeError("HTTP 429: quota exceeded")

    monkeypatch.setattr(chat_llm, "_post", fake_post)
    with pytest.raises(RuntimeError):
        chat_llm.converse("hi", CONTEXT, [])
    assert len(calls) == 1


# --------------------------------------------------------- citation matching

def test_citations_match_mentioned_resources():
    reply = "You should block public access on clara-lab-public-logs first."
    assert chat_llm.cited_finding_ids(reply, FINDINGS) == ["f_1"]


def test_citations_match_mentioned_titles():
    reply = "The over-privileged user finding is the more urgent one."
    assert chat_llm.cited_finding_ids(reply, FINDINGS) == ["f_2"]


def test_citations_are_empty_when_nothing_is_mentioned():
    reply = "Everything looks fine right now."
    assert chat_llm.cited_finding_ids(reply, FINDINGS) == []


def test_citations_preserve_first_mention_order():
    reply = "Kenzo's over-privileged access matters more than clara-lab-public-logs."
    assert chat_llm.cited_finding_ids(reply, FINDINGS) == ["f_2", "f_1"]
