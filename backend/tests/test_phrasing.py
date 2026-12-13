"""Tests for the phrasing layer.

The point of these is the safety property, not the prose: a model may change
how CLARA reads and must not be able to change what CLARA claims. None of them
call a real API — a test that needs network and a paid key is a test nobody
runs.
"""
from __future__ import annotations

import pytest

from app import phrasing
from app.core.config import settings

ORIGINAL = (
    "10 identity issues are open. 5 identities hold near-unlimited permissions; "
    "clara-ci-sp is the one to look at first."
)


@pytest.fixture(autouse=True)
def restore_provider():
    before = settings.LLM_PROVIDER
    yield
    settings.LLM_PROVIDER = before


def use(provider: str, monkeypatch, returns=None, raises=None):
    settings.LLM_PROVIDER = provider

    def fake(_provider, _reply):
        if raises:
            raise raises
        return returns

    monkeypatch.setattr(phrasing, "_call_provider", fake)


# ------------------------------------------------------------------ default

def test_no_model_configured_is_the_default(monkeypatch):
    """CLARA has to work with no key at all — that is the shipped state."""
    settings.LLM_PROVIDER = "none"
    called = False

    def tripwire(*_):
        nonlocal called
        called = True
        return "rewritten"

    monkeypatch.setattr(phrasing, "_call_provider", tripwire)

    assert phrasing.rephrase(ORIGINAL) == ORIGINAL
    assert not called, "no provider means no outbound call at all"


# --------------------------------------------------------- the safety property

def test_a_faithful_rewrite_is_accepted(monkeypatch):
    better = (
        "You have 10 open identity issues. 5 of them are accounts with "
        "near-unlimited permissions, and clara-ci-sp is the one to fix first."
    )
    use("gemini", monkeypatch, returns=better)
    assert phrasing.rephrase(ORIGINAL) == better


def test_a_changed_number_is_discarded(monkeypatch):
    """The failure this whole module exists to prevent."""
    use("gemini", monkeypatch, returns="12 identity issues are open. 5 are severe.")
    assert phrasing.rephrase(ORIGINAL) == ORIGINAL


def test_an_invented_number_is_discarded(monkeypatch):
    use(
        "gemini",
        monkeypatch,
        returns=(
            "10 identity issues are open, 5 with broad permissions, and 3 need "
            "attention today. clara-ci-sp is first."
        ),
    )
    assert phrasing.rephrase(ORIGINAL) == ORIGINAL


def test_a_dropped_number_is_discarded(monkeypatch):
    use("gemini", monkeypatch, returns="Several identity issues are open; clara-ci-sp is first.")
    assert phrasing.rephrase(ORIGINAL) == ORIGINAL


def test_numbers_spelled_as_words_are_discarded(monkeypatch):
    """'ten' reads fine but breaks the check that keeps the rest honest."""
    use("gemini", monkeypatch, returns="Ten identity issues are open. Five hold broad permissions.")
    assert phrasing.rephrase(ORIGINAL) == ORIGINAL


# --------------------------------------------------------------- truncation

def test_a_truncated_gemini_reply_is_discarded_even_if_the_numbers_match(monkeypatch):
    """The real failure mode this guards against: Gemini 2.5 spends part of the
    token budget on hidden "thinking" and comes back cut off mid-sentence. If
    the cut happens to land after the last digit, the number check alone would
    wave it through — finishReason is what actually catches it."""
    settings.LLM_PROVIDER = "gemini"
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(
        phrasing, "_post",
        lambda *a, **k: {
            "candidates": [{
                "finishReason": "MAX_TOKENS",
                "content": {"parts": [{"text": "You have 10 open identity issues, 5"}]},
            }]
        },
    )
    assert phrasing.rephrase(ORIGINAL) == ORIGINAL


def test_a_complete_gemini_reply_with_no_finish_reason_is_accepted(monkeypatch):
    """Older responses may omit finishReason entirely; absence isn't truncation."""
    settings.LLM_PROVIDER = "gemini"
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-key")
    monkeypatch.setattr(
        phrasing, "_post",
        lambda *a, **k: {"candidates": [{"content": {"parts": [{"text": "10 issues, 5 severe."}]}}]},
    )
    assert phrasing.rephrase("10 issues, 5 severe originally.") == "10 issues, 5 severe."


def test_gemini_requests_a_generous_token_budget(monkeypatch):
    """thinkingConfig isn't sent at all — some model generations reject
    thinkingBudget: 0 outright with a 400, so instead of chasing which ones
    accept it, the budget is just large enough to absorb typical thinking
    overhead, and finishReason (tested above) is what actually catches a
    response that got cut off anyway."""
    settings.LLM_PROVIDER = "gemini"
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "test-key")
    seen = {}

    def fake_post(url, payload, headers):
        seen["config"] = payload["generationConfig"]
        return {"candidates": [{"content": {"parts": [{"text": "ok"}]}}]}

    monkeypatch.setattr(phrasing, "_post", fake_post)
    phrasing._gemini("ok")
    assert "thinkingConfig" not in seen["config"]
    assert seen["config"]["maxOutputTokens"] >= 1024


def test_a_truncated_anthropic_reply_is_discarded(monkeypatch):
    settings.LLM_PROVIDER = "anthropic"
    monkeypatch.setattr(settings, "ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setattr(
        phrasing, "_post",
        lambda *a, **k: {"stop_reason": "max_tokens", "content": [{"text": "You have 10 open"}]},
    )
    assert phrasing.rephrase(ORIGINAL) == ORIGINAL


# ----------------------------------------------------------------- resilience

def test_a_provider_failure_falls_back_silently(monkeypatch):
    use("gemini", monkeypatch, raises=RuntimeError("HTTP 429: quota exceeded"))
    assert phrasing.rephrase(ORIGINAL) == ORIGINAL


def test_an_empty_completion_falls_back(monkeypatch):
    use("gemini", monkeypatch, returns="")
    assert phrasing.rephrase(ORIGINAL) == ORIGINAL


def test_an_unknown_provider_falls_back(monkeypatch):
    settings.LLM_PROVIDER = "llama-on-a-toaster"
    assert phrasing.rephrase(ORIGINAL) == ORIGINAL


def test_a_missing_key_does_not_raise_into_the_request(monkeypatch):
    settings.LLM_PROVIDER = "gemini"
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "")
    # _gemini raises; rephrase has to absorb it, or one missing env var 500s chat.
    assert phrasing.rephrase(ORIGINAL) == ORIGINAL


# ---------------------------------------------------------------- integration

def test_chat_still_answers_when_phrasing_is_broken(monkeypatch):
    """End to end: a dead model must not take the copilot down with it."""
    from app.connectors.demo import demo_workspace
    from app.orchestrator import Orchestrator

    use("gemini", monkeypatch, raises=RuntimeError("network unreachable"))

    o = Orchestrator()
    o.run_scan(demo_workspace())
    answer = o.answer("which identities are over-privileged?")

    assert answer["agent"] == "rbac_agent"
    assert answer["cited_finding_ids"]
    assert str(len(o._by_category("rbac"))) in answer["reply"]


def test_phrasing_cannot_touch_the_citations(monkeypatch):
    """Citations are chosen before the rewrite and are not shown to the model."""
    from app.connectors.demo import demo_workspace
    from app.orchestrator import Orchestrator

    o = Orchestrator()
    o.run_scan(demo_workspace())

    settings.LLM_PROVIDER = "none"
    plain = o.answer("what is exposed to the internet?")

    use("gemini", monkeypatch, returns="Rewritten with 4 and 9 and 2 kept intact.")
    # Same question, so the same findings are cited whatever the wording does.
    monkeypatch.setattr(phrasing, "_numbers_survived", lambda *_: True)
    fancy = o.answer("what is exposed to the internet?")

    assert fancy["cited_finding_ids"] == plain["cited_finding_ids"]
    assert fancy["agent"] == plain["agent"]
