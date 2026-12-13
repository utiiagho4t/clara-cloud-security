"""Backup Gemini keys: when one runs out, the next takes over.

Every test fakes the HTTP call, so no key here is real and nothing touches a
network. What matters is which key each call used, in what order, and that a
failure that isn't about the key is never "fixed" by burning through the rest.
"""
from __future__ import annotations

import json

import pytest

from app import chat_llm, gemini_keys, phrasing
from app.core.config import settings

OK = {"candidates": [{"finishReason": "STOP", "content": {"parts": [{"text": "All good."}]}}]}
QUOTA = 'HTTP 429: {"error": {"status": "RESOURCE_EXHAUSTED"}}'
EXPIRED = 'HTTP 400: {"error": {"message": "API key expired. Please renew the API key.", "status": "INVALID_ARGUMENT"}}'


@pytest.fixture
def three_keys(monkeypatch):
    monkeypatch.setattr(settings, "LLM_PROVIDER", "gemini")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "key-one")
    monkeypatch.setattr(settings, "GEMINI_EXTRA_KEYS", ["key-two", "key-three"])


def _scripted(monkeypatch, module, outcomes: dict[str, list]):
    """Fake `_post`: each key answers with its next scripted outcome."""
    used: list[str] = []

    def fake_post(url, payload, headers):
        key = headers["x-goog-api-key"]
        used.append(key)
        outcome = outcomes[key].pop(0) if outcomes.get(key) else OK
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(module, "_post", fake_post)
    return used


def test_keys_are_the_primary_then_the_backups_without_duplicates(monkeypatch):
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "a")
    monkeypatch.setattr(settings, "GEMINI_EXTRA_KEYS", ["b", "a", " ", "c"])
    assert gemini_keys.configured_keys() == ["a", "b", "c"]


def test_a_quota_exhausted_key_hands_over_to_the_next(three_keys, monkeypatch):
    used = _scripted(monkeypatch, chat_llm, {"key-one": [RuntimeError(QUOTA)]})
    assert chat_llm.converse("hi", {"findings": []}, []) == "All good."
    assert used == ["key-one", "key-two"]


def test_an_expired_key_hands_over_too(three_keys, monkeypatch):
    used = _scripted(monkeypatch, chat_llm, {"key-one": [RuntimeError(EXPIRED)]})
    assert chat_llm.converse("hi", {"findings": []}, []) == "All good."
    assert used == ["key-one", "key-two"]


def test_an_exhausted_key_sits_out_later_requests(three_keys, monkeypatch):
    used = _scripted(monkeypatch, chat_llm, {"key-one": [RuntimeError(QUOTA)]})
    chat_llm.converse("first", {"findings": []}, [])
    chat_llm.converse("second", {"findings": []}, [])
    assert used == ["key-one", "key-two", "key-two"], "the benched key isn't retried straight away"


def test_every_key_out_then_the_other_model_gets_its_turn(three_keys, monkeypatch):
    calls: list[tuple[str, str]] = []

    def fake_post(url, payload, headers):
        calls.append((url.split("/models/")[1].split(":")[0], headers["x-goog-api-key"]))
        if settings.GEMINI_MODEL in url:
            raise RuntimeError(QUOTA)
        return OK

    monkeypatch.setattr(chat_llm, "_post", fake_post)
    assert chat_llm.converse("hi", {"findings": []}, []) == "All good."
    models = [m for m, _ in calls]
    assert models[:3] == [settings.GEMINI_MODEL] * 3, "all three keys tried on the configured model"
    assert models[3] == chat_llm._GEMINI_FALLBACK_MODEL


def test_a_failure_that_is_not_about_the_key_is_not_retried_on_other_keys(three_keys, monkeypatch):
    used = _scripted(monkeypatch, phrasing, {"key-one": [RuntimeError("HTTP 500: backend error")]})
    with pytest.raises(RuntimeError, match="HTTP 500"):
        phrasing._gemini("Posture is 40.")
    assert used == ["key-one"]


def test_when_every_key_is_refused_the_last_error_surfaces(three_keys, monkeypatch):
    _scripted(monkeypatch, phrasing, {k: [RuntimeError(QUOTA)] for k in ("key-one", "key-two", "key-three")})
    with pytest.raises(RuntimeError, match="HTTP 429"):
        phrasing._gemini("Posture is 40.")


def test_phrasing_rotates_keys_too(three_keys, monkeypatch):
    used = _scripted(monkeypatch, phrasing, {"key-one": [RuntimeError(QUOTA)]})
    assert phrasing._gemini("Posture is 40.") == "All good."
    assert used == ["key-one", "key-two"]


def test_no_key_at_all_still_says_so(monkeypatch):
    monkeypatch.setattr(settings, "LLM_PROVIDER", "gemini")
    monkeypatch.setattr(settings, "GEMINI_API_KEY", "")
    monkeypatch.setattr(settings, "GEMINI_EXTRA_KEYS", [])
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY is not set"):
        chat_llm.converse("hi", {"findings": []}, [])


def test_status_counts_keys_and_never_shows_them(three_keys, monkeypatch):
    _scripted(monkeypatch, chat_llm, {"key-one": [RuntimeError(QUOTA)]})
    chat_llm.converse("hi", {"findings": []}, [])
    status = gemini_keys.status()
    assert status == {"keys_configured": 3, "keys_resting": 1}
    assert "key-" not in json.dumps(status)


def test_a_key_failure_is_logged_by_position_not_by_value(three_keys, monkeypatch, caplog):
    _scripted(monkeypatch, chat_llm, {"key-one": [RuntimeError(QUOTA)]})
    with caplog.at_level("WARNING", logger="clara.gemini_keys"):
        chat_llm.converse("hi", {"findings": []}, [])
    assert "#1" in caplog.text
    assert "key-one" not in caplog.text
