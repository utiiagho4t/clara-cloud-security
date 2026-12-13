"""A real chatbot mode, layered over the same finding data.

Unlike phrasing.py — which only rewrites a sentence the orchestrator already
computed, and discards the rewrite outright if a single number changes — this
module hands a model the analyst's actual security context (posture,
findings, compliance, proposed remediations) plus the conversation so far,
and lets it compose the answer itself, as a genuine assistant rather than a
keyword router. That is a real trade-off, not a free upgrade: the
numbers-must-survive guarantee phrasing.py enforces does not apply here,
because a real conversational answer paraphrases freely by nature. It exists
because a keyword router cannot follow an open-ended conversation
("solutiion?", "and the bucket too?", "how do I use this page"), and a wrong
answer in the normal way a chatbot is sometimes wrong is a better trade than
the same canned paragraph every time a message doesn't match a regex.

Two things keep it grounded rather than merely fluent:

**It only ever sees data CLARA already computed.** The system prompt hands it
the exact posture/findings/compliance/remediation numbers as JSON and tells it
never to invent a resource, count, or fix beyond what's there — the same
"don't fabricate a fact" discipline as phrasing.py, just without the
after-the-fact number check, because free text has no fixed shape to check
against.

**It knows what CLARA the product actually contains.** A static product guide
in the system prompt is the only source it's allowed to answer "how do I..."
questions from, so it can't invent a screen or a button that isn't real.

This only ever runs when a provider is configured. With none configured, chat
stays on the fully deterministic path in orchestrator.py — CLARA still has to
work with no model at all.
"""
from __future__ import annotations

import json
import logging
import re

from app import gemini_keys
from app.core.config import settings
from app.phrasing import _post

logger = logging.getLogger("clara.chat_llm")

#: If the configured Gemini model is retired or rate-limited, retry once
#: against a model from the same stable line before giving up — the two
#: failures this project actually hit in testing were a 404 on a retired
#: model name and a 429 on an exhausted free-tier quota, and a sibling model
#: shares neither problem. Deliberately not the same model as the default in
#: config.py, so this is a real second option rather than a no-op dedup.
_GEMINI_FALLBACK_MODEL = "gemini-3.5-flash"

#: Failure modes worth one retry against a different model: a retired/unknown
#: model name, a rate limit, a transient server error, a safety block or
#: empty completion, or a reply that got cut off mid-sentence. Not retried:
#: a missing API key (both models need the same key) or a genuine bad request
#: (a different model won't parse the same malformed payload any better).
_RETRYABLE = re.compile(r"^(HTTP (404|408|429|500|502|503)\b|Incomplete response|No candidate returned)")

PRODUCT_GUIDE = """CLARA's screens, so you can answer "how do I..." and \
"where is..." questions accurately instead of guessing:
- Command Center (the home dashboard): posture score, severity breakdown, \
posture trend over time, and the top open findings.
- Investigate: the full findings list, filterable by severity and category. \
Its Policy Mapping view compares equivalent AWS/Azure/GCP permissions side \
by side; its Identities view is the RBAC screen — every identity, its \
permissions, and MFA status.
- Act: the remediation queue — proposed fixes for open findings that an \
analyst can simulate (dry run, nothing changes) or apply (approve and run), \
always with an explicit approval step. Its Execution History view lists \
every change actually applied, with a rollback button for reversible ones.
- Prove: the compliance dashboard, scored against CIS AWS, CIS Azure, CIS GCP \
and ISO/IEC 27001 controls. Its Audit Trail view logs every action taken in the \
product; its Reports view summarizes posture over time.
- Settings: organisation details, and its Connections view manages the AWS, \
Azure and GCP accounts CLARA scans, in demo mode or as a real "live" account \
connected through an IAM role.
- Connect a cloud account and Scanning (a live 5-step scan) are the two \
screens between signing in and the dashboard, for adding a new account.
"""

_SYSTEM = f"""You are CLARA, an AI assistant built into a multi-cloud \
security console (AWS, Azure and GCP), talking with a security analyst inside \
the product. You have two jobs: answer questions about their cloud posture \
using the real data you're given, and help them use CLARA itself.

{PRODUCT_GUIDE}
You are given the analyst's current security context as JSON, then the \
conversation so far, then their latest message.

Rules:
1. Use only the JSON context for anything about the analyst's cloud estate. \
Never invent a resource, a count, a severity, a compliance score, or a \
finding that isn't in it.
2. For questions about CLARA itself ("how do I...", "what does X do", \
"where is..."), answer only from the product guide above. Don't invent a \
screen, button, or menu that isn't listed there.
3. When asked for a fix, a solution, or "what do I do", use that finding's \
own "recommendation" field from the context — don't invent a different fix.
4. When the message is a follow-up ("it", "that", "more", "solutiion?", \
"and the bucket too?"), resolve it against whichever finding or topic was \
most recently discussed in the conversation.
5. Mention resource ids and finding titles by name so the analyst can tell \
exactly which finding you mean.
6. Greet a greeting back briefly and warmly, and offer a concrete next step \
— don't dump the full posture summary on "hi".
7. Be conversational: 1 to 4 sentences unless asked to go deeper or for a \
list. No markdown, no bullet points, no "Sure!" or "Here's".
8. If nothing in the context or the product guide answers the question, say \
so plainly instead of guessing.
"""


def converse(question: str, context: dict, history: list[dict]) -> str | None:
    """A free-form reply, or None if no provider is configured.

    `context` is `Orchestrator.chat_context()` — posture, findings,
    compliance, and remediation actions as plain dicts. `history` is prior
    turns in this conversation, oldest first, as
    {"role": "user" | "assistant", "content": str}. Raises on a provider
    failure — the caller decides how to fall back, same as phrasing.py.
    """
    provider = settings.LLM_PROVIDER
    if provider == "gemini":
        return _gemini_chat(question, context, history)
    if provider == "anthropic":
        return _anthropic_chat(question, context, history)
    return None


def _context_message(context: dict) -> str:
    return f"Current security context (JSON): {json.dumps(context)}"


def _gemini_chat(question: str, context: dict, history: list[dict]) -> str | None:
    if not gemini_keys.configured_keys():
        raise RuntimeError("LLM_PROVIDER is gemini but GEMINI_API_KEY is not set.")

    contents = [
        {"role": "user", "parts": [{"text": _context_message(context)}]},
        {"role": "model", "parts": [{"text": "Understood — I have the current security context."}]},
    ]
    for turn in history:
        role = "user" if turn["role"] == "user" else "model"
        contents.append({"role": role, "parts": [{"text": turn["content"]}]})
    contents.append({"role": "user", "parts": [{"text": question}]})

    models_to_try = [settings.GEMINI_MODEL]
    if _GEMINI_FALLBACK_MODEL not in models_to_try:
        models_to_try.append(_GEMINI_FALLBACK_MODEL)

    last_error = RuntimeError("no Gemini model was attempted")
    for i, model in enumerate(models_to_try):
        try:
            return _gemini_generate(model, contents)
        except RuntimeError as exc:
            last_error = exc
            is_last_attempt = i == len(models_to_try) - 1
            if is_last_attempt or not _RETRYABLE.match(str(exc)):
                raise
            logger.warning(
                "Gemini model %s unavailable (%s); retrying with %s", model, exc, models_to_try[i + 1]
            )
    raise last_error  # pragma: no cover — loop always returns or raises above


def _gemini_generate(model: str, contents: list[dict]) -> str | None:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    payload = {
        "systemInstruction": {"parts": [{"text": _SYSTEM}]},
        "contents": contents,
        # No thinkingConfig here — see phrasing.py's _gemini for why: it's
        # rejected outright by some model generations, and the
        # finishReason check below already catches a truncated response
        # regardless. The context (findings + compliance + remediation)
        # is bigger than phrasing.py's, so the budget is too.
        "generationConfig": {
            "temperature": 0.4,
            "maxOutputTokens": 1536,
        },
    }
    # Each key is tried in turn until one isn't out of quota or refused; a
    # failure that isn't about the key goes straight to the model fallback.
    body = gemini_keys.call(lambda key: _post(url, payload, {"x-goog-api-key": key}))
    candidates = body.get("candidates") or []
    if not candidates:
        raise RuntimeError(f"No candidate returned: {json.dumps(body)[:200]}")
    candidate = candidates[0]
    if candidate.get("finishReason") not in (None, "STOP"):
        raise RuntimeError(f"Incomplete response: finishReason={candidate.get('finishReason')}")
    parts = candidate.get("content", {}).get("parts") or []
    text = "".join(part.get("text", "") for part in parts).strip()
    return text or None


def _anthropic_chat(question: str, context: dict, history: list[dict]) -> str | None:
    if not settings.ANTHROPIC_API_KEY:
        raise RuntimeError("LLM_PROVIDER is anthropic but ANTHROPIC_API_KEY is not set.")

    messages = [
        {"role": "user", "content": _context_message(context)},
        {"role": "assistant", "content": "Understood — I have the current security context."},
    ]
    for turn in history:
        role = "user" if turn["role"] == "user" else "assistant"
        messages.append({"role": role, "content": turn["content"]})
    messages.append({"role": "user", "content": question})

    body = _post(
        "https://api.anthropic.com/v1/messages",
        {
            "model": settings.ANTHROPIC_MODEL,
            "max_tokens": 700,
            "temperature": 0.4,
            "system": _SYSTEM,
            "messages": messages,
        },
        {"x-api-key": settings.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01"},
    )
    if body.get("stop_reason") not in (None, "end_turn"):
        raise RuntimeError(f"Incomplete response: stop_reason={body.get('stop_reason')}")
    text = "".join(block.get("text", "") for block in body.get("content", [])).strip()
    return text or None


def cited_finding_ids(reply: str, findings: list[dict]) -> list[str]:
    """Which findings the reply actually mentions, by resource id or title.

    Free-form text has no structured citation list the way the deterministic
    answers do, so this reconstructs one after the fact: a finding counts as
    cited if the reply names the resource it's about or the finding's own
    title, in the order they first appear.
    """
    lowered = reply.lower()
    positions: list[tuple[int, str]] = []
    for f in findings:
        found = [i for i in (lowered.find(n.lower()) for n in (f["resource_id"], f["title"]) if n) if i >= 0]
        if found:
            positions.append((min(found), f["id"]))
    return [fid for _, fid in sorted(positions)]
