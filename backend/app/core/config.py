import os
from pathlib import Path

from dotenv import load_dotenv

# Resolve .env against this file, not the current directory. python-dotenv's
# default search starts wherever the process was launched, so `uvicorn` run
# from the repo root would silently ignore a key sitting in backend/.env and
# leave the phrasing layer looking broken for no visible reason.
#
# backend/.env wins over a repo-root .env: the root one is the Docker Compose
# file, and a developer editing the one next to the code should not be
# overridden by it.
_BACKEND = Path(__file__).resolve().parents[2]
for _candidate in (_BACKEND / ".env", _BACKEND.parent / ".env"):
    if _candidate.is_file():
        load_dotenv(_candidate, override=False)


class Settings:
    APP_NAME: str = "CLARA - Cloud Language-driven Automated Reasoning Agent"
    SECRET_KEY: str = os.getenv("CLARA_SECRET_KEY", "clara-dev-secret-change-me")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 12

    DATABASE_URL: str = os.getenv("CLARA_DATABASE_URL", "sqlite:///./clara.db")

    # The phrasing layer. "none" keeps every reply fully deterministic, which is
    # the default because CLARA must work with no model configured at all.
    # "gemini" and "anthropic" let a model rewrite the wording of a reply the
    # orchestrator already computed — never decide what the reply says.
    LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "none").strip().lower()
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    # Backup keys, comma-separated. When a key runs out of quota or is
    # refused, the next one takes over on the same request — see
    # app/gemini_keys.py. Order matters: the primary key above goes first.
    GEMINI_EXTRA_KEYS: list = [
        k.strip() for k in os.getenv("GEMINI_API_KEYS", "").split(",") if k.strip()
    ]
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
    ANTHROPIC_API_KEY: str = os.getenv("ANTHROPIC_API_KEY", "")
    ANTHROPIC_MODEL: str = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-5")
    # A phrasing call that hangs must not hang the whole request.
    LLM_TIMEOUT_SECONDS: float = float(os.getenv("LLM_TIMEOUT_SECONDS", "8"))

    # Default region for a live AWS connection that doesn't name one. There is
    # no fallback to demo data any more — a live connector that cannot read the
    # account raises, because an error is recoverable and fiction is not.
    AWS_REGION: str = os.getenv("AWS_REGION", "us-east-1")

    # Live Azure scanning needs a service principal — the deployment's own
    # identity, the same way an AWS live connection is only as real as the
    # role its container can assume. azure-identity's EnvironmentCredential
    # reads AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET itself;
    # this flag only reports whether they're present, for the UI to show.
    AZURE_MODE: str = "live" if (
        os.getenv("AZURE_TENANT_ID") and os.getenv("AZURE_CLIENT_ID") and os.getenv("AZURE_CLIENT_SECRET")
    ) else "demo"

    # Live GCP scanning authenticates with google.auth.default(): a file named
    # by GOOGLE_APPLICATION_CREDENTIALS (mounted read-only in Docker), or
    # gcloud's application-default login when the API runs directly. Like
    # AZURE_MODE, this only reports whether a credential is configured; the
    # connector is what proves it works.
    GCP_MODE: str = "live" if (
        os.getenv("GOOGLE_APPLICATION_CREDENTIALS")
        or (Path.home() / ".config" / "gcloud" / "application_default_credentials.json").is_file()
    ) else "demo"

    # Origins allowed to call the API. "*" suits local development; a real
    # deployment sets CLARA_CORS_ORIGINS to the frontend's own origin.
    CORS_ORIGINS: list = os.getenv("CLARA_CORS_ORIGINS", "*").split(",")


settings = Settings()
