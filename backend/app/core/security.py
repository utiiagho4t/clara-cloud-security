"""Password hashing and tokens.

This used to go through passlib's bcrypt handler, which broke the build once
already: passlib probes the backend at import time, and newer bcrypt releases
raise on the 72-byte limit during that probe, so the app failed to start with
an error that had nothing to do with any real password. Using the bcrypt
library directly removes the fragile pair — one dependency, doing one thing,
with the 72-byte limit handled here where it can produce a message a person can
act on.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import bcrypt
from jose import JWTError, jwt

from app.core.config import settings

#: bcrypt silently truncates anything longer, which would mean two different
#: passwords authenticating the same account. Rejected at the edge instead.
MAX_PASSWORD_BYTES = 72


class PasswordTooLong(ValueError):
    pass


def hash_password(password: str) -> str:
    raw = password.encode("utf-8")
    if len(raw) > MAX_PASSWORD_BYTES:
        raise PasswordTooLong(
            f"Passwords are limited to {MAX_PASSWORD_BYTES} bytes; that one is {len(raw)}."
        )
    return bcrypt.hashpw(raw, bcrypt.gensalt()).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    raw = plain.encode("utf-8")
    if len(raw) > MAX_PASSWORD_BYTES:
        return False
    try:
        return bcrypt.checkpw(raw, hashed.encode("utf-8"))
    except ValueError:
        # A malformed stored hash is a failed login, never a crash.
        return False


def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    payload = data.copy()
    expiry = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    payload.update({"exp": expiry})
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_access_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    except JWTError:
        return None
