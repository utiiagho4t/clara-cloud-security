"""Authentication.

`has_connections` on the user payload is the part worth noting: the frontend
uses it to decide whether a signed-in analyst goes to onboarding or straight to
the Command Center. It is answered here, from the database, rather than guessed
on the client — a client that guesses wrong either hides a working console or
shows an empty one.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr
from sqlalchemy.orm import Session

from app import models
from app.connections import record
from app.core.database import get_db
from app.core.security import PasswordTooLong, create_access_token, hash_password, verify_password
from app.deps import get_current_user

router = APIRouter(prefix="/api/auth", tags=["auth"])


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str
    full_name: str | None = None


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


def _fail(code: str, message: str, status: int, field: str | None = None):
    payload = {"code": code, "message": message}
    if field:
        payload["field"] = field
    raise HTTPException(status_code=status, detail={"error": payload})


def user_payload(user: models.User, db: Session) -> dict:
    connected = (
        db.query(models.Connection)
        .filter(models.Connection.status != "disconnected")
        .count()
    )
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "has_connections": connected > 0,
    }


@router.post("/register")
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    if db.query(models.User).filter(models.User.email == payload.email).first():
        _fail("email_taken", "That email already has an account. Try signing in instead.", 409, "email")
    if len(payload.password) < 8:
        _fail("weak_password", "Use at least 8 characters.", 422, "password")

    try:
        hashed = hash_password(payload.password)
    except PasswordTooLong as exc:
        _fail("password_too_long", str(exc), 422, "password")

    user = models.User(
        email=payload.email,
        full_name=payload.full_name or payload.email.split("@")[0],
        hashed_password=hashed,
    )
    db.add(user)
    record(db, actor=user.email, action="auth.register", outcome="success", target=user.email)
    db.commit()
    db.refresh(user)

    return {
        "access_token": create_access_token({"sub": user.id}),
        "token_type": "bearer",
        "user": user_payload(user, db),
    }


@router.post("/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(models.User).filter(models.User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.hashed_password):
        # Deliberately identical for a wrong password and an unknown account, so
        # the response cannot be used to find out who has one.
        record(db, actor=payload.email, action="auth.login", outcome="failure")
        db.commit()
        _fail("invalid_credentials", "That email and password don't match an account.", 401)

    record(db, actor=user.email, action="auth.login", outcome="success")
    db.commit()
    return {
        "access_token": create_access_token({"sub": user.id}),
        "token_type": "bearer",
        "user": user_payload(user, db),
    }


@router.get("/me")
def me(user: models.User = Depends(get_current_user), db: Session = Depends(get_db)):
    return user_payload(user, db)
