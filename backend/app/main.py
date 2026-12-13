import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import models  # noqa: F401 — register models before create_all
from app.bootstrap import bootstrap
from app.core.config import settings
from app.core.database import Base, SessionLocal, engine
from app.routers import act, auth, brain, connections

Base.metadata.create_all(bind=engine)


@asynccontextmanager
async def lifespan(_: FastAPI):
    db = SessionLocal()
    try:
        bootstrap(db)
    finally:
        db.close()
    yield


logger = logging.getLogger("clara")

app = FastAPI(title=settings.APP_NAME, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(connections.router)
app.include_router(brain.router)
app.include_router(act.router)


@app.exception_handler(StarletteHTTPException)
def http_error(_, exc: StarletteHTTPException):
    """Every error leaves here in the shape contract 1 promises.

    Routers raise with an already-shaped detail; anything else — a 404 from the
    router table, a 401 from the auth dependency — gets wrapped here, so the UI
    never has to guess whether `detail` is a string or an object.
    """
    detail = exc.detail
    if isinstance(detail, dict) and "error" in detail:
        return JSONResponse(status_code=exc.status_code, content=detail)
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": _code_for(exc.status_code), "message": str(detail)}},
    )


@app.exception_handler(Exception)
def unhandled_error(_, exc: Exception):
    """Anything we didn't anticipate.

    A bare 500 tells the person at the screen nothing and tells whoever is
    reading the server log nothing about *which* 500 the user saw. So each one
    gets a short reference: the full traceback is logged against it, and the
    same reference goes back in the response. "It failed with a1b2c3d4" then
    finds the exact stack trace in the log.
    """
    reference = uuid.uuid4().hex[:8]
    # exc_info=exc, not logger.exception(): inside a handler the exception is
    # no longer "current", so sys.exc_info() is empty and the traceback is lost.
    logger.error("Unhandled error [%s]: %s", reference, exc, exc_info=exc)
    return JSONResponse(
        status_code=500,
        content={
            "error": {
                "code": "server_error",
                "message": (
                    f"Something broke on our side (reference {reference}). "
                    "The details are in the API server's log."
                ),
            }
        },
    )


@app.exception_handler(RequestValidationError)
def validation_error(_, exc: RequestValidationError):
    first = exc.errors()[0] if exc.errors() else {}
    field = ".".join(str(p) for p in first.get("loc", ())[1:]) or None
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "code": "invalid_request",
                "message": first.get("msg", "That request wasn't valid."),
                **({"field": field} if field else {}),
            }
        },
    )


def _code_for(status: int) -> str:
    return {
        400: "bad_request",
        401: "unauthenticated",
        403: "forbidden",
        404: "not_found",
        409: "conflict",
        422: "invalid_request",
        501: "not_implemented",
    }.get(status, "server_error")


@app.get("/api/health")
def health():
    return {"status": "ok", "app": settings.APP_NAME}
