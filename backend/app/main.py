from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.database.base import Base
from app.database.session import SessionLocal, engine
from app.middleware.security import SecurityHeadersAndRateLimitMiddleware
import app.models  # noqa: F401
from app.services.seed_service import seed_demo_data


logger = logging.getLogger("clearshield")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        Base.metadata.create_all(bind=engine)
    except Exception:
        logger.warning("Database create_all skipped or raced during startup", exc_info=True)
    db = SessionLocal()
    try:
        seed_demo_data(db)
    except IntegrityError:
        db.rollback()
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="ClearShield Secure Financial & Tax Compliance API",
        version="1.0.0",
        description=(
            "Production-inspired multi-tenant financial SaaS security platform with server-side "
            "sessions, TOTP MFA, RBAC, GST compliance simulation, SOC monitoring, and local cloud posture checks."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.trusted_hosts_list)
    app.add_middleware(SecurityHeadersAndRateLimitMiddleware)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError):
        safe_errors = [
            {"loc": err.get("loc"), "msg": err.get("msg"), "type": err.get("type")}
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={"detail": "Input validation failed", "errors": safe_errors},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception):
        if isinstance(exc, HTTPException):
            raise exc
        logger.exception("Unhandled application error")
        return JSONResponse(
            status_code=500,
            content={"detail": "An internal error occurred. Incident has been logged."},
        )

    @app.get("/health", tags=["Health"])
    def health_check():
        return {"status": "ok", "service": "ClearShield API", "version": "1.0.0"}

    app.include_router(api_router, prefix=settings.API_V1_PREFIX)
    return app


app = create_app()
