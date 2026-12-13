from functools import lru_cache
import os
import secrets
from typing import List

from cryptography.fernet import Fernet
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _ephemeral_secret() -> str:
    return secrets.token_hex(32)


def _ephemeral_fernet_key() -> str:
    return Fernet.generate_key().decode("ascii")


def _is_vercel_runtime() -> bool:
    return bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "ClearShield"
    APP_ENV: str = "development"
    DEBUG: bool = False
    API_V1_PREFIX: str = "/api/v1"

    DATABASE_URL: str = "sqlite:///./clearshield_local.db"

    SECRET_KEY: str = Field(default_factory=_ephemeral_secret)
    FIELD_ENCRYPTION_KEY: str = Field(default_factory=_ephemeral_fernet_key)

    SESSION_COOKIE_NAME: str = "clearshield_session"
    CSRF_COOKIE_NAME: str = "clearshield_csrf"
    SESSION_TTL_MINUTES: int = 60
    SESSION_ROTATE_ON_AUTH: bool = True
    COOKIE_SECURE: bool = False
    COOKIE_SAMESITE: str = "lax"

    ALLOWED_ORIGINS: str = "http://localhost:5173,http://localhost:8080,http://127.0.0.1:5173"
    TRUSTED_HOSTS: str = "localhost,127.0.0.1,testserver"

    RATE_LIMIT_REQUESTS_PER_MINUTE: int = 120
    AUTH_RATE_LIMIT_PER_MINUTE: int = 20
    LOCKOUT_THRESHOLD: int = 5
    LOCKOUT_DURATION_MINUTES: int = 15

    SECURITY_LOG_PATH: str = "logs/security_events.jsonl"
    SIMULATED_STORAGE_ROOT: str = "storage/uploads"

    @model_validator(mode="after")
    def _configure_runtime_defaults(self) -> "Settings":
        # Normalize standard Postgres URLs for SQLAlchemy + psycopg3
        if self.DATABASE_URL.startswith("postgres://"):
            self.DATABASE_URL = self.DATABASE_URL.replace("postgres://", "postgresql+psycopg://", 1)
        elif self.DATABASE_URL.startswith("postgresql://") and "+psycopg" not in self.DATABASE_URL:
            self.DATABASE_URL = self.DATABASE_URL.replace("postgresql://", "postgresql+psycopg://", 1)

        if _is_vercel_runtime():
            if "DATABASE_URL" not in os.environ:
                pg_url = os.environ.get("POSTGRES_URL") or os.environ.get("DATABASE_URL_POOLED")
                if pg_url:
                    if pg_url.startswith("postgres://"):
                        pg_url = pg_url.replace("postgres://", "postgresql+psycopg://", 1)
                    elif pg_url.startswith("postgresql://") and "+psycopg" not in pg_url:
                        pg_url = pg_url.replace("postgresql://", "postgresql+psycopg://", 1)
                    self.DATABASE_URL = pg_url
                else:
                    # Vercel serverless bundle dir is read-only; /tmp is writable per warm instance
                    self.DATABASE_URL = "sqlite:////tmp/clearshield_local.db"

            if "SECURITY_LOG_PATH" not in os.environ:
                self.SECURITY_LOG_PATH = "/tmp/clearshield/logs/security_events.jsonl"
            if "SIMULATED_STORAGE_ROOT" not in os.environ:
                self.SIMULATED_STORAGE_ROOT = "/tmp/clearshield/storage/uploads"
            if "COOKIE_SECURE" not in os.environ:
                self.COOKIE_SECURE = True

        return self

    @property
    def allowed_origins_list(self) -> List[str]:
        origins = [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",") if origin.strip()]
        for env_key in ("VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL"):
            host = os.environ.get(env_key, "").strip()
            if host:
                url = host if host.startswith("https://") else f"https://{host}"
                if url not in origins:
                    origins.append(url)
        return origins

    @property
    def trusted_hosts_list(self) -> List[str]:
        hosts = [host.strip() for host in self.TRUSTED_HOSTS.split(",") if host.strip()]
        if _is_vercel_runtime() and "*.vercel.app" not in hosts:
            hosts.append("*.vercel.app")
        for env_key in ("VERCEL_URL", "VERCEL_BRANCH_URL", "VERCEL_PROJECT_PRODUCTION_URL"):
            host = os.environ.get(env_key, "").strip().removeprefix("https://").removeprefix("http://")
            if host and host not in hosts:
                hosts.append(host)
        return hosts


@lru_cache
def get_settings() -> Settings:
    return Settings()
