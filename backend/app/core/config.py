from functools import lru_cache
import secrets
from typing import List

from cryptography.fernet import Fernet
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


def _ephemeral_secret() -> str:
    return secrets.token_hex(32)


def _ephemeral_fernet_key() -> str:
    return Fernet.generate_key().decode("ascii")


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

    @property
    def allowed_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",") if origin.strip()]

    @property
    def trusted_hosts_list(self) -> List[str]:
        return [host.strip() for host in self.TRUSTED_HOSTS.split(",") if host.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
