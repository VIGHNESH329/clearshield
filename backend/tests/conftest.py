from collections.abc import Generator
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Configure isolated test environment before importing app modules
TEST_DB_PATH = Path("./test_clearshield.db")
TEST_LOG_PATH = Path("./logs/test_security_events.jsonl")

os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB_PATH}"
os.environ["SECURITY_LOG_PATH"] = str(TEST_LOG_PATH)
os.environ["SIMULATED_STORAGE_ROOT"] = "./storage/test_uploads"
os.environ["AUTH_RATE_LIMIT_PER_MINUTE"] = "200"
os.environ["RATE_LIMIT_REQUESTS_PER_MINUTE"] = "500"

from app.core.config import get_settings  # noqa: E402

get_settings.cache_clear()

from app.database.base import Base  # noqa: E402
from app.database.session import SessionLocal, engine  # noqa: E402
from app.main import create_app  # noqa: E402
from app.middleware.security import rate_limiter  # noqa: E402
from app.services.seed_service import seed_demo_data  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def setup_test_db() -> Generator[None, None, None]:
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()
    if TEST_LOG_PATH.exists():
        TEST_LOG_PATH.unlink()

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_demo_data(db)
    finally:
        db.close()

    yield

    engine.dispose()
    if TEST_DB_PATH.exists():
        TEST_DB_PATH.unlink()
    if TEST_LOG_PATH.exists():
        TEST_LOG_PATH.unlink()


@pytest.fixture(autouse=True)
def reset_rate_limiter() -> Generator[None, None, None]:
    rate_limiter.reset()
    yield
    rate_limiter.reset()


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    app = create_app()
    with TestClient(app) as tc:
        yield tc
