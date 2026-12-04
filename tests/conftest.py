"""Pytest configuration and isolated in-memory SQLite fixtures."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Generator

# Disable lifespan auto-seed before importing app.main
os.environ["NHI_AUTO_SEED"] = "false"
os.environ["NHI_DATABASE_URL"] = "sqlite:///:memory:"

import httpx
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.models.database import Base, get_db
from app.seed import seed_database


class SyncASGIClient:
    """Synchronous test client backed by httpx.AsyncClient + ASGITransport (avoids anyio portal deadlocks)."""

    def __init__(self, asgi_app) -> None:
        self._app = asgi_app

    def request(self, method: str, url: str, **kwargs) -> httpx.Response:
        async def _send() -> httpx.Response:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self._app),
                base_url="http://testserver",
            ) as async_client:
                return await async_client.request(method, url, **kwargs)

        return asyncio.run(_send())

    def get(self, url: str, **kwargs) -> httpx.Response:
        return self.request("GET", url, **kwargs)

    def post(self, url: str, **kwargs) -> httpx.Response:
        return self.request("POST", url, **kwargs)


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Create a fresh in-memory SQLite database with StaticPool and seed demo data."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    with TestingSessionLocal() as db:
        seed_database(db, force=True)

    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def client(db_session: Session) -> Generator[SyncASGIClient, None, None]:
    """Isolated ASGI test client with overridden get_db dependency."""
    SessionFactory = sessionmaker(
        autocommit=False, autoflush=False, bind=db_session.get_bind()
    )

    def override_get_db() -> Generator[Session, None, None]:
        db = SessionFactory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    yield SyncASGIClient(app)
    app.dependency_overrides.clear()
