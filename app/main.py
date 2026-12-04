"""FastAPI application entrypoint for NHI Governance MVP."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.routes import router as api_router
from app.models.database import SessionLocal, init_db
from app.seed import seed_database


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite schema and seed demo NHIs on startup if database is empty."""
    if os.getenv("NHI_AUTO_SEED", "true").lower() == "true":
        init_db()
        with SessionLocal() as db:
            seed_database(db, force=False)
    yield


app = FastAPI(
    title="NHI Governance Platform MVP",
    description=(
        "Платформа инвентаризации, оценки рисков и управления жизненным циклом "
        "нечеловеческих идентичностей (NHI) в DevSecOps-контуре."
    ),
    version="0.1.0",
    lifespan=lifespan,
)

app.include_router(api_router)

STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/", include_in_schema=False)
def serve_ui() -> FileResponse:
    """Serve the NHI Governance dark-slate web interface."""
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/health", tags=["System"])
def healthcheck() -> dict[str, str]:
    """Liveness/readiness probe endpoint."""
    return {"status": "ok"}
