"""GhostCrawl FastAPI application.

Run from the project root:  uvicorn backend.main:app --reload
"""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles

from backend.api import findings, health, scans, sources, stats
from backend.config import FRONTEND_DIR, VERSION, settings
from backend.database.connection import SessionLocal, init_db
from backend.services.seed import fail_stale_scans, seed_sources

# The dashboard only loads its own files, so lock the browser down accordingly.
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)
DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")  # Swagger UI needs a CDN + inline script


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    with SessionLocal() as db:
        seed_sources(db)
        fail_stale_scans(db)
    yield


app = FastAPI(title=settings.app_name, version=VERSION, lifespan=lifespan)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if not request.url.path.startswith(DOCS_PATHS):
        response.headers.setdefault("Content-Security-Policy", CSP)
        response.headers.setdefault("X-Frame-Options", "DENY")
    if request.url.path.startswith("/api"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


for module in (health, sources, scans, findings, stats):
    app.include_router(module.router, prefix="/api")

# Must be last: serves the dashboard at "/" and its css/js assets.
app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")
