from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.api.scans import get_collectors
from backend.collectors.cisa_kev import CisaKevCollector
from backend.database.connection import get_db, get_session_factory, init_db, make_engine
from backend.main import app
from backend.services.seed import seed_sources

FIXTURE = Path(__file__).parent / "fixtures" / "kev_sample.json"


@pytest.fixture
def feed():
    """Mutable holder so a test can repoint the collector (e.g. to a missing file)."""
    return {"url": f"file:{FIXTURE}"}


@pytest.fixture
def client(feed):
    engine = make_engine("sqlite://")
    init_db(engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    with factory() as db:
        seed_sources(db)

    def _db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _db
    app.dependency_overrides[get_session_factory] = lambda: factory
    app.dependency_overrides[get_collectors] = lambda: {
        "cisa-kev": CisaKevCollector(feed["url"], "pytest", 5.0, 1_000_000)
    }
    # No `with`: skip the lifespan so the real data/ghostcrawl.db is never touched.
    yield TestClient(app)
    app.dependency_overrides.clear()
    engine.dispose()
