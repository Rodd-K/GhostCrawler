from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from backend.collectors.base import BaseCollector
from backend.collectors.cisa_kev import CisaKevCollector
from backend.config import settings
from backend.database.connection import get_db, get_session_factory
from backend.database.models import Scan, Source
from backend.schemas import ScanCreate, ScanOut
from backend.services.collection_service import ScanBusyError, create_scan, run_scan

router = APIRouter(tags=["scans"])


def get_collectors() -> dict[str, BaseCollector]:
    """Registry of implemented collectors (overridden in tests)."""
    return {
        "cisa-kev": CisaKevCollector(
            feed_url=settings.kev_feed_url,
            user_agent=settings.user_agent,
            timeout=settings.http_timeout,
            max_bytes=settings.max_feed_bytes,
        )
    }


@router.post("/scans", response_model=ScanOut, status_code=202)
def start_scan(
    body: ScanCreate,
    background: BackgroundTasks,
    db: Session = Depends(get_db),
    session_factory: sessionmaker = Depends(get_session_factory),
    collectors: dict[str, BaseCollector] = Depends(get_collectors),
):
    source = db.scalar(select(Source).where(Source.slug == body.source))
    if source is None:
        raise HTTPException(404, f"Unknown source '{body.source}'")
    collector = collectors.get(source.slug)
    if collector is None:
        raise HTTPException(400, f"{source.name} has no collector yet (status: {source.status})")
    try:
        scan = create_scan(db, source)
    except ScanBusyError as exc:
        raise HTTPException(409, str(exc)) from exc
    background.add_task(run_scan, scan.id, session_factory, collector)
    return scan


@router.get("/scans", response_model=list[ScanOut])
def list_scans(limit: int = Query(20, ge=1, le=100), db: Session = Depends(get_db)):
    return db.scalars(select(Scan).order_by(Scan.id.desc()).limit(limit)).all()


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(404, "Scan not found")
    return scan
