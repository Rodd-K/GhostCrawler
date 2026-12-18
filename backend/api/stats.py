from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.database.connection import get_db
from backend.database.models import STATUS_NEEDS_REVIEW, Finding, Review, Scan, Source, utcnow
from backend.schemas import ActivityOut, StatsOut

router = APIRouter(tags=["stats"])


def _count(db: Session, *conds) -> int:
    return db.scalar(select(func.count()).select_from(Finding).where(*conds)) or 0


@router.get("/stats", response_model=StatsOut)
def stats(db: Session = Depends(get_db)):
    since = utcnow() - timedelta(hours=24)
    last_scan = db.scalar(select(Scan).order_by(Scan.id.desc()).limit(1))
    return StatsOut(
        sources_total=db.scalar(select(func.count()).select_from(Source)) or 0,
        sources_ready=db.scalar(select(func.count()).select_from(Source).where(Source.status == "ready")) or 0,
        findings_total=_count(db),
        new_24h=_count(db, Finding.first_seen >= since),
        needs_review=_count(db, Finding.status == STATUS_NEEDS_REVIEW),
        high_severity=_count(db, Finding.severity == "High", Finding.status == STATUS_NEEDS_REVIEW),
        last_scan=last_scan,
    )


@router.get("/activity", response_model=list[ActivityOut])
def activity(db: Session = Depends(get_db)):
    events: list[ActivityOut] = []
    for scan in db.scalars(select(Scan).order_by(Scan.id.desc()).limit(6)):
        when = scan.finished_at or scan.started_at or scan.created_at
        if scan.status == "completed":
            title, meta = "Collection completed", f"{scan.source_name} · {scan.new_count} new, {scan.updated_count} updated"
        elif scan.status == "failed":
            title, meta = "Collection failed", f"{scan.source_name} · {(scan.error or '')[:80]}"
        else:
            title, meta = "Collection running", scan.source_name
        events.append(ActivityOut(title=title, meta=meta, at=when))
    for rev in db.scalars(select(Review).order_by(Review.id.desc()).limit(6)):
        events.append(
            ActivityOut(title=f"Finding marked {rev.status.lower()}", meta=f"Analyst review · finding #{rev.finding_id}", at=rev.created_at)
        )
    events.sort(key=lambda e: e.at, reverse=True)
    return events[:6]
