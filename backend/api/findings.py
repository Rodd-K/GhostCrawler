from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from backend.database.connection import get_db
from backend.database.models import Finding, Review
from backend.schemas import FindingDetail, FindingList, ReviewIn

router = APIRouter(tags=["findings"])


def _like(term: str) -> str:
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@router.get("/findings", response_model=FindingList)
def list_findings(
    q: str = Query("", max_length=200),
    severity: Literal["", "High", "Medium", "Low"] = "",
    status: Literal["", "Needs review", "Verified", "Archived"] = "",
    limit: int = Query(25, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    conds = []
    if q.strip():
        pat = _like(q.strip())
        conds.append(
            or_(*(col.ilike(pat, escape="\\") for col in
                  (Finding.title, Finding.external_id, Finding.description, Finding.vendor, Finding.product)))
        )
    if severity:
        conds.append(Finding.severity == severity)
    if status:
        conds.append(Finding.status == status)

    total = db.scalar(select(func.count()).select_from(Finding).where(*conds)) or 0
    items = db.scalars(
        select(Finding)
        .where(*conds)
        .order_by(Finding.published_at.desc().nulls_last(), Finding.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return FindingList(items=items, total=total, limit=limit, offset=offset)


def _load(db: Session, finding_id: int) -> Finding:
    finding = db.scalar(
        select(Finding)
        .where(Finding.id == finding_id)
        .options(selectinload(Finding.indicators), selectinload(Finding.reviews))
    )
    if finding is None:
        raise HTTPException(404, "Finding not found")
    return finding


@router.get("/findings/{finding_id}", response_model=FindingDetail)
def get_finding(finding_id: int, db: Session = Depends(get_db)):
    return _load(db, finding_id)


@router.post("/findings/{finding_id}/review", response_model=FindingDetail)
def review_finding(finding_id: int, body: ReviewIn, db: Session = Depends(get_db)):
    finding = _load(db, finding_id)
    finding.status = body.status
    db.add(Review(finding_id=finding.id, status=body.status, note=body.note.strip()))
    db.commit()
    db.expire_all()  # the cached finding still holds its pre-commit (empty) reviews list
    return _load(db, finding_id)
