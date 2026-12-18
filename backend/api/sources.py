from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.database.connection import get_db
from backend.database.models import Source
from backend.schemas import SourceOut

router = APIRouter(tags=["sources"])


@router.get("/sources", response_model=list[SourceOut])
def list_sources(db: Session = Depends(get_db)):
    # "ready" sources first, then alphabetical
    return db.scalars(select(Source).order_by(Source.status.desc(), Source.name)).all()
