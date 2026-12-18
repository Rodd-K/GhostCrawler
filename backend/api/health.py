from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter

from backend.config import VERSION, settings

router = APIRouter(tags=["health"])


@router.get("/health")
def health():
    return {
        "status": "ok",
        "app": settings.app_name,
        "version": VERSION,
        "env": settings.env,
        "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
