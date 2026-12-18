"""Pydantic request/response models."""
from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, PlainSerializer


def _as_utc(dt: datetime) -> str:
    return dt.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")


UtcDatetime = Annotated[datetime, PlainSerializer(_as_utc, return_type=str, when_used="json")]


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class SourceOut(ORM):
    id: int
    slug: str
    name: str
    description: str
    url: str
    status: str


class LogEntry(BaseModel):
    t: str
    tag: str
    msg: str


class ScanOut(ORM):
    id: int
    source_name: str
    status: str
    created_at: UtcDatetime
    started_at: UtcDatetime | None
    finished_at: UtcDatetime | None
    records_seen: int
    new_count: int
    updated_count: int
    skipped_count: int
    error: str | None
    log: list[LogEntry]


class ScanCreate(BaseModel):
    source: str = Field(default="cisa-kev", max_length=64)


class IndicatorOut(ORM):
    type: str
    value: str


class ReviewOut(ORM):
    id: int
    status: str
    note: str
    reviewer: str
    created_at: UtcDatetime


class FindingOut(ORM):
    id: int
    external_id: str
    title: str
    type: str
    severity: str
    status: str
    source_name: str
    published_at: date | None
    first_seen: UtcDatetime


class FindingDetail(FindingOut):
    description: str
    required_action: str
    vendor: str
    product: str
    source_url: str
    due_date: date | None
    ransomware_use: bool
    last_seen: UtcDatetime
    evidence_sha256: str
    indicators: list[IndicatorOut]
    reviews: list[ReviewOut]


class FindingList(BaseModel):
    items: list[FindingOut]
    total: int
    limit: int
    offset: int


class ReviewIn(BaseModel):
    status: Literal["Needs review", "Verified", "Archived"]
    note: str = Field(default="", max_length=2000)


class StatsOut(BaseModel):
    sources_total: int
    sources_ready: int
    findings_total: int
    new_24h: int
    needs_review: int
    high_severity: int
    last_scan: ScanOut | None


class ActivityOut(BaseModel):
    title: str
    meta: str
    at: UtcDatetime
