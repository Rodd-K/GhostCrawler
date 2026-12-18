"""SQLAlchemy models."""
from __future__ import annotations

from datetime import date, datetime, timezone

from sqlalchemy import (
    JSON,
    Boolean,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

STATUS_NEEDS_REVIEW = "Needs review"
STATUS_VERIFIED = "Verified"
STATUS_ARCHIVED = "Archived"
REVIEW_STATUSES = (STATUS_NEEDS_REVIEW, STATUS_VERIFIED, STATUS_ARCHIVED)

SCAN_ACTIVE = ("queued", "running")


def utcnow() -> datetime:
    """Naive UTC timestamp (SQLite drops tzinfo; the API re-attaches 'Z')."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class Source(Base):
    __tablename__ = "sources"

    id: Mapped[int] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    description: Mapped[str] = mapped_column(String(255), default="")
    url: Mapped[str] = mapped_column(String(500), default="")
    # "ready" = a collector exists; "planned" = not implemented yet
    status: Mapped[str] = mapped_column(String(16), default="planned")


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"))
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued/running/completed/failed
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    records_seen: Mapped[int] = mapped_column(Integer, default=0)
    new_count: Mapped[int] = mapped_column(Integer, default=0)
    updated_count: Mapped[int] = mapped_column(Integer, default=0)
    skipped_count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    log: Mapped[list] = mapped_column(JSON, default=list)

    source: Mapped[Source] = relationship(lazy="joined")

    @property
    def source_name(self) -> str:
        return self.source.name


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("source_id", "external_id", name="uq_finding_source_external"),
        Index("ix_findings_published", "published_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"))
    external_id: Mapped[str] = mapped_column(String(64))  # e.g. CVE id
    title: Mapped[str] = mapped_column(String(500))
    type: Mapped[str] = mapped_column(String(40), default="Vulnerability")
    severity: Mapped[str] = mapped_column(String(10), default="Low")  # provisional
    status: Mapped[str] = mapped_column(String(20), default=STATUS_NEEDS_REVIEW)
    description: Mapped[str] = mapped_column(Text, default="")
    required_action: Mapped[str] = mapped_column(Text, default="")
    vendor: Mapped[str] = mapped_column(String(200), default="")
    product: Mapped[str] = mapped_column(String(200), default="")
    source_url: Mapped[str] = mapped_column(String(500), default="")
    published_at: Mapped[date | None] = mapped_column(Date, nullable=True)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    ransomware_use: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    evidence_sha256: Mapped[str] = mapped_column(String(64))
    raw: Mapped[str] = mapped_column(Text)  # canonical JSON of the source record

    source: Mapped[Source] = relationship(lazy="joined")
    indicators: Mapped[list["Indicator"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan", order_by="Indicator.id"
    )
    reviews: Mapped[list["Review"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan", order_by="Review.id.desc()"
    )

    @property
    def source_name(self) -> str:
        return self.source.name


class Indicator(Base):
    __tablename__ = "indicators"
    __table_args__ = (
        UniqueConstraint("finding_id", "type", "value", name="uq_indicator"),
        Index("ix_indicators_value", "type", "value"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    type: Mapped[str] = mapped_column(String(16))  # cve, ipv4, domain, url, md5, sha1, sha256
    value: Mapped[str] = mapped_column(String(2048))  # normalised, refanged
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    finding: Mapped[Finding] = relationship(back_populates="indicators")


class Review(Base):
    __tablename__ = "reviews"

    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    status: Mapped[str] = mapped_column(String(20))
    note: Mapped[str] = mapped_column(Text, default="")
    reviewer: Mapped[str] = mapped_column(String(80), default="analyst")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    finding: Mapped[Finding] = relationship(back_populates="reviews")
