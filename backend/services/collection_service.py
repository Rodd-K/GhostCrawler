"""Runs a collector and stores its results (idempotent upsert)."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload, sessionmaker

from backend.collectors.base import BaseCollector, CollectorError, NormalizedFinding
from backend.database.models import SCAN_ACTIVE, Finding, Indicator, Scan, Source, utcnow

MAX_ERROR_LEN = 500


class ScanBusyError(Exception):
    pass


def create_scan(db: Session, source: Source) -> Scan:
    """Create a queued scan, refusing if another is already active."""
    if db.scalar(select(Scan.id).where(Scan.status.in_(SCAN_ACTIVE)).limit(1)) is not None:
        raise ScanBusyError("A scan is already running")
    scan = Scan(source_id=source.id, status="queued", log=[])
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def _upsert(db: Session, source: Source, items: list[NormalizedFinding]) -> tuple[int, int]:
    """Insert new findings, refresh changed ones. Analyst status is never overwritten."""
    now = utcnow()
    existing = {
        f.external_id: f
        for f in db.scalars(
            select(Finding).where(Finding.source_id == source.id).options(selectinload(Finding.indicators))
        )
    }
    new = updated = 0
    for n in items:
        f = existing.get(n.external_id)
        if f is None:
            f = Finding(
                source_id=source.id,
                external_id=n.external_id,
                first_seen=now,
                last_seen=now,
                evidence_sha256=n.evidence_sha256,
                raw=n.raw,
                title=n.title,
            )
            db.add(f)
            new += 1
            changed = True
        else:
            f.last_seen = now
            changed = f.evidence_sha256 != n.evidence_sha256
            if changed:
                updated += 1
        if changed:
            f.title, f.type, f.severity = n.title, n.type, n.severity
            f.description, f.required_action = n.description, n.required_action
            f.vendor, f.product, f.source_url = n.vendor, n.product, n.source_url
            f.published_at, f.due_date, f.ransomware_use = n.published_at, n.due_date, n.ransomware_use
            f.evidence_sha256, f.raw = n.evidence_sha256, n.raw
        have = {(i.type, i.value) for i in f.indicators}
        for ind in n.indicators:
            if (ind.type, ind.value) not in have:
                f.indicators.append(Indicator(type=ind.type, value=ind.value, first_seen=now))
    return new, updated


def run_scan(scan_id: int, session_factory: sessionmaker, collector: BaseCollector) -> None:
    """Background-task entry point. Opens its own session; never raises."""
    db = session_factory()
    try:
        scan = db.get(Scan, scan_id)
        if scan is None:
            return
        entries: list[dict] = []

        def log(tag: str, msg: str) -> None:
            entries.append({"t": utcnow().isoformat(timespec="seconds") + "Z", "tag": tag, "msg": msg})
            scan.log = list(entries)  # reassign so the JSON column registers the change

        scan.status, scan.started_at = "running", utcnow()
        log("INIT", f"Scan #{scan.id} started for {scan.source.name}")
        db.commit()

        try:
            result = collector.collect(log)
            scan.records_seen, scan.skipped_count = len(result.findings), result.skipped
            db.commit()
            new, updated = _upsert(db, scan.source, result.findings)
            scan.new_count, scan.updated_count = new, updated
            log("STORE", f"{new} new, {updated} updated, {len(result.findings) - new - updated} unchanged")
            if new:
                log("REVIEW", f"{new} new finding(s) queued for analyst review")
            log("DONE", "Scan completed")
            scan.status = "completed"
        except CollectorError as exc:
            db.rollback()
            _fail(db, scan_id, entries, str(exc))
            return
        except Exception as exc:  # unexpected bug: record it, keep the server alive
            db.rollback()
            _fail(db, scan_id, entries, f"Unexpected error: {type(exc).__name__}: {exc}")
            return

        scan.finished_at = utcnow()
        db.commit()
    finally:
        db.close()


def _fail(db: Session, scan_id: int, entries: list[dict], message: str) -> None:
    message = message[:MAX_ERROR_LEN]
    scan = db.get(Scan, scan_id)
    if scan is None:
        return
    entries.append({"t": utcnow().isoformat(timespec="seconds") + "Z", "tag": "ERROR", "msg": message})
    scan.log = list(entries)
    scan.status, scan.error, scan.finished_at = "failed", message, utcnow()
    db.commit()
