"""Seed the source registry and clean up after crashes."""
from __future__ import annotations

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from backend.database.models import SCAN_ACTIVE, Scan, Source, utcnow

SOURCES = [
    ("cisa-kev", "CISA KEV", "Known Exploited Vulnerabilities catalogue",
     "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "ready"),
    ("urlhaus", "URLhaus", "Malicious URL intelligence (abuse.ch, auth key required)",
     "https://urlhaus.abuse.ch/", "planned"),
    ("threatfox", "ThreatFox", "Indicators of compromise (abuse.ch, auth key required)",
     "https://threatfox.abuse.ch/", "planned"),
    ("misp", "MISP feeds", "Threat intelligence sharing", "https://www.misp-project.org/feeds/", "planned"),
    ("cert-kenya", "CERT Kenya", "National cybersecurity updates", "", "planned"),
    ("vendor-advisories", "Vendor advisories", "Product security bulletins (RSS/Atom)", "", "planned"),
]


def seed_sources(db: Session) -> None:
    existing = {s.slug: s for s in db.scalars(select(Source))}
    for slug, name, desc, url, status in SOURCES:
        src = existing.get(slug)
        if src is None:
            db.add(Source(slug=slug, name=name, description=desc, url=url, status=status))
        else:  # keep registry text/status in sync with code
            src.name, src.description, src.url, src.status = name, desc, url, status
    db.commit()


def fail_stale_scans(db: Session) -> int:
    """Scans left queued/running by a previous process can never finish; mark them failed."""
    result = db.execute(
        update(Scan)
        .where(Scan.status.in_(SCAN_ACTIVE))
        .values(status="failed", finished_at=utcnow(), error="Interrupted by server restart")
    )
    db.commit()
    return result.rowcount or 0
