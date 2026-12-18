"""Parse the CISA Known Exploited Vulnerabilities (KEV) JSON catalogue."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime

from backend.collectors.base import NormalizedFinding
from backend.intelligence.classifier import classify_kev
from backend.intelligence.indicators import Indicator, extract_indicators

KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def _parse_date(value) -> date | None:
    if not value:
        return None
    try:
        return datetime.strptime(str(value)[:10], "%Y-%m-%d").date()
    except ValueError:
        return None


def _clean(value, limit: int) -> str:
    return " ".join(str(value or "").split())[:limit]


def canonical_json(record: dict) -> str:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def parse_kev(payload: object, today: date | None = None) -> tuple[list[NormalizedFinding], int]:
    """Return (findings, skipped_count). Raises ValueError if the payload isn't a KEV catalogue."""
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("payload is not a KEV catalogue (missing 'vulnerabilities' list)")

    findings: list[NormalizedFinding] = []
    skipped = 0
    seen: set[str] = set()

    for rec in payload["vulnerabilities"]:
        cve = str(rec.get("cveID", "")).strip().upper() if isinstance(rec, dict) else ""
        if not _CVE_ID_RE.match(cve) or cve in seen:
            skipped += 1
            continue
        seen.add(cve)

        vendor = _clean(rec.get("vendorProject"), 200)
        product = _clean(rec.get("product"), 200)
        name = _clean(rec.get("vulnerabilityName"), 250)
        description = _clean(rec.get("shortDescription"), 4000)
        ransomware = str(rec.get("knownRansomwareCampaignUse", "")).strip().lower() == "known"
        added = _parse_date(rec.get("dateAdded"))

        title = f"{cve}: {name or f'{vendor} {product}'.strip()}"

        # Indicators: the CVE itself plus any other CVEs named in the description.
        # We deliberately do NOT mine domains/URLs here: KEV text and notes contain
        # vendor-advisory links and names like "ASP.NET" that are not indicators.
        indicators = [Indicator("cve", cve)]
        for ind in extract_indicators(description, types={"cve"}):
            if ind not in indicators:
                indicators.append(ind)

        raw = canonical_json(rec)
        findings.append(
            NormalizedFinding(
                external_id=cve,
                title=title[:500],
                type="Vulnerability",
                severity=classify_kev(ransomware_use=ransomware, date_added=added, today=today),
                description=description,
                required_action=_clean(rec.get("requiredAction"), 2000),
                vendor=vendor,
                product=product,
                source_url=KEV_CATALOG_URL,
                published_at=added,
                due_date=_parse_date(rec.get("dueDate")),
                ransomware_use=ransomware,
                raw=raw,
                evidence_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                indicators=indicators,
            )
        )
    return findings, skipped
