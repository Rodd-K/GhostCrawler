"""Provisional severity heuristics.

These are review-priority hints for an analyst, NOT a verdict. Every record in the
CISA KEV catalogue is already known to be exploited; we only rank how urgently a
human should look.
"""
from __future__ import annotations

from datetime import date

RECENT_DAYS = 30


def classify_kev(*, ransomware_use: bool, date_added: date | None, today: date | None = None) -> str:
    today = today or date.today()
    if ransomware_use:
        return "High"
    if date_added and 0 <= (today - date_added).days <= RECENT_DAYS:
        return "Medium"
    return "Low"
