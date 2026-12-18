"""Collector interface and the normalised record every collector produces."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import date
from typing import Callable

from backend.intelligence.indicators import Indicator

# log(tag, message) - tags: INIT FETCH PARSE STORE REVIEW DONE ERROR
LogFn = Callable[[str, str], None]


class CollectorError(Exception):
    """Expected collection failure (network, bad payload). Message is shown to the user."""


@dataclass
class NormalizedFinding:
    external_id: str
    title: str
    type: str
    severity: str
    description: str
    required_action: str
    vendor: str
    product: str
    source_url: str
    published_at: date | None
    due_date: date | None
    ransomware_use: bool
    raw: str  # canonical JSON of the original record
    evidence_sha256: str
    indicators: list[Indicator] = field(default_factory=list)


@dataclass
class CollectionResult:
    findings: list[NormalizedFinding]
    skipped: int = 0


class BaseCollector(ABC):
    slug: str

    @abstractmethod
    def collect(self, log: LogFn) -> CollectionResult:
        """Fetch + parse. Must raise CollectorError for expected failures."""
