"""CISA Known Exploited Vulnerabilities collector (public JSON feed, no API key)."""
from __future__ import annotations

import json
from pathlib import Path

import httpx

from backend.collectors.base import BaseCollector, CollectionResult, CollectorError, LogFn
from backend.config import ROOT
from backend.parsers.kev import parse_kev


class CisaKevCollector(BaseCollector):
    slug = "cisa-kev"

    def __init__(self, feed_url: str, user_agent: str, timeout: float, max_bytes: int):
        self.feed_url = feed_url
        self.user_agent = user_agent
        self.timeout = timeout
        self.max_bytes = max_bytes

    # -- fetching ---------------------------------------------------------
    def _read_local(self) -> bytes:
        path = Path(self.feed_url.removeprefix("file:").removeprefix("//"))
        if not path.is_absolute():
            path = ROOT / path
        try:
            return path.read_bytes()
        except OSError as exc:
            raise CollectorError(f"Cannot read local feed file {path}: {exc.strerror or exc}") from exc

    def _download(self) -> bytes:
        headers = {"User-Agent": self.user_agent, "Accept": "application/json"}
        try:
            with httpx.Client(timeout=self.timeout, headers=headers, follow_redirects=True) as client:
                with client.stream("GET", self.feed_url) as resp:
                    resp.raise_for_status()
                    chunks, size = [], 0
                    for chunk in resp.iter_bytes():
                        size += len(chunk)
                        if size > self.max_bytes:
                            raise CollectorError(f"Feed larger than {self.max_bytes} bytes; aborting")
                        chunks.append(chunk)
                    return b"".join(chunks)
        except httpx.HTTPStatusError as exc:
            raise CollectorError(f"Feed returned HTTP {exc.response.status_code}") from exc
        except httpx.HTTPError as exc:
            raise CollectorError(f"Could not reach feed ({type(exc).__name__}): {exc}") from exc

    # -- main -------------------------------------------------------------
    def collect(self, log: LogFn) -> CollectionResult:
        local = self.feed_url.startswith("file:")
        log("FETCH", f"Reading local feed {self.feed_url}" if local else f"GET {self.feed_url}")
        body = self._read_local() if local else self._download()
        log("FETCH", f"Received {len(body):,} bytes")

        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise CollectorError(f"Feed is not valid JSON: {exc}") from exc
        try:
            findings, skipped = parse_kev(payload)
        except ValueError as exc:
            raise CollectorError(str(exc)) from exc

        version = payload.get("catalogVersion", "unknown")
        log("PARSE", f"{len(findings)} records parsed (catalog {version}), {skipped} skipped as malformed")
        return CollectionResult(findings=findings, skipped=skipped)
