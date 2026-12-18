"""Application configuration, loaded from environment variables / .env."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = ROOT / "frontend"
VERSION = "0.2.0"

load_dotenv(ROOT / ".env")

CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)


@dataclass(frozen=True)
class Settings:
    app_name: str
    env: str
    host: str
    port: int
    database_url: str
    kev_feed_url: str
    user_agent: str
    http_timeout: float
    max_feed_bytes: int


def load_settings() -> Settings:
    default_db = "sqlite:///" + (ROOT / "data" / "ghostcrawl.db").as_posix()
    return Settings(
        app_name=os.getenv("APP_NAME", "GhostCrawl"),
        env=os.getenv("APP_ENV", "development"),
        host=os.getenv("APP_HOST", "127.0.0.1"),
        port=int(os.getenv("APP_PORT", "8000")),
        database_url=os.getenv("DATABASE_URL", default_db),
        # May also be "file:path/to/feed.json" (relative to project root) for offline work.
        kev_feed_url=os.getenv("KEV_FEED_URL", CISA_KEV_URL),
        # Identify yourself to feed operators. Put a real contact in .env.
        user_agent=os.getenv(
            "COLLECTOR_USER_AGENT",
            f"GhostCrawl/{VERSION} (defensive threat-intel research; set COLLECTOR_USER_AGENT)",
        ),
        http_timeout=float(os.getenv("HTTP_TIMEOUT", "30")),
        max_feed_bytes=int(os.getenv("MAX_FEED_BYTES", str(25 * 1024 * 1024))),
    )


settings = load_settings()
