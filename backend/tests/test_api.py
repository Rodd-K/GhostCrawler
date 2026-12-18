def run_scan(client):
    r = client.post("/api/scans", json={"source": "cisa-kev"})
    assert r.status_code == 202, r.text
    # TestClient runs background tasks before returning, so the scan is finished now.
    return client.get(f"/api/scans/{r.json()['id']}").json()


def test_health(client):
    body = client.get("/api/health").json()
    assert body["status"] == "ok" and body["app"] == "GhostCrawl"


def test_sources_seeded_ready_first(client):
    srcs = client.get("/api/sources").json()
    assert srcs[0]["slug"] == "cisa-kev" and srcs[0]["status"] == "ready"
    assert {s["status"] for s in srcs[1:]} == {"planned"}


def test_empty_state(client):
    assert client.get("/api/findings").json()["total"] == 0
    stats = client.get("/api/stats").json()
    assert stats["findings_total"] == 0 and stats["last_scan"] is None


def test_scan_stores_findings_and_logs(client):
    scan = run_scan(client)
    assert scan["status"] == "completed"
    assert (scan["records_seen"], scan["new_count"], scan["skipped_count"]) == (4, 4, 2)
    assert scan["started_at"].endswith("Z") and scan["finished_at"].endswith("Z")
    assert [e["tag"] for e in scan["log"]][0] == "INIT" and scan["log"][-1]["tag"] == "DONE"
    assert client.get("/api/findings").json()["total"] == 4


def test_second_scan_is_idempotent(client):
    run_scan(client)
    again = run_scan(client)
    assert (again["new_count"], again["updated_count"]) == (0, 0)
    assert client.get("/api/findings").json()["total"] == 4


def test_findings_sorted_filtered_and_searched(client):
    run_scan(client)
    items = client.get("/api/findings").json()["items"]
    assert items[0]["external_id"] == "CVE-2023-34362"  # newest dateAdded first
    high = client.get("/api/findings", params={"severity": "High"}).json()
    assert high["total"] == 3
    hit = client.get("/api/findings", params={"q": "log4j"}).json()
    assert [i["external_id"] for i in hit["items"]] == ["CVE-2021-44228"]
    assert client.get("/api/findings", params={"q": "100%_nope"}).json()["total"] == 0
    page = client.get("/api/findings", params={"limit": 2, "offset": 3}).json()
    assert len(page["items"]) == 1 and page["total"] == 4


def test_invalid_filters_rejected(client):
    assert client.get("/api/findings", params={"severity": "Bogus"}).status_code == 422
    assert client.get("/api/findings", params={"limit": 0}).status_code == 422


def test_finding_detail(client):
    run_scan(client)
    fid = client.get("/api/findings", params={"q": "CVE-2021-44228"}).json()["items"][0]["id"]
    d = client.get(f"/api/findings/{fid}").json()
    assert d["vendor"] == "Apache" and d["ransomware_use"] is True
    assert [i["value"] for i in d["indicators"]] == ["CVE-2021-44228", "CVE-2021-45046"]
    assert len(d["evidence_sha256"]) == 64 and d["reviews"] == []
    assert client.get("/api/findings/99999").status_code == 404


def test_review_updates_status_and_history(client):
    run_scan(client)
    fid = client.get("/api/findings").json()["items"][0]["id"]
    r = client.post(f"/api/findings/{fid}/review", json={"status": "Verified", "note": "  checked  "})
    assert r.status_code == 200
    d = r.json()
    assert d["status"] == "Verified" and d["reviews"][0]["note"] == "checked"
    assert client.get("/api/stats").json()["needs_review"] == 3
    assert client.post(f"/api/findings/{fid}/review", json={"status": "Nope"}).status_code == 422


def test_review_survives_rescan(client):
    run_scan(client)
    fid = client.get("/api/findings").json()["items"][0]["id"]
    client.post(f"/api/findings/{fid}/review", json={"status": "Archived"})
    run_scan(client)
    assert client.get(f"/api/findings/{fid}").json()["status"] == "Archived"


def test_failed_scan_is_recorded_not_raised(client, feed):
    feed["url"] = "file:/definitely/not/here.json"
    scan = run_scan(client)
    assert scan["status"] == "failed" and "Cannot read local feed file" in scan["error"]
    assert scan["log"][-1]["tag"] == "ERROR"
    feed["url"] = "file:/definitely/not/here.json"
    assert run_scan(client)["status"] == "failed"  # a failed scan doesn't block the next one


def test_unknown_and_planned_sources(client):
    assert client.post("/api/scans", json={"source": "nope"}).status_code == 404
    assert client.post("/api/scans", json={"source": "urlhaus"}).status_code == 400


def test_scan_requires_json_body(client):
    assert client.post("/api/scans").status_code == 422  # blocks no-body cross-site POSTs


def test_busy_scan_returns_409(client):
    from backend.api.scans import ScanBusyError  # noqa: F401
    from backend.database.models import Scan
    from backend.main import app
    from backend.database.connection import get_db

    db = next(app.dependency_overrides[get_db]())
    db.add(Scan(source_id=1, status="running", log=[]))
    db.commit()
    assert client.post("/api/scans", json={"source": "cisa-kev"}).status_code == 409


def test_activity_and_stats_after_scan(client):
    run_scan(client)
    stats = client.get("/api/stats").json()
    assert stats["findings_total"] == 4 and stats["new_24h"] == 4
    assert stats["sources_ready"] == 1 and stats["last_scan"]["status"] == "completed"
    assert client.get("/api/activity").json()[0]["title"] == "Collection completed"


def test_security_headers(client):
    r = client.get("/api/health")
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"


def test_dashboard_is_served_and_inline_free(client):
    r = client.get("/")
    assert r.status_code == 200 and "GhostCrawl" in r.text
    assert client.get("/js/app.js").status_code == 200 and client.get("/css/style.css").status_code == 200
    # strict CSP: no inline style attributes, inline handlers or inline scripts
    import re
    assert not re.search(r'\sstyle="|\son\w+="|<script(?![^>]*\bsrc=)', r.text)
