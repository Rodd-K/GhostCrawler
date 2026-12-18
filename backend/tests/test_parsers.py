import json
from datetime import date
from pathlib import Path

import pytest

from backend.intelligence.classifier import classify_kev
from backend.parsers.kev import parse_kev

FIXTURE = Path(__file__).parent / "fixtures" / "kev_sample.json"


@pytest.fixture
def payload():
    return json.loads(FIXTURE.read_text())


def test_parses_valid_and_skips_malformed(payload):
    findings, skipped = parse_kev(payload, today=date(2024, 1, 1))
    assert [f.external_id for f in findings] == [
        "CVE-2021-44228", "CVE-2017-0144", "CVE-2023-34362", "CVE-2019-0708",
    ]
    assert skipped == 2


def test_duplicate_ids_are_skipped(payload):
    payload["vulnerabilities"].append(dict(payload["vulnerabilities"][0]))
    findings, skipped = parse_kev(payload)
    assert len(findings) == 4 and skipped == 3


def test_fields_and_title(payload):
    f = parse_kev(payload)[0][0]
    assert f.vendor == "Apache" and f.product == "Log4j2"
    assert f.title == "CVE-2021-44228: Apache Log4j2 Remote Code Execution Vulnerability"
    assert f.published_at == date(2021, 12, 10) and f.due_date == date(2021, 12, 24)
    assert f.ransomware_use is True


def test_indicators_are_cves_only(payload):
    f = parse_kev(payload)[0][0]
    assert [(i.type, i.value) for i in f.indicators] == [
        ("cve", "CVE-2021-44228"), ("cve", "CVE-2021-45046"),
    ]  # no domain/url from "evil.example" or "ASP.NET"


def test_evidence_hash_is_stable_and_changes_with_content(payload):
    a = parse_kev(payload)[0][0]
    b = parse_kev(json.loads(json.dumps(payload)))[0][0]
    assert a.evidence_sha256 == b.evidence_sha256 and len(a.evidence_sha256) == 64
    payload["vulnerabilities"][0]["shortDescription"] += " changed"
    assert parse_kev(payload)[0][0].evidence_sha256 != a.evidence_sha256


@pytest.mark.parametrize("bad", [None, [], {}, {"vulnerabilities": "nope"}])
def test_rejects_non_kev_payload(bad):
    with pytest.raises(ValueError):
        parse_kev(bad)


def test_severity_rules():
    today = date(2024, 6, 30)
    assert classify_kev(ransomware_use=True, date_added=date(2010, 1, 1), today=today) == "High"
    assert classify_kev(ransomware_use=False, date_added=date(2024, 6, 10), today=today) == "Medium"
    assert classify_kev(ransomware_use=False, date_added=date(2024, 1, 1), today=today) == "Low"
    assert classify_kev(ransomware_use=False, date_added=None, today=today) == "Low"
