from backend.intelligence.indicators import Indicator, defang, extract_indicators, refang


def kinds(text, types=None):
    return [(i.type, i.value) for i in extract_indicators(text, types)]


def test_refang_common_patterns():
    assert refang("hxxps://evil[.]example[.]com/a") == "https://evil.example.com/a"
    assert refang("1[.]2[.]3[.]4") == "1.2.3.4"
    assert refang("evil(.)com and foo[dot]org") == "evil.com and foo.org"


def test_defang_for_display():
    assert defang("url", "http://evil.example.com/x") == "hxxp://evil[.]example[.]com/x"
    assert defang("domain", "evil.com") == "evil[.]com"
    assert defang("ipv4", "8.8.8.8") == "8[.]8[.]8[.]8"
    assert defang("cve", "CVE-2024-0001") == "CVE-2024-0001"


def test_cve_case_insensitive_normalised_and_deduped():
    assert kinds("cve-2021-44228 and CVE-2021-44228 plus CVE-2021-45046") == [
        ("cve", "CVE-2021-44228"),
        ("cve", "CVE-2021-45046"),
    ]


def test_defanged_url_and_its_host_are_extracted():
    out = kinds("C2 at hxxps://Evil[.]Example/path/a.php?x=1.")
    assert ("url", "https://evil.example/path/a.php?x=1") in out
    assert ("domain", "evil.example") in out


def test_public_ip_extracted_private_and_reserved_skipped():
    out = kinds("seen 8.8.4.4, 192.168.1.10, 10.0.0.1, 127.0.0.1, 224.0.0.1, 999.1.1.1", {"ipv4"})
    assert out == [("ipv4", "8.8.4.4")]


def test_version_numbers_are_not_ips():
    assert kinds("fixed in v1.2.3.4 and version 8.8.8.8 and build 10.0.19041.1234", {"ipv4"}) == []


def test_file_names_are_not_domains():
    assert kinds("dropper payload.exe loads config.php via node.js and readme.txt", {"domain"}) == []
    assert kinds("beacons to update-check.example.net", {"domain"}) == [("domain", "update-check.example.net")]


def test_hashes_by_length():
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    out = kinds(f"{md5} {sha1} {sha256.upper()}", {"md5", "sha1", "sha256"})
    assert out == [("md5", md5), ("sha1", sha1), ("sha256", sha256)]


def test_long_hex_run_is_not_split_into_hashes():
    assert kinds("a" * 70 + "1", {"md5", "sha1", "sha256"}) == []


def test_type_filter():
    assert kinds("CVE-2024-1111 at 8.8.8.8", {"cve"}) == [("cve", "CVE-2024-1111")]


def test_empty_and_none():
    assert extract_indicators("") == []
    assert extract_indicators(None) == []  # type: ignore[arg-type]
