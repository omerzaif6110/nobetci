import json
from pathlib import Path

import pytest

from nobetci.scanner.normalize import alert_to_finding, classify, normalize_alerts

FIXTURE = Path(__file__).parent / "fixtures" / "zap_alerts.json"
NOW = "2026-12-04T08:00:00Z"


@pytest.fixture
def alerts():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture
def findings(alerts):
    return normalize_alerts(alerts, now=NOW)


def by_type(findings, finding_type):
    return [f for f in findings if f.type == finding_type]


def test_total_after_dedup_and_false_positive(findings):
    # 14 uyarı: 1 yanlış pozitif atlanır, 4 tekrar birleşir -> 9 bulgu
    assert len(findings) == 9


def test_sqli_mapped(findings):
    (sqli,) = by_type(findings, "sqli")
    assert sqli.cwe == 89
    assert sqli.severity == "high"
    assert sqli.param == "q"
    assert sqli.attack == "'("
    assert sqli.evidence == "SQLITE_ERROR"
    assert sqli.first_seen == NOW
    assert sqli.verified is False


def test_header_alerts_are_site_wide(findings):
    headers = by_type(findings, "missing_headers")
    # CSP yok + Server sürüm sızıntısı + CSP zayıflığının iki ayrı alt türü
    assert sorted(f.plugin_id for f in headers) == ["10036", "10038", "10055", "10055"]


def test_csp_weakness_subtypes_kept_apart(findings):
    titles = sorted(f.title for f in findings if f.plugin_id == "10055")
    assert titles == ["CSP: script-src unsafe-eval", "CSP: script-src unsafe-inline"]


def test_cors_dedup(findings):
    (cors,) = by_type(findings, "cors")
    assert cors.url == "http://127.0.0.1:8080/api/Products"  # ilk görülen kalır
    assert "Access-Control-Allow-Origin" in cors.evidence


def test_directory_browsing(findings):
    (exposure,) = by_type(findings, "sensitive_exposure")
    assert exposure.url.endswith("/ftp/")
    assert exposure.cwe == 548


def test_open_redirect(findings):
    (redirect,) = by_type(findings, "open_redirect")
    assert redirect.param == "to"
    assert redirect.severity == "high"


def test_unknown_goes_to_manual_review(findings):
    # İki farklı sayfada görülse de tek bulgu
    (unknown,) = by_type(findings, "unknown")
    assert unknown.title == "Modern Web Application"
    assert unknown.cwe is None       # ZAP'te -1
    assert unknown.severity == "info"


def test_false_positive_skipped(findings):
    assert all(f.plugin_id != "10027" for f in findings)


def test_ids_stable_between_runs(alerts):
    first = [f.id for f in normalize_alerts(alerts, now=NOW)]
    second = [f.id for f in normalize_alerts(alerts, now="2027-01-01T00:00:00Z")]
    assert first == second


def test_accepts_plain_list(alerts):
    assert len(normalize_alerts(alerts["alerts"], now=NOW)) == 9


def test_classify_falls_back_to_cwe():
    assert classify("99999", 639) == "broken_access"
    assert classify("99999", 89) == "sqli"
    assert classify("99999", None) == "unknown"
    assert classify("40018", None) == "sqli"   # kural numarası önceliklidir


def test_sqli_same_param_different_payload_is_one_finding():
    base = {"pluginId": "40018", "cweid": "89", "risk": "High", "method": "GET", "param": "q"}
    a = alert_to_finding({**base, "url": "http://127.0.0.1:8080/s?q=%27", "attack": "'"}, now=NOW)
    b = alert_to_finding({**base, "url": "http://127.0.0.1:8080/s?q=%27%28", "attack": "'("}, now=NOW)
    assert a.id == b.id


def test_long_evidence_truncated():
    alert = {"pluginId": "10038", "cweid": "693", "risk": "Medium", "url": "http://localhost/", "evidence": "x" * 500}
    assert len(alert_to_finding(alert, now=NOW).evidence) == 200


def test_missing_fields_have_safe_defaults():
    finding = alert_to_finding({"url": "http://localhost/"}, now=NOW)
    assert finding.type == "unknown"
    assert finding.method == "GET"
    assert finding.severity == "info"
