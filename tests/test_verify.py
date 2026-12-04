"""Doğrulama testleri.

tests/fixtures/http_lab.json, canlı lab'a yapılan doğrulama sırasında kaydedilen gerçek
yanıtlardır (lab'ın sertleştirilmiş hâli). Sertleştirme öncesi (Faz 3) davranışlar
testlerin içinde ayrıca tanımlanmıştır.
"""

import json
from pathlib import Path

import pytest
import requests
from requests.adapters import BaseAdapter

from nobetci.config import ScopeError, load_config
from nobetci.models import Finding
from nobetci.verify import (
    CANARY_HOST,
    parse_csp,
    run_verifier,
    status_of,
    verify_all,
    with_param,
)

LAB = json.loads((Path(__file__).parent / "fixtures" / "http_lab.json").read_text(encoding="utf-8"))
BASE = "http://127.0.0.1:8080"

# Sertleştirme öncesi lab davranışı (Faz 3'te elle doğrulanmıştı)
FAZ3 = {
    "GET http://127.0.0.1:8080/ftp/": {
        "status": 200, "headers": {"Content-Type": "text/html; charset=utf-8"},
        "body": "<html><head><title>listing directory /ftp/</title></head><body>...</body></html>",
    },
    "GET http://127.0.0.1:8080/ftp/incident-support.kdbx": {
        "status": 200, "headers": {"Content-Type": "application/octet-stream"},
        "body": "\x03\xd9\xa2\x9a" + "x" * 100,
    },
    "GET http://127.0.0.1:8080/redirect?to=https%3A%2F%2Fnobetci-test.invalid%2F%3Fx%3Dhttps%3A%2F%2Fgithub.com%2Fjuice-shop%2Fjuice-shop": {
        "status": 302, "headers": {"Location": "https://nobetci-test.invalid/?x=https://github.com/juice-shop/juice-shop"},
        "body": "Found.",
    },
    "GET http://127.0.0.1:8080/api/Products [origin]": {
        "status": 200, "headers": {"Content-Type": "application/json", "Access-Control-Allow-Origin": "*"},
        "body": '{"status":"success","data":[]}',
    },
}


class FakeHTTP(BaseAdapter):
    """Kayıtlı yanıtları geri oynatır; tanımsız adres için 404 döner."""

    def __init__(self, responses):
        super().__init__()
        self.responses = responses
        self.sent = []

    def send(self, request, **kwargs):
        key = f"{request.method} {request.url}" + (" [origin]" if request.headers.get("Origin") else "")
        self.sent.append(key)
        data = self.responses.get(key, {"status": 404, "headers": {}, "body": ""})
        response = requests.Response()
        response.status_code = data["status"]
        response.reason = "TEST"
        response.headers.update(data["headers"])
        response._content = data["body"].encode("latin-1" if "kdbx" in key else "utf-8")
        response.encoding = "utf-8"
        response.url = request.url
        response.request = request
        return response

    def close(self):
        pass


class BrokenHTTP(BaseAdapter):
    def send(self, request, **kwargs):
        raise requests.ConnectionError("bağlantı reddedildi")

    def close(self):
        pass


@pytest.fixture
def cfg(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        'operator: "Test"\n'
        f'target: "{BASE}"\n'
        f'output_dir: "{tmp_path / "out"}"\n'
        "scope:\n  allowed_hosts: [127.0.0.1]\n"
        "verify:\n"
        '  unauth_api_paths: ["/api/Feedbacks", "/api/Users"]\n'
        '  sensitive_paths: ["/ftp/", "/ftp/incident-support.kdbx"]\n',
        encoding="utf-8",
    )
    return load_config(path)


def session_for(cfg, responses):
    adapter = FakeHTTP(responses)
    session = cfg.session()
    session.mount("http://", adapter)
    return session, adapter


def finding(**kw):
    data = dict(id="F-test", type="sqli", cwe=None, severity="medium", url=BASE + "/", method="GET",
                param="", evidence="", first_seen="2026-12-04T00:00:00Z")
    data.update(kw)
    return Finding(**data)


# --- Yardımcılar ------------------------------------------------------------

def test_with_param_replaces_value():
    assert with_param(BASE + "/s?q=elma&x=1", "q", "a'b") == BASE + "/s?x=1&q=a%27b"


def test_parse_csp():
    directives = parse_csp("default-src 'self'; script-src 'self' 'unsafe-inline'; upgrade-insecure-requests")
    assert directives["script-src"] == "'self' 'unsafe-inline'"
    assert directives["upgrade-insecure-requests"] == ""


# --- SQL enjeksiyonu --------------------------------------------------------

SQLI = dict(type="sqli", cwe=89, url=BASE + "/rest/products/search?q=elma%27", param="q", plugin_id="40018")


def test_sqli_verified_on_lab(cfg):
    session, adapter = session_for(cfg, LAB)
    outcome = run_verifier(finding(**SQLI), session)
    assert outcome.verified
    assert "SQLITE_ERROR" in outcome.note
    assert len(outcome.exchanges) == 2          # normal + tırnaklı istek kanıt olarak saklandı
    assert outcome.exchanges[1]["response"]["status"] == 500


def test_sqli_not_verified_when_fixed(cfg):
    fixed = dict(LAB)
    fixed[f"GET {BASE}/rest/products/search?q=nobetci%27"] = {"status": 200, "headers": {}, "body": '{"data":[]}'}
    session, _ = session_for(cfg, fixed)
    outcome = run_verifier(finding(**SQLI), session)
    assert not outcome.verified
    assert status_of(finding(verified=False, verify_note=outcome.note)) == "ELENDİ"


def test_sqli_post_needs_manual_review(cfg):
    session, adapter = session_for(cfg, LAB)
    outcome = run_verifier(finding(**{**SQLI, "method": "POST"}), session)
    assert not outcome.verified and "manuel" in outcome.note
    assert adapter.sent == []


# --- Güvenlik başlıkları ----------------------------------------------------

@pytest.mark.parametrize("title, expected", [
    ("CSP: script-src unsafe-inline", "script-src içinde 'unsafe-inline' var"),
    ("CSP: style-src unsafe-inline", "style-src içinde 'unsafe-inline' var"),
    ("CSP: script-src unsafe-eval", "'unsafe-eval' var"),
    ("CSP: Failure to Define Directive with No Fallback", "form-action"),
], ids=["script-unsafe-inline", "style-unsafe-inline", "script-unsafe-eval", "no-fallback"])
def test_csp_weaknesses_verified_on_lab(cfg, title, expected):
    session, _ = session_for(cfg, LAB)
    outcome = run_verifier(finding(type="missing_headers", url=BASE + "/ftp/", plugin_id="10055", title=title),
                           session)
    assert outcome.verified
    assert expected in outcome.note


def test_header_already_fixed_is_eliminated(cfg):
    session, _ = session_for(cfg, LAB)
    csp_missing = run_verifier(finding(type="missing_headers", url=BASE + "/ftp/", plugin_id="10038"), session)
    server_version = run_verifier(finding(type="missing_headers", url=BASE + "/ftp/", plugin_id="10036"), session)
    assert not csp_missing.verified            # lab'da CSP artık var
    assert not server_version.verified         # "Server: nginx" sürüm içermiyor


def test_unknown_header_rule_goes_to_manual(cfg):
    session, _ = session_for(cfg, LAB)
    outcome = run_verifier(finding(type="missing_headers", url=BASE + "/ftp/", plugin_id="99999"), session)
    assert status_of(finding(verify_note=outcome.note)) == "MANUEL"


# --- Açık yönlendirme -------------------------------------------------------

REDIRECT = dict(type="open_redirect", cwe=601, param="to", plugin_id="10028",
                url=BASE + "/redirect?to=https://github.com/juice-shop/juice-shop")


def test_redirect_false_positive_eliminated_on_lab(cfg):
    session, adapter = session_for(cfg, LAB)
    outcome = run_verifier(finding(**REDIRECT), session)
    assert not outcome.verified
    assert "406" in outcome.note and "403" in outcome.note
    assert len(adapter.sent) == 2              # yönlendirme hiç takip edilmedi


def test_redirect_allowlist_bypass_verified_before_hardening(cfg):
    session, _ = session_for(cfg, {**LAB, **FAZ3})
    outcome = run_verifier(finding(**REDIRECT), session)
    assert outcome.verified
    assert "izin listesi atlatma" in outcome.note
    assert CANARY_HOST in outcome.note


# --- CORS -------------------------------------------------------------------

def test_cors_wildcard_verified(cfg):
    session, _ = session_for(cfg, FAZ3)
    outcome = run_verifier(finding(type="cors", url=BASE + "/api/Products", plugin_id="10098"), session)
    assert outcome.verified and "*" in outcome.note
    assert outcome.exchanges[0]["request"]["headers"]["Origin"] == f"http://{CANARY_HOST}"


def test_cors_fixed_is_eliminated(cfg):
    session, _ = session_for(cfg, LAB)          # lab'da ACAO başlığı yok
    outcome = run_verifier(finding(type="cors", url=BASE + "/api/Products", plugin_id="10098"), session)
    assert not outcome.verified


# --- Hassas dosya / dizin ---------------------------------------------------

def test_exposure_blocked_on_lab(cfg):
    session, _ = session_for(cfg, LAB)
    outcome = run_verifier(finding(type="sensitive_exposure", url=BASE + "/ftp/"), session)
    assert not outcome.verified and "403" in outcome.note


def test_directory_listing_verified_before_hardening(cfg):
    session, _ = session_for(cfg, FAZ3)
    outcome = run_verifier(finding(type="sensitive_exposure", url=BASE + "/ftp/"), session)
    assert outcome.verified and "Dizin listesi" in outcome.note


def test_binary_file_content_is_not_stored(cfg):
    session, _ = session_for(cfg, FAZ3)
    outcome = run_verifier(finding(type="sensitive_exposure", url=BASE + "/ftp/incident-support.kdbx"), session)
    assert outcome.verified
    response = outcome.exchanges[0]["response"]
    assert response["body_excerpt"] is None     # parola veritabanının içeriği kanıta girmez
    assert len(response["body_sha256"]) == 64 and response["body_size"] == 104


# --- Yetkisiz veri ifşası ---------------------------------------------------

def test_unauthenticated_feedbacks_verified(cfg):
    session, _ = session_for(cfg, LAB)
    outcome = run_verifier(finding(type="broken_access", url=BASE + "/api/Feedbacks"), session)
    assert outcome.verified and "UserId" in outcome.note


def test_protected_api_is_eliminated(cfg):
    session, _ = session_for(cfg, LAB)
    outcome = run_verifier(finding(type="broken_access", url=BASE + "/api/Users"), session)
    assert not outcome.verified and "401" in outcome.note


# --- Genel davranış ---------------------------------------------------------

def test_unknown_type_is_manual(cfg):
    session, adapter = session_for(cfg, LAB)
    outcome = run_verifier(finding(type="unknown"), session)
    assert status_of(finding(verify_note=outcome.note)) == "MANUEL"
    assert adapter.sent == []


def test_network_error_does_not_crash(cfg):
    session = cfg.session()
    session.mount("http://", BrokenHTTP())
    outcome = run_verifier(finding(**SQLI), session)
    assert not outcome.verified and "başarısız" in outcome.note


def test_out_of_scope_finding_stops_with_scope_error(cfg):
    session, adapter = session_for(cfg, LAB)
    with pytest.raises(ScopeError):
        run_verifier(finding(type="cors", url="http://example.com/"), session)
    assert adapter.sent == []


def test_verify_all_with_probes(cfg):
    session, _ = session_for(cfg, LAB)
    findings = [finding(id="F-sqli", **SQLI), finding(id="F-redir", **REDIRECT)]
    updated, results = verify_all(cfg, findings, session=session)

    by_type = {f.type: f for f in updated}
    assert by_type["sqli"].verified
    assert not by_type["open_redirect"].verified
    # Ek kontrol: /api/Feedbacks doğrulandığı için bulgu olarak eklendi; /api/Users ve /ftp eklenmedi
    assert by_type["broken_access"].url == BASE + "/api/Feedbacks"
    assert len(updated) == 3
    # Temiz çıkan ek kontroller de sonuç dosyasında iz bırakır
    probes = [r for r in results.values() if r.get("probe")]
    assert len(probes) == 4 and sum(r["verified"] for r in probes) == 1


def test_verify_all_probe_before_hardening_adds_exposure(cfg):
    session, _ = session_for(cfg, {**LAB, **FAZ3})
    updated, _ = verify_all(cfg, [], session=session)
    assert sorted(f.title for f in updated) == [
        "Dizin listeleme", "Hassas dosya ifşası", "Kimlik doğrulamasız API erişimi"]
    assert all(f.verified and f.plugin_id == "nobetci-probe" for f in updated)
