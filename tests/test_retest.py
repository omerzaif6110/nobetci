"""Yeniden test (önce/sonra) testleri.

"Önce": tests/fixtures/http_lab.json (gerçek lab yanıtları).
"Sonra": aynı yanıtlar, CSP'ye nginx'te form-action 'self' eklenmiş hâliyle.
"""

import json
from pathlib import Path

import pytest
import requests
from requests.adapters import BaseAdapter

from nobetci.config import load_config
from nobetci.models import Finding
from nobetci.retest import RetestError, change_of, run_retest, summarize, to_document

BASE = "http://127.0.0.1:8080"
LAB = json.loads((Path(__file__).parent / "fixtures" / "http_lab.json").read_text(encoding="utf-8"))
HOME = {f"GET {BASE}/": {"status": 200, "headers": {"Content-Type": "text/html"}, "body": "<html>"}}


def with_form_action(responses):
    """nginx'e form-action 'self' eklendikten sonraki lab: tüm CSP başlıklarının sonuna eklenir."""
    after = json.loads(json.dumps(responses))
    for data in after.values():
        csp = data["headers"].get("Content-Security-Policy")
        if csp:
            data["headers"]["Content-Security-Policy"] = csp + "; form-action 'self'"
    return after


class FakeHTTP(BaseAdapter):
    def __init__(self, responses):
        super().__init__()
        self.responses = responses

    def send(self, request, **kwargs):
        data = self.responses.get(f"{request.method} {request.url}", {"status": 404, "headers": {}, "body": ""})
        response = requests.Response()
        response.status_code, response.reason = data["status"], "TEST"
        response.headers.update(data["headers"])
        response._content = data["body"].encode("utf-8")
        response.url, response.request = request.url, request
        return response

    def close(self):
        pass


class Down(BaseAdapter):
    def send(self, request, **kwargs):
        raise requests.ConnectionError("bağlantı reddedildi")

    def close(self):
        pass


@pytest.fixture
def cfg(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(f'operator: "x"\ntarget: "{BASE}"\nscope:\n  allowed_hosts: [127.0.0.1]\n', encoding="utf-8")
    return load_config(path)


def session(cfg, adapter):
    s = cfg.session()
    s.mount("http://", adapter)
    return s


def f(fid, ftype, url, verified, note="", **kw):
    kw.setdefault("param", "")
    return Finding(id=fid, type=ftype, cwe=None, severity="medium", url=url, method="GET",
                   evidence="", verified=verified, verify_note=note, **kw)


# Canlı lab'da "önce" durumu (Adım 3 sonucu)
BEFORE = [
    f("F-nofb", "missing_headers", BASE + "/ftp/", True, "default-src'ye düşmeyen yönergeler eksik: form-action.",
      param="", plugin_id="10055", title="CSP: Failure to Define Directive with No Fallback"),
    f("F-eval", "missing_headers", BASE + "/ftp/", True, "CSP script-src içinde 'unsafe-eval' var.",
      param="", plugin_id="10055", title="CSP: script-src unsafe-eval"),
    f("F-sqli", "sqli", BASE + "/rest/products/search?q=elma%27", True, "SQLITE_ERROR", param="q"),
    f("F-access", "broken_access", BASE + "/api/Feedbacks", True, "8 kayıt"),
    f("F-redir", "open_redirect", BASE + "/redirect?to=https://github.com/juice-shop/juice-shop", False,
      "Dış adrese yönlendirme yapılmadı", param="to"),
    f("F-manual", "unknown", BASE + "/", False, "Otomatik doğrulayıcı yok; manuel inceleme gerekli."),
]


def rows_by_id(rows):
    return {row.id: row for row in rows}


def test_form_action_fix_closes_only_that_finding(cfg):
    rows, _ = run_retest(cfg, BEFORE, session=session(cfg, FakeHTTP({**with_form_action(LAB), **HOME})))
    r = rows_by_id(rows)
    assert (r["F-nofb"].before, r["F-nofb"].after, r["F-nofb"].change) == ("AÇIK", "KAPALI", "KAPANDI")
    assert "form-action ve frame-ancestors tanımlı" in r["F-nofb"].note_after
    assert r["F-eval"].change == "HÂLÂ AÇIK"          # unsafe-eval nginx'te düzelmez
    assert r["F-sqli"].change == "HÂLÂ AÇIK"
    assert r["F-access"].change == "HÂLÂ AÇIK"
    assert r["F-redir"].change == "KAPALI"
    assert r["F-manual"].change == "MANUEL"


def test_nothing_changed(cfg):
    rows, _ = run_retest(cfg, BEFORE, session=session(cfg, FakeHTTP({**LAB, **HOME})))
    assert summarize(rows) == {"HÂLÂ AÇIK": 4, "KAPALI": 1, "MANUEL": 1}


def test_regression_is_reported(cfg):
    # Önce elenmiş yönlendirme, nginx engeli kaldırılınca yeniden açılırsa
    after = dict(LAB)
    after[f"GET {BASE}/redirect?to=https%3A%2F%2Fnobetci-test.invalid%2F"] = {
        "status": 302, "headers": {"Location": "https://nobetci-test.invalid/"}, "body": ""}
    rows, _ = run_retest(cfg, BEFORE, session=session(cfg, FakeHTTP({**after, **HOME})))
    assert rows_by_id(rows)["F-redir"].change == "YENİDEN AÇILDI"


def test_crashed_target_aborts_instead_of_false_fix(cfg):
    crashed = {**LAB, f"GET {BASE}/": {"status": 502, "headers": {}, "body": "Bad Gateway"}}
    with pytest.raises(RetestError, match="502"):
        run_retest(cfg, BEFORE, session=session(cfg, FakeHTTP(crashed)))


def test_unreachable_target_aborts(cfg):
    with pytest.raises(RetestError, match="ulaşılamadı"):
        run_retest(cfg, BEFORE, session=session(cfg, Down()))


def test_failed_request_is_unknown_not_closed():
    assert change_of("AÇIK", "BELİRSİZ") == "BELİRSİZ"


def test_document_for_report(cfg):
    rows, outcomes = run_retest(cfg, BEFORE, session=session(cfg, FakeHTTP({**with_form_action(LAB), **HOME})))
    doc = to_document(cfg, rows, outcomes)
    assert doc["target"] == BASE and doc["created_at"].endswith("Z")
    assert doc["summary"]["KAPANDI"] == 1
    assert {row["id"] for row in doc["rows"]} == {f.id for f in BEFORE}
    assert doc["outcomes"]["F-nofb"]["exchanges"]          # "sonra" kanıtı da saklanır
    json.dumps(doc, ensure_ascii=False)                    # JSON'a yazılabilir olmalı


def test_virtual_patch_is_blocked_not_fixed(cfg):
    # nginx geçici yaması tırnaklı aramayı 403 ile reddediyor: SQLi "kapandı" sayılmamalı
    patched = {**LAB, **HOME, f"GET {BASE}/rest/products/search?q=nobetci%27": {
        "status": 403, "headers": {"Content-Type": "text/html"}, "body": "<h1>403 Forbidden</h1>"}}
    rows, _ = run_retest(cfg, BEFORE, session=session(cfg, FakeHTTP(patched)))
    sqli = rows_by_id(rows)["F-sqli"]
    assert sqli.after == "KAPALI" and sqli.change == "ENGELLENDİ"
    assert "kök neden uygulamada" in sqli.note_after


def test_real_code_fix_is_closed(cfg):
    # Uygulama düzeltildiyse tırnaklı arama normal yanıt döner: bu gerçekten KAPANDI
    fixed = {**LAB, **HOME, f"GET {BASE}/rest/products/search?q=nobetci%27": {
        "status": 200, "headers": {"Content-Type": "application/json"}, "body": '{"data":[]}'}}
    rows, _ = run_retest(cfg, BEFORE, session=session(cfg, FakeHTTP(fixed)))
    assert rows_by_id(rows)["F-sqli"].change == "KAPANDI"


def test_403_is_a_real_fix_for_sensitive_paths(cfg):
    exposed = f("F-ftp", "sensitive_exposure", BASE + "/ftp/", True, "Dizin listesi")
    rows, _ = run_retest(cfg, [exposed], session=session(cfg, FakeHTTP({**LAB, **HOME})))
    assert rows[0].change == "KAPANDI"           # /ftp için 403 düzeltmenin kendisidir
