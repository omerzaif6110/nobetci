"""nginx sertleştirme önerisi testleri.

Gözlenen CSP, tests/fixtures/http_lab.json içindeki gerçek lab yanıtından alınır.
"""

import json
import re
from pathlib import Path

import pytest

from nobetci.models import Finding
from nobetci.remediation.nginx import (
    REDIRECT_PATTERN,
    SQLI_PATTERN,
    build_remedies,
    recommended_csp,
    render_conf,
)
from nobetci.verify import parse_csp

BASE = "http://127.0.0.1:8080"
LAB = json.loads((Path(__file__).parent / "fixtures" / "http_lab.json").read_text(encoding="utf-8"))
LAB_CSP = LAB[f"GET {BASE}/ftp/"]["headers"]["Content-Security-Policy"]


def f(fid, ftype, url, param="", plugin="", title="", note="", verified=True):
    return Finding(id=fid, type=ftype, cwe=None, severity="medium", url=url, method="GET", param=param,
                   evidence="", verified=verified, plugin_id=plugin, title=title, verify_note=note)


# Canlı lab'da doğrulanan bulguların aynısı
LIVE = [
    f("F-nofb", "missing_headers", BASE + "/ftp/", plugin="10055",
      title="CSP: Failure to Define Directive with No Fallback",
      note="default-src'ye düşmeyen yönergeler eksik: form-action."),
    f("F-sinl", "missing_headers", BASE + "/ftp/", plugin="10055", title="CSP: script-src unsafe-inline"),
    f("F-stinl", "missing_headers", BASE + "/ftp/", plugin="10055", title="CSP: style-src unsafe-inline"),
    f("F-eval", "missing_headers", BASE + "/ftp/", plugin="10055", title="CSP: script-src unsafe-eval"),
    f("F-sqli", "sqli", BASE + "/rest/products/search?q=elma%27", param="q"),
    f("F-access", "broken_access", BASE + "/api/Feedbacks"),
    f("F-manual", "unknown", BASE + "/"),
    f("F-old", "cors", BASE + "/api/Products", verified=False),
]
OBSERVED = {fid: {"Content-Security-Policy": LAB_CSP} for fid in ("F-nofb", "F-sinl", "F-stinl", "F-eval")}

# Sertleştirme öncesi (Faz 3) lab'da doğrulanan bulgular
FAZ3 = [
    f("F-cors", "cors", BASE + "/api/Products"),
    f("F-ftp", "sensitive_exposure", BASE + "/ftp/"),
    f("F-kdbx", "sensitive_exposure", BASE + "/ftp/incident-support.kdbx"),
    f("F-redir", "open_redirect", BASE + "/redirect?to=https://github.com/x", param="to"),
    f("F-server", "missing_headers", BASE + "/", plugin="10036", title="Server Leaks Version"),
    f("F-xfo", "missing_headers", BASE + "/", plugin="10020", title="Missing Anti-clickjacking Header"),
    f("F-nocsp", "missing_headers", BASE + "/", plugin="10038", title="CSP Header Not Set"),
]


def by_title(remedies, text):
    return next(r for r in remedies if text in r.title)


# --- CSP --------------------------------------------------------------------

def test_csp_findings_merge_into_one_remedy():
    remedies = build_remedies(LIVE, OBSERVED)
    csp = by_title(remedies, "CSP")
    assert csp.finding_ids == ["F-nofb", "F-sinl", "F-stinl", "F-eval"]
    assert sum("CSP" in r.title for r in remedies) == 1


def test_csp_keeps_observed_directives_and_adds_form_action():
    csp_line = by_title(build_remedies(LIVE, OBSERVED), "CSP").server_conf[0]
    value = re.search(r'Content-Security-Policy "(.*)" always;', csp_line).group(1)
    directives = parse_csp(value)
    assert directives["form-action"] == "'self'"
    # Gözlenen politikadaki her yönerge (Google Fonts izinleri dahil) aynen korunur
    for name, original in parse_csp(LAB_CSP).items():
        assert directives[name] == original
    assert "fonts.googleapis.com" in directives["style-src"]


def test_csp_with_unsafe_keywords_is_not_full_fix():
    csp = by_title(build_remedies(LIVE, OBSERVED), "CSP")
    assert not csp.fixes_fully
    assert "nonce" in csp.app_advice and "unsafe-eval" in csp.app_advice
    assert "Eksik yönerge (form-action) ise uygulamaya dokunmadan nginx'te tamamen kapanır." in csp.app_advice
    assert "ek işlem gerekmez" not in csp.app_advice    # çelişkili ifade olmamalı
    assert any("Report-Only" in line for line in csp.server_conf)
    assert "YERİNE" in csp.tradeoff


def test_only_missing_directive_is_full_fix():
    remedies = build_remedies(LIVE[:1], OBSERVED)
    csp = remedies[0]
    assert csp.fixes_fully
    assert not any("Report-Only" in line for line in csp.server_conf)


def test_recommended_csp_without_observed_policy():
    value = recommended_csp(None, [])
    assert {"default-src", "form-action", "frame-ancestors", "object-src"} <= set(parse_csp(value))


def test_recommended_csp_does_not_duplicate_existing_directive():
    value = recommended_csp("default-src 'self'; form-action 'none'", ["form-action"])
    assert value.count("form-action") == 1 and "form-action 'none'" in value


# --- Uygulama kaynaklı bulgular ---------------------------------------------

def test_sqli_is_virtual_patch_with_app_advice():
    sqli = by_title(build_remedies(LIVE, OBSERVED), "SQL")
    assert not sqli.fixes_fully
    assert "Parametreli" in sqli.app_advice
    assert "O'Reilly" in sqli.tradeoff
    assert sqli.http_conf[0] == 'map "$uri|$arg_q" $nobetci_sqli_1 {'
    assert sqli.server_conf == ["if ($nobetci_sqli_1) { return 403; }"]


@pytest.mark.parametrize("key, blocked", [
    ("/rest/products/search|nobetci%27", True),
    ("/rest/products/search|a%20or%201=1", True),
    ("/rest/products/search|x--", True),
    ("/rest/products/search|elma", False),
    ("/api/Products|%27", False),                    # başka yol etkilenmez
])
def test_sqli_map_regex(key, blocked):
    # map anahtarı "$uri|$arg_q" biçimindedir; desen nginx'teki gibi büyük/küçük harf duyarsız denenir
    line = by_title(build_remedies(LIVE, OBSERVED), "SQL").http_conf[2]
    regex = re.search(r'"~\*(.*)" 1;', line).group(1)
    assert bool(re.search(regex, key, re.IGNORECASE)) is blocked


def test_broken_access_rate_limit_only_on_that_path():
    access = by_title(build_remedies(LIVE, OBSERVED), "Yetkisiz")
    assert not access.fixes_fully
    assert "UserId" in access.app_advice and "veri minimizasyonu" in access.app_advice
    http = "\n".join(access.http_conf)
    assert 'default "";' in http                     # boş anahtar = sınır uygulanmaz
    assert '"/api/Feedbacks" $binary_remote_addr;' in http
    assert "limit_req_zone $nobetci_broken_access_2 zone=nobetci_api_2:10m rate=20r/m;" in http
    assert "limit_req_status 429;" in access.server_conf


def test_unverified_and_unknown_get_no_remedy():
    remedies = build_remedies(LIVE, OBSERVED)
    ids = {fid for r in remedies for fid in r.finding_ids}
    assert "F-old" not in ids and "F-manual" not in ids


# --- Sertleştirme öncesi bulgular -------------------------------------------

def test_faz3_findings_get_full_nginx_fixes():
    remedies = build_remedies(FAZ3)
    cors = by_title(remedies, "CORS")
    assert cors.fixes_fully and "proxy_hide_header Access-Control-Allow-Origin;" in cors.server_conf
    assert by_title(remedies, "/ftp/").server_conf == ["location ^~ /ftp/ { return 403; }"]
    assert by_title(remedies, ".kdbx").server_conf == ["location = /ftp/incident-support.kdbx { return 403; }"]
    assert by_title(remedies, "Server").http_conf == ["server_tokens off;"]
    assert 'add_header X-Frame-Options "SAMEORIGIN" always;' in by_title(remedies, "X-Frame").server_conf


def test_missing_csp_gets_baseline_policy():
    csp = by_title(build_remedies(FAZ3), "CSP")
    assert csp.fixes_fully
    assert "form-action 'self'" in csp.server_conf[0]


@pytest.mark.parametrize("value, blocked", [
    ("https://evil.example", True),
    ("https%3A%2F%2Fevil.example", True),
    ("//evil.example", True),
    ("%2Fprofile", False),
])
def test_redirect_map_regex(value, blocked):
    line = by_title(build_remedies(FAZ3), "yönlendirme").http_conf[2]
    regex = re.search(r'"~\*(.*)" 1;', line).group(1)
    assert bool(re.search(regex, f"/redirect|{value}", re.IGNORECASE)) is blocked


def test_unsafe_param_name_gets_no_nginx_rule():
    weird = f("F-weird", "sqli", BASE + "/s?a-b=1", param="a-b")   # $arg_a-b nginx'te yazılamaz
    assert build_remedies([weird]) == []


def test_same_endpoint_once():
    twice = [f("F-1", "sqli", BASE + "/s?q=1", param="q"), f("F-2", "sqli", BASE + "/s?q=2", param="q")]
    assert len(build_remedies(twice)) == 1


# --- Dosya çıktısı ----------------------------------------------------------

def test_render_separates_levels():
    remedies = build_remedies(LIVE, OBSERVED)
    http = render_conf(remedies, "http")
    server = render_conf(remedies, "server")
    assert "map " in http and "limit_req_zone" in http and "add_header" not in http
    assert "add_header Content-Security-Policy" in server and "map " not in server
    assert "include /etc/nginx/conf.d/nobetci/nobetci_server.conf;" in server
    assert "bulgu: F-sqli" in http and "geçici önlem" in http


def test_patterns_are_valid_regex():
    re.compile(SQLI_PATTERN)
    re.compile(REDIRECT_PATTERN)


# --- nginx -t denemesi (Docker olmadan) -------------------------------------

import subprocess

from nobetci.remediation.nginx import check_syntax, duplicate_headers, with_include

LAB_CONF = """server_tokens off;
upstream juice_shop {
    server juice-shop:3000;
}
server {
    listen 80;
    add_header Content-Security-Policy "default-src 'self'" always;
    # add_header X-Frame-Options "DENY" always;
    location / {
        proxy_pass http://juice_shop;
    }
}
"""


class FakeDocker:
    def __init__(self, returncode=0, output="nginx: configuration file /etc/nginx/nginx.conf test is successful"):
        self.returncode, self.output, self.command, self.files = returncode, output, None, {}

    def __call__(self, command, **kwargs):
        self.command = command
        mount = command[command.index("-v") + 1].split(":")[0]
        self.files = {p.relative_to(mount).as_posix(): p.read_text(encoding="utf-8")
                      for p in Path(mount).rglob("*") if p.is_file()}
        return subprocess.CompletedProcess(command, self.returncode, "", self.output)


def test_include_goes_inside_server_block():
    result = with_include(LAB_CONF)
    server_start = result.index("server {")
    assert result.index("include /etc/nginx/conf.d/nobetci/nobetci_server.conf;") > server_start
    assert "    include" in result                       # server bloğunun girintisiyle


def test_include_requires_server_block():
    with pytest.raises(ValueError):
        with_include("upstream x { server a:1; }")


def test_duplicate_header_detection_ignores_comments():
    server = 'add_header Content-Security-Policy "x" always;\nadd_header X-Frame-Options "SAMEORIGIN" always;'
    assert duplicate_headers(LAB_CONF, server) == ["content-security-policy"]


def test_check_syntax_runs_isolated_container():
    docker = FakeDocker()
    result = check_syntax("# http\n", "# server\n", LAB_CONF, "nginx:1.30.7-alpine", run=docker)
    assert result.ok
    command = docker.command
    assert ["--pull", "never"] == command[3:5]               # imaj indirilmez
    assert "--network" in command and command[command.index("--network") + 1] == "none"
    assert command[command.index("-v") + 1].endswith(":/etc/nginx/conf.d:ro")
    assert "--add-host" in command and "juice-shop:127.0.0.1" in command
    assert command[-2:] == ["nginx:1.30.7-alpine", "-t"]
    # Konteynere giden dosyalar: mevcut yapılandırmanın kopyası + iki öneri dosyası
    assert set(docker.files) == {"default.conf", "nobetci_http.conf", "nobetci/nobetci_server.conf"}
    assert "include /etc/nginx/conf.d/nobetci/nobetci_server.conf;" in docker.files["default.conf"]


def test_check_syntax_reports_failure_and_warnings():
    docker = FakeDocker(1, 'nginx: [emerg] unexpected end of file, expecting ";" in nobetci_server.conf:3')
    server = 'add_header Content-Security-Policy "x" always;\nlimit_req_status 429'
    result = check_syntax("", server, LAB_CONF, "nginx:x", run=docker)
    assert not result.ok and "nobetci_server.conf:3" in result.output
    assert any("content-security-policy" in w for w in result.warnings)


def test_check_syntax_without_base_config_uses_minimal_server():
    docker = FakeDocker()
    assert check_syntax("", "", None, "nginx:x", run=docker).ok
    assert "listen 80;" in docker.files["default.conf"]


def test_check_syntax_docker_missing():
    def missing(*args, **kwargs):
        raise FileNotFoundError("docker")
    result = check_syntax("", "", LAB_CONF, "nginx:x", run=missing)
    assert not result.ok and "docker çalıştırılamadı" in result.output


# --- Öneri belgesi ----------------------------------------------------------

from nobetci.remediation.nginx import SyntaxCheck, observed_headers_from, render_advice


def test_observed_headers_from_verification():
    verification = {
        "F-1": {"exchanges": [{"response": {"headers": {"Content-Security-Policy": "default-src 'self'"}}}]},
        "F-2": {"exchanges": []},
    }
    assert observed_headers_from(verification) == {"F-1": {"Content-Security-Policy": "default-src 'self'"}}


def test_advice_document_contents():
    remedies = build_remedies(LIVE, OBSERVED)
    check = SyntaxCheck(True, "test is successful", ["'content-security-policy' başlığı iki kez"])
    text = render_advice(remedies, BASE, "2026-12-05T00:00:00Z", check)
    assert "otomatik uygulanmadı" in text
    assert "| SQL enjeksiyonu: /rest/products/search (q) | F-sqli | geçici önlem; kalıcı çözüm uygulamada |" in text
    assert "**geçti**" in text and "Uyarı: 'content-security-policy'" in text
    assert "Parametreli sorgu" in text and "O'Reilly" in text
    assert "```nginx" in text and "include /etc/nginx/conf.d/nobetci/nobetci_server.conf;" in text
    assert "nobetci retest" in text


def test_advice_without_check():
    text = render_advice(build_remedies(FAZ3), BASE, "2026-12-05T00:00:00Z", None)
    assert "Deneme yapılmadı." in text
    assert "| Gevşek CORS | F-cors | tam çözüm |" in text
