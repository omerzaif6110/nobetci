"""Tür bazlı doğrulama: tarayıcının bulgusunu hedefe yeniden sorarak teyit eder.

İlkeler:
- Yalnızca zararsız istekler: veri çekmeye ya da değiştirmeye çalışılmaz,
  sadece açığın varlığını gösteren en küçük kanıt aranır (ör. SQL hata mesajı).
- Yönlendirmeler takip edilmez; dış adres olarak hiçbir zaman çözülemeyen
  .invalid uzantılı bir test adresi kullanılır.
- İkili (binary) dosyaların içeriği saklanmaz; yalnızca boyutu ve SHA-256 değeri kaydedilir.
- Her istek ScopedSession üzerinden gider; kapsam dışı istek ScopeError ile durur.

Her doğrulayıcı bir Outcome döndürür: doğrulandı mı, kısa açıklama ve
kanıt olarak kullanılacak ham istek/yanıt kayıtları (Adım 4'te pakete girer).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit

import requests

from nobetci.config import Config
from nobetci.models import Finding, make_id, utc_now

CANARY_HOST = "nobetci-test.invalid"
CANARY_URL = f"https://{CANARY_HOST}/"
SQL_ERROR_SIGNS = ("SQLITE_ERROR", "SQL syntax", "SQLSTATE", "ORA-0", "unterminated quoted string",
                   "syntax error at or near")
LISTING_SIGNS = ("<title>listing directory", "<title>Index of /")
PERSONAL_KEYS = ("UserId", "userId", "email", "password", "username")
BODY_EXCERPT_LEN = 2000
TIMEOUT = 15


@dataclass
class Outcome:
    verified: bool
    note: str
    exchanges: list[dict] = field(default_factory=list)
    error: bool = False   # istek gönderilemedi: sonuç "doğrulanmadı" değil, "bilinmiyor" demektir

    def to_dict(self) -> dict:
        return asdict(self)


# --- Yardımcılar ------------------------------------------------------------

def _is_text(content_type: str) -> bool:
    content_type = content_type.lower()
    return content_type.startswith("text/") or any(t in content_type for t in ("json", "xml", "javascript"))


def record(response: requests.Response) -> dict:
    """Ham istek/yanıtı kanıt olarak saklanabilecek bir sözlüğe çevirir."""
    request = response.request
    body = response.content or b""
    content_type = response.headers.get("Content-Type", "")
    return {
        "time": utc_now(),
        "request": {"method": request.method, "url": request.url, "headers": dict(request.headers)},
        "response": {
            "status": response.status_code,
            "reason": response.reason,
            "headers": dict(response.headers),
            "body_size": len(body),
            "body_sha256": hashlib.sha256(body).hexdigest(),
            # İkili içerik (ör. parola veritabanı) bilerek saklanmaz.
            "body_excerpt": body[:BODY_EXCERPT_LEN].decode("utf-8", "replace") if _is_text(content_type) else None,
        },
    }


def _get(session, url: str, headers: dict | None = None) -> requests.Response:
    return session.request("GET", url, headers=headers, allow_redirects=False, timeout=TIMEOUT)


def with_param(url: str, name: str, value: str) -> str:
    """URL'deki bir sorgu parametresinin değerini değiştirir (yoksa ekler)."""
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    query.append((name, value))
    return parts._replace(query=urlencode(query)).geturl()


def parse_csp(value: str) -> dict[str, str]:
    """'default-src 'self'; script-src ...' -> {'default-src': "'self'", ...}"""
    directives = {}
    for part in value.split(";"):
        tokens = part.strip().split(None, 1)
        if tokens:
            directives[tokens[0].lower()] = tokens[1] if len(tokens) > 1 else ""
    return directives


# --- Doğrulayıcılar ---------------------------------------------------------

def verify_sqli(finding: Finding, session) -> Outcome:
    if finding.method != "GET" or not finding.param:
        return Outcome(False, "Yalnızca GET sorgu parametreleri otomatik doğrulanır; manuel inceleme gerekli.")
    normal = _get(session, with_param(finding.url, finding.param, "nobetci"))
    quoted = _get(session, with_param(finding.url, finding.param, "nobetci'"))
    exchanges = [record(normal), record(quoted)]
    for sign in SQL_ERROR_SIGNS:
        if sign in quoted.text and sign not in normal.text:
            return Outcome(True, f"Tek tırnak SQL hatası üretti: '{sign}' (HTTP {normal.status_code} -> "
                                 f"{quoted.status_code}).", exchanges)
    return Outcome(False, f"SQL hata imzası görülmedi (HTTP {quoted.status_code}).", exchanges)


def _check_header(finding: Finding, headers) -> tuple[bool | None, str]:
    """(sonuç, açıklama). Sonuç None ise bu kural için otomatik kontrol yok."""
    plugin, title = finding.plugin_id, finding.title
    csp = headers.get("Content-Security-Policy")

    if plugin == "10038":
        return csp is None, "Content-Security-Policy başlığı yok." if csp is None else "CSP başlığı mevcut."
    if plugin == "10055":
        if csp is None:
            return False, "CSP başlığı hiç yok (10038 ile ele alınır)."
        directives = parse_csp(csp)
        for keyword in ("unsafe-inline", "unsafe-eval"):
            if keyword in title:
                directive = "style-src" if "style-src" in title else "script-src"
                found = f"'{keyword}'" in directives.get(directive, "")
                return found, f"CSP {directive} içinde '{keyword}' {'var' if found else 'yok'}."
        if "No Fallback" in title:
            missing = [d for d in ("form-action", "frame-ancestors") if d not in directives]
            return bool(missing), (f"default-src'ye düşmeyen yönergeler eksik: {', '.join(missing)}."
                                   if missing else "form-action ve frame-ancestors tanımlı.")
        return None, "Bu CSP alt kuralı için otomatik doğrulayıcı yok."
    if plugin == "10020":
        ok = "X-Frame-Options" not in headers
        return ok, "X-Frame-Options yok." if ok else "X-Frame-Options mevcut."
    if plugin == "10021":
        ok = headers.get("X-Content-Type-Options", "").lower() != "nosniff"
        return ok, "X-Content-Type-Options: nosniff yok." if ok else "nosniff mevcut."
    if plugin == "10063":
        ok = "Permissions-Policy" not in headers
        return ok, "Permissions-Policy yok." if ok else "Permissions-Policy mevcut."
    if plugin == "10036":
        server = headers.get("Server", "")
        ok = any(ch.isdigit() for ch in server)
        return ok, f"Server başlığı sürüm içeriyor: {server}" if ok else f"Server başlığı sürüm içermiyor: {server or '-'}"
    if plugin == "10037":
        powered = headers.get("X-Powered-By")
        return powered is not None, f"X-Powered-By: {powered}" if powered else "X-Powered-By yok."
    return None, "Bu başlık kuralı için otomatik doğrulayıcı yok."


def verify_headers(finding: Finding, session) -> Outcome:
    response = _get(session, finding.url)
    result, note = _check_header(finding, response.headers)
    if result is None:
        return Outcome(False, note + " Manuel inceleme gerekli.", [record(response)])
    return Outcome(result, note, [record(response)])


def verify_cors(finding: Finding, session) -> Outcome:
    origin = f"http://{CANARY_HOST}"
    response = _get(session, finding.url, headers={"Origin": origin})
    allow_origin = response.headers.get("Access-Control-Allow-Origin")
    credentials = response.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
    if allow_origin in ("*", origin):
        extra = " ve kimlik bilgilerine izin veriyor" if credentials else ""
        return Outcome(True, f"Yabancı Origin'e izin veriyor: Access-Control-Allow-Origin: {allow_origin}{extra}.",
                       [record(response)])
    return Outcome(False, f"Yabancı Origin'e izin verilmedi (ACAO: {allow_origin or '-'}).", [record(response)])


def verify_exposure(finding: Finding, session) -> Outcome:
    response = _get(session, finding.url)
    exchanges = [record(response)]
    if response.status_code != 200:
        return Outcome(False, f"Erişim engelli (HTTP {response.status_code}).", exchanges)
    if not _is_text(response.headers.get("Content-Type", "")):
        size = exchanges[0]["response"]["body_size"]
        return Outcome(True, f"Dosya kimlik doğrulamasız indirilebiliyor ({size} bayt; içerik saklanmadı).",
                       exchanges)
    if any(sign in response.text for sign in LISTING_SIGNS):
        return Outcome(True, "Dizin listesi kimlik doğrulamasız görüntülenebiliyor.", exchanges)
    return Outcome(True, "Kaynak kimlik doğrulamasız erişilebilir (HTTP 200).", exchanges)


def verify_redirect(finding: Finding, session) -> Outcome:
    param = finding.param or "to"
    original = dict(parse_qsl(urlsplit(finding.url).query)).get(param, "")
    attempts = [("doğrudan dış adres", CANARY_URL)]
    if original:
        # Sık görülen hata: izin listesi "içeriyor mu" diye bakar. İzinli adresi
        # sorgu parametresine gömerek bunun atlatılıp atlatılamadığı denenir.
        attempts.append(("izin listesi atlatma", f"{CANARY_URL}?x={original}"))

    exchanges, statuses = [], []
    for label, value in attempts:
        response = _get(session, with_param(finding.url, param, value))
        exchanges.append(record(response))
        statuses.append(f"{label}: HTTP {response.status_code}")
        location = response.headers.get("Location", "")
        if 300 <= response.status_code < 400 and urlsplit(location).hostname == CANARY_HOST:
            return Outcome(True, f"Dış adrese yönlendirdi ({label}): Location: {location}", exchanges)
    return Outcome(False, "Dış adrese yönlendirme yapılmadı (" + "; ".join(statuses) + ").", exchanges)


def verify_access(finding: Finding, session) -> Outcome:
    response = _get(session, finding.url)
    exchanges = [record(response)]
    if response.status_code != 200:
        return Outcome(False, f"Kimlik doğrulama istendi ya da erişim engellendi (HTTP {response.status_code}).",
                       exchanges)
    try:
        data = response.json().get("data")
    except (ValueError, AttributeError):
        return Outcome(False, "Yanıt beklenen JSON biçiminde değil; manuel inceleme gerekli.", exchanges)
    records = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
    keys = sorted({k for item in records if isinstance(item, dict) for k in item if k in PERSONAL_KEYS})
    if records and keys:
        return Outcome(True, f"Kimlik doğrulamasız {len(records)} kayıt döndü; kullanıcıya bağlı alanlar: "
                             f"{', '.join(keys)}.", exchanges)
    return Outcome(False, f"Kimlik doğrulamasız yanıt kullanıcıya bağlı veri içermiyor ({len(records)} kayıt).",
                   exchanges)


VERIFIERS = {
    "sqli": verify_sqli,
    "missing_headers": verify_headers,
    "cors": verify_cors,
    "sensitive_exposure": verify_exposure,
    "open_redirect": verify_redirect,
    "broken_access": verify_access,
}


def run_verifier(finding: Finding, session) -> Outcome:
    verifier = VERIFIERS.get(finding.type)
    if verifier is None:
        return Outcome(False, "Otomatik doğrulayıcı yok; manuel inceleme gerekli.")
    try:
        return verifier(finding, session)
    except requests.RequestException as exc:
        return Outcome(False, f"Doğrulama isteği başarısız: {exc.__class__.__name__}.", error=True)


# --- Ek kontroller (tarayıcının kaçırdıkları) --------------------------------

def probe_findings(cfg: Config, now: str) -> list[Finding]:
    """Yapılandırmadaki yollar için aday bulgular üretir (henüz doğrulanmamış)."""
    base = cfg.target.rstrip("/")
    candidates = []
    for path in cfg.unauth_api_paths:
        candidates.append(Finding(
            id=make_id("broken_access", "probe", path), type="broken_access", cwe=862, severity="medium",
            url=base + path, method="GET", param="", evidence="", first_seen=now,
            title="Kimlik doğrulamasız API erişimi", plugin_id="nobetci-probe",
        ))
    for path in cfg.sensitive_paths:
        candidates.append(Finding(
            id=make_id("sensitive_exposure", "probe", path), type="sensitive_exposure",
            cwe=548 if path.endswith("/") else 538, severity="medium",
            url=base + path, method="GET", param="", evidence="", first_seen=now,
            title="Dizin listeleme" if path.endswith("/") else "Hassas dosya ifşası", plugin_id="nobetci-probe",
        ))
    return candidates


def verify_all(cfg: Config, findings: list[Finding], session=None) -> tuple[list[Finding], dict]:
    """Tüm bulguları doğrular; ek kontrollerde doğrulananları listeye ekler.

    Dönüş: (güncellenmiş bulgular, {bulgu kimliği: Outcome sözlüğü})
    """
    session = session or cfg.session()
    results: dict[str, dict] = {}
    known = {f.id for f in findings}

    for finding in findings:
        outcome = run_verifier(finding, session)
        finding.verified, finding.verify_note = outcome.verified, outcome.note
        results[finding.id] = outcome.to_dict()

    # Ek kontroller yalnızca doğrulanırsa bulgu olur; temiz çıkanlar listeye girmez.
    for candidate in probe_findings(cfg, utc_now()):
        if candidate.id in known:
            continue
        outcome = run_verifier(candidate, session)
        if outcome.verified:
            candidate.verified, candidate.verify_note = True, outcome.note
            candidate.evidence = outcome.note[:200]
            findings.append(candidate)
        results[candidate.id] = {**outcome.to_dict(), "probe": True, "url": candidate.url}

    return findings, results


def status_of(finding: Finding) -> str:
    """CLI ve rapor için: DOĞRULANDI, ELENDİ ya da MANUEL."""
    if finding.verified:
        return "DOĞRULANDI"
    if "manuel inceleme" in finding.verify_note.lower():
        return "MANUEL"
    return "ELENDİ"


def save_results(results: dict, path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(results, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
