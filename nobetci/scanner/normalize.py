"""ZAP uyarılarını (alert) Finding nesnelerine dönüştürür.

Tür belirleme iki aşamalıdır:
1. ZAP kural numarası (pluginId) biliniyorsa doğrudan eşlenir.
2. Bilinmiyorsa CWE numarasına bakılır.
İkisi de eşleşmezse tür "unknown" olur ve raporda "manuel inceleme gerekli" listesine düşer.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from nobetci.models import Finding, make_id, utc_now

PLUGIN_TYPES = {
    # SQL enjeksiyonu (genel + veritabanına özel kurallar)
    "40018": "sqli", "40019": "sqli", "40020": "sqli", "40021": "sqli",
    "40022": "sqli", "40024": "sqli", "40027": "sqli", "90018": "sqli",
    # Güvenlik başlıkları (eksik ya da sürüm sızdıran)
    "10038": "missing_headers",  # Content-Security-Policy yok
    "10055": "missing_headers",  # CSP var ama zayıf (unsafe-inline, unsafe-eval...)
    "10020": "missing_headers",  # X-Frame-Options yok
    "10021": "missing_headers",  # X-Content-Type-Options yok
    "10035": "missing_headers",  # Strict-Transport-Security yok
    "10063": "missing_headers",  # Permissions-Policy yok
    "10036": "missing_headers",  # Server başlığı sürüm sızdırıyor
    "10037": "missing_headers",  # X-Powered-By sızdırıyor
    # CORS
    "10098": "cors",             # Cross-Domain Misconfiguration
    "40040": "cors",             # CORS Header
    # Hassas dosya / dizin ifşası
    "0": "sensitive_exposure",       # Directory Browsing (aktif)
    "10033": "sensitive_exposure",   # Directory Browsing (pasif)
    "10095": "sensitive_exposure",   # Backup File Disclosure
    "40032": "sensitive_exposure",   # .htaccess Information Leak
    "40034": "sensitive_exposure",   # .env Information Leak
    "40035": "sensitive_exposure",   # Hidden File Finder
    # Açık yönlendirme
    "20019": "open_redirect",    # External Redirect
    "10028": "open_redirect",    # Open Redirect (pasif)
}

CWE_TYPES = {
    89: "sqli",
    601: "open_redirect",
    942: "cors",
    530: "sensitive_exposure", 538: "sensitive_exposure", 548: "sensitive_exposure",
    284: "broken_access", 285: "broken_access", 639: "broken_access",
    862: "broken_access", 863: "broken_access",
}

RISK_TO_SEVERITY = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "info"}

# Bu türler sayfaya değil siteye aittir: aynı eksik başlık 75 sayfada da çıksa tek bulgudur.
# Bilinmeyen türler de site genelinde tekilleştirilir; tüm örnekler ham ZAP çıktısında durur.
SITE_WIDE_TYPES = {"missing_headers", "cors", "unknown"}

EVIDENCE_MAX_LEN = 200


def _parse_cwe(value) -> int | None:
    try:
        cwe = int(value)
    except (TypeError, ValueError):
        return None
    return cwe if cwe > 0 else None  # ZAP "CWE yok" için -1 kullanır


def classify(plugin_id: str, cwe: int | None) -> str:
    """Önce kural numarasına, sonra CWE'ye göre bulgu türünü belirler."""
    if plugin_id in PLUGIN_TYPES:
        return PLUGIN_TYPES[plugin_id]
    if cwe in CWE_TYPES:
        return CWE_TYPES[cwe]
    return "unknown"


def _dedup_key(finding_type: str, rule: str, method: str, url: str, param: str) -> tuple:
    """rule: ZAP'in alertRef değeri (ör. 10055-6). Aynı kuralın alt türlerini ayırır."""
    if finding_type in SITE_WIDE_TYPES:
        return (finding_type, rule)
    path = urlsplit(url)._replace(query="", fragment="").geturl()
    return (finding_type, rule, method, path, param)


def alert_to_finding(alert: dict, now: str | None = None) -> Finding:
    """Tek bir ZAP uyarısını Finding'e çevirir."""
    plugin_id = str(alert.get("pluginId", ""))
    rule = str(alert.get("alertRef") or plugin_id)
    cwe = _parse_cwe(alert.get("cweid"))
    finding_type = classify(plugin_id, cwe)
    method = str(alert.get("method") or "GET").upper()
    url = str(alert.get("url", ""))
    param = str(alert.get("param") or "")
    evidence = str(alert.get("evidence") or alert.get("attack") or "")

    return Finding(
        id=make_id(*map(str, _dedup_key(finding_type, rule, method, url, param))),
        type=finding_type,
        cwe=cwe,
        severity=RISK_TO_SEVERITY.get(alert.get("risk"), "info"),
        url=url,
        method=method,
        param=param,
        evidence=evidence[:EVIDENCE_MAX_LEN],
        first_seen=now or utc_now(),
        title=str(alert.get("name") or alert.get("alert") or ""),
        plugin_id=plugin_id,
        attack=str(alert.get("attack") or ""),
    )


def normalize_alerts(alerts, now: str | None = None) -> list[Finding]:
    """ZAP uyarı listesini tekilleştirilmiş Finding listesine çevirir.

    `alerts` ya doğrudan liste ya da ZAP API yanıtı ({"alerts": [...]}) olabilir.
    ZAP'in "False Positive" olarak işaretlediği uyarılar atlanır.
    """
    if isinstance(alerts, dict):
        alerts = alerts.get("alerts", [])
    now = now or utc_now()

    findings: dict[str, Finding] = {}
    for alert in alerts:
        if alert.get("confidence") == "False Positive":
            continue
        finding = alert_to_finding(alert, now=now)
        findings.setdefault(finding.id, finding)  # ilk görülen kayıt kalır
    return list(findings.values())
