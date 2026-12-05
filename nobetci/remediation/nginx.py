"""Doğrulanan bulgulardan nginx sertleştirme önerileri ve uygulama düzeyi tavsiyeler üretir.

Çıktı iki nginx dosyasıdır; hiçbiri otomatik uygulanmaz:
- http düzeyi  (nobetci_http.conf):   conf.d/ altına konur (map, limit_req_zone, server_tokens)
- server düzeyi (nobetci_server.conf): server { } bloğu içinde `include` ile çağrılır

Yola özel önlemler için yeni `location` bloğu açılmaz: yeni bir location mevcut proxy_pass
ayarlarının kopyalanmasını gerektirir ve nginx'te add_header miras alınmadığı için güvenlik
başlıklarını sessizce kaybettirebilir. Bunun yerine `map` ile koşul değişkeni üretilir ve
server düzeyinde `if (...) { return 403; }` kullanılır (if içinde yalnızca return güvenlidir).

Her öneri, nginx'in sorunu tamamen kapatıp kapatmadığını ve bedelini (ne kırılabilir) söyler.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from nobetci.models import Finding
from nobetci.verify import parse_csp

SAFE_ARG = re.compile(r"^[A-Za-z0-9_]+$")   # $arg_<ad> yalnızca bu karakterlerle yazılabilir
SQLI_PATTERN = r"(%27|'|%22|--|%23|%20(or|and)%20|union.+select)"
REDIRECT_PATTERN = r"(https?(:|%3a)|%2f%2f|//|%5c)"
STRICT_CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; "
              "base-uri 'self'; form-action 'self'; frame-ancestors 'self'")


@dataclass
class Remedy:
    title: str
    finding_ids: list[str]
    fixes_fully: bool            # nginx tek başına sorunu kapatıyor mu?
    app_advice: str              # kök neden uygulamadaysa yapılması gereken
    tradeoff: str = ""           # bu önlemin bedeli / neyi kırabileceği
    http_conf: list[str] = field(default_factory=list)
    server_conf: list[str] = field(default_factory=list)


def _path(finding: Finding) -> str:
    return urlsplit(finding.url).path or "/"


def _quote(value: str) -> str:
    """nginx yapılandırmasında çift tırnak içine yazılacak değeri kaçışlar."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def recommended_csp(observed: str | None, missing: list[str]) -> str:
    """Gözlenen CSP'yi koruyup eksik yönergeleri ekler; CSP hiç yoksa temel bir politika döndürür."""
    if not observed:
        return "default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"
    directives = parse_csp(observed)
    parts = [observed.strip().rstrip(";")]
    for directive in missing:
        if directive not in directives:
            parts.append(f"{directive} 'self'")
    return "; ".join(parts)


def _csp_remedy(findings: list[Finding], observed: str | None) -> Remedy:
    titles = " ".join(f.title for f in findings)
    missing = [d for d in ("form-action", "frame-ancestors") if d in " ".join(f.verify_note for f in findings)]
    if not observed:
        missing = ["form-action", "frame-ancestors"]
    weak = [k for k in ("unsafe-inline", "unsafe-eval") if k in titles]
    csp = recommended_csp(observed, missing)

    server = [f'add_header Content-Security-Policy "{_quote(csp)}" always;']
    if weak:
        server.append(f'add_header Content-Security-Policy-Report-Only "{_quote(STRICT_CSP)}" always;')
    advice = []
    if weak:
        advice.append(f"CSP'deki {', '.join(sorted(set(weak)))} kaldırılmalı: satır içi script/style yerine "
                      "harici dosya ya da her istekte üretilen nonce/hash kullanılmalı. Angular'da derleme "
                      "ayarıyla (CSP uyumlu derleme) unsafe-eval ihtiyacı kaldırılabilir.")
    if missing or not observed:
        gap = f"Eksik yönerge ({', '.join(missing)})" if missing else "Eksik CSP başlığı"
        advice.append(f"{gap} ise uygulamaya dokunmadan nginx'te tamamen kapanır." if weak
                      else "Uygulama tarafında ek işlem gerekmez; başlık nginx'te tamamlanır.")
    tradeoff = ("Mevcut Content-Security-Policy satırının YERİNE kullanılmalı (iki CSP başlığı birlikte "
                "en kısıtlayıcı olanı uygular). Report-Only başlığı hiçbir şeyi engellemez; yalnızca sıkı "
                "politikanın neyi kıracağını tarayıcı konsolunda gösterir.") if weak else \
               "Mevcut Content-Security-Policy satırının YERİNE kullanılmalı."
    return Remedy(
        title="İçerik Güvenlik Politikası (CSP)",
        finding_ids=[f.id for f in findings],
        fixes_fully=not weak,
        app_advice=" ".join(advice),
        tradeoff=tradeoff,
        server_conf=server,
    )


HEADER_FIXES = {
    "10020": ("X-Frame-Options", ['add_header X-Frame-Options "SAMEORIGIN" always;'], []),
    "10021": ("X-Content-Type-Options", ['add_header X-Content-Type-Options "nosniff" always;'], []),
    "10035": ("Strict-Transport-Security",
              ['add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'], []),
    "10063": ("Permissions-Policy",
              ['add_header Permissions-Policy "geolocation=(), camera=(), microphone=(), payment=()" always;'], []),
    "10036": ("Server sürüm bilgisi", [], ["server_tokens off;"]),
    "10037": ("X-Powered-By", ["proxy_hide_header X-Powered-By;"], []),
}


def build_remedies(findings: list[Finding], observed_headers: dict[str, dict] | None = None) -> list[Remedy]:
    """Doğrulanan bulgular için öneriler. observed_headers: {bulgu kimliği: doğrulamada görülen yanıt başlıkları}."""
    observed_headers = observed_headers or {}
    verified = [f for f in findings if f.verified]
    remedies: list[Remedy] = []
    seen: set[tuple] = set()
    counter = 0

    csp_findings = [f for f in verified if f.type == "missing_headers" and f.plugin_id in ("10038", "10055")]
    if csp_findings:
        observed = next((observed_headers.get(f.id, {}).get("Content-Security-Policy")
                         for f in csp_findings if observed_headers.get(f.id)), None)
        remedies.append(_csp_remedy(csp_findings, observed))

    for finding in verified:
        path, param = _path(finding), finding.param
        key = (finding.type, finding.plugin_id if finding.type == "missing_headers" else path, param)
        if key in seen or finding in csp_findings:
            continue
        seen.add(key)
        counter += 1
        var = f"$nobetci_{finding.type}_{counter}"

        if finding.type == "missing_headers" and finding.plugin_id in HEADER_FIXES:
            name, server, http = HEADER_FIXES[finding.plugin_id]
            remedies.append(Remedy(f"Güvenlik başlığı: {name}", [finding.id], True,
                                   "Uygulama tarafında ek işlem gerekmez.", http_conf=http, server_conf=server))

        elif finding.type == "cors":
            remedies.append(Remedy(
                "Gevşek CORS", [finding.id], True,
                "Uygulama başka bir kaynaktan çağrılmıyorsa CORS'a ihtiyaç yoktur. Gerekiyorsa '*' yerine "
                "izin verilen kaynaklar açıkça listelenmeli.",
                tradeoff="Uygulamayı başka bir alan adından çağıran meşru istemciler varsa onlar da engellenir.",
                server_conf=["proxy_hide_header Access-Control-Allow-Origin;",
                             "proxy_hide_header Access-Control-Allow-Credentials;"],
            ))

        elif finding.type == "sensitive_exposure":
            block = (f"location ^~ {path} {{ return 403; }}" if path.endswith("/")
                     else f"location = {path} {{ return 403; }}")
            remedies.append(Remedy(
                f"Hassas yol erişimi: {path}", [finding.id], True,
                "Hassas dosyalar (parola veritabanı, yedekler) web kökünden tamamen kaldırılmalı; "
                "nginx engeli ikinci savunma hattıdır.",
                tradeoff="Bu yoldaki herkese açık olması gereken dosyalar da engellenir.",
                server_conf=[block],
            ))

        elif finding.type == "sqli" and SAFE_ARG.match(param or ""):
            remedies.append(Remedy(
                f"SQL enjeksiyonu: {path} ({param})", [finding.id], False,
                "Kök neden uygulamada: sorgu, kullanıcı girdisi metne eklenerek oluşturuluyor. Parametreli "
                "sorgu (prepared statement) ya da ORM'in güvenli sorgu yöntemi kullanılmalı.",
                tradeoff="Geçici yama (virtual patch): tırnak içeren masum aramalar (ör. \"O'Reilly\") da "
                         "403 alır. Kodu düzeltildikten sonra kaldırılmalı.",
                http_conf=[f'map "$uri|$arg_{param}" {var} {{',
                           "    default 0;",
                           f'    "~*^{_quote(re.escape(path))}\\|.*{SQLI_PATTERN}" 1;',
                           "}"],
                server_conf=[f"if ({var}) {{ return 403; }}"],
            ))

        elif finding.type == "open_redirect" and SAFE_ARG.match(param or "to"):
            arg = param or "to"
            remedies.append(Remedy(
                f"Açık yönlendirme: {path} ({arg})", [finding.id], False,
                "Yönlendirme hedefi, izinli adreslerin TAM eşleşmesiyle kontrol edilmeli "
                "(\"içeriyor mu\" kontrolü atlatılabilir); mümkünse yalnızca site içi göreli yollara izin verilmeli.",
                tradeoff="Bu uç noktadan dış sitelere yapılan tüm yönlendirmeler (meşru olanlar dahil) 403 alır.",
                http_conf=[f'map "$uri|$arg_{arg}" {var} {{',
                           "    default 0;",
                           f'    "~*^{_quote(re.escape(path))}\\|{REDIRECT_PATTERN}" 1;',
                           "}"],
                server_conf=[f"if ({var}) {{ return 403; }}"],
            ))

        elif finding.type == "broken_access":
            zone = f"nobetci_api_{counter}"
            remedies.append(Remedy(
                f"Yetkisiz veri ifşası: {path}", [finding.id], False,
                "Yanıt, kimlik doğrulaması olmadan kullanıcıya bağlı alanlar (ör. UserId) döndürüyor. Herkese açık "
                "olması gereken bir uç noktaysa yanıttan kişisel alanlar çıkarılmalı (veri minimizasyonu); değilse "
                "uç nokta kimlik doğrulaması ve yetki kontrolü gerektirmeli.",
                tradeoff="Rate limit veriyi korumaz, yalnızca toplu çekmeyi yavaşlatır. Uç noktayı nginx'te tamamen "
                         "kapatmak, bu veriyi gösteren herkese açık sayfaları bozar.",
                http_conf=[f"map $uri {var} {{",
                           '    default "";',
                           f'    "{_quote(path)}" $binary_remote_addr;',
                           "}",
                           f"limit_req_zone {var} zone={zone}:10m rate=20r/m;"],
                server_conf=[f"limit_req zone={zone} burst=10 nodelay;",
                             "limit_req_status 429;"],
            ))
    return remedies


def render_conf(remedies: list[Remedy], level: str) -> str:
    """level: "http" ya da "server". Her öneri, kaynak bulgularıyla yorum satırı olarak işaretlenir."""
    header = {
        "http": "# nobetci önerileri - http düzeyi. Kurulum: nginx conf.d/ klasörüne kopyalayın.\n",
        "server": "# nobetci önerileri - server düzeyi. Kurulum: server { } bloğunun içine\n"
                  "#   include /etc/nginx/conf.d/nobetci/nobetci_server.conf;\n"
                  "# satırını ekleyin (bu dosyayı conf.d/ köküne KOYMAYIN; http düzeyinde okunur).\n",
    }[level]
    blocks = []
    for remedy in remedies:
        lines = remedy.http_conf if level == "http" else remedy.server_conf
        if not lines:
            continue
        status = "tam çözüm" if remedy.fixes_fully else "savunma derinliği / geçici önlem"
        blocks.append(f"# {remedy.title} ({status}) - bulgu: {', '.join(remedy.finding_ids)}\n"
                      + "\n".join(lines) + "\n")
    return header + "\n" + "\n".join(blocks)


# --- nginx -t ile sözdizimi denemesi ----------------------------------------

MINIMAL_SERVER = "server {\n    listen 80;\n    location / { return 200; }\n}\n"
SERVER_INCLUDE = "include /etc/nginx/conf.d/nobetci/nobetci_server.conf;"


@dataclass
class SyntaxCheck:
    ok: bool
    output: str
    warnings: list[str] = field(default_factory=list)


def with_include(base_conf: str) -> str:
    """Mevcut yapılandırmanın ilk server { satırının hemen altına include satırını ekler."""
    match = re.search(r"^(\s*)server\s*\{[^\n]*\n", base_conf, re.MULTILINE)
    if not match:
        raise ValueError("Yapılandırmada server { } bloğu bulunamadı.")
    indent = match.group(1) + "    "
    return base_conf[:match.end()] + f"{indent}{SERVER_INCLUDE}\n" + base_conf[match.end():]


def duplicate_headers(base_conf: str, server_conf: str) -> list[str]:
    """Hem mevcut yapılandırmada hem öneride add_header ile eklenen başlıklar (çift başlık riski)."""
    def names(text: str) -> set[str]:
        active = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
        return {m.lower() for m in re.findall(r"add_header\s+([A-Za-z0-9-]+)", active)}
    return sorted(names(base_conf) & names(server_conf))


def _hosts(base_conf: str) -> set[str]:
    """Sözdizimi kontrolünde çözülmesi gereken host adları (upstream ve proxy_pass)."""
    found = set(re.findall(r"^\s*server\s+([A-Za-z][A-Za-z0-9_.-]*):\d+", base_conf, re.MULTILINE))
    found |= set(re.findall(r"proxy_pass\s+https?://([A-Za-z][A-Za-z0-9_.-]*)", base_conf))
    return found


def check_syntax(http_conf: str, server_conf: str, base_conf: str | None, image: str,
                 run=subprocess.run) -> SyntaxCheck:
    """Önerileri mevcut yapılandırmanın KOPYASIYLA birlikte geçici bir nginx konteynerinde `nginx -t` ile dener.

    Çalışan nginx'e dokunulmaz. Konteyner ağsızdır (--network none), iş bitince silinir (--rm)
    ve imaj indirilmez (--pull never): yerelde yoksa deneme yapılmaz.
    """
    base = base_conf if base_conf is not None else MINIMAL_SERVER
    warnings = [f"'{name}' başlığı hem mevcut yapılandırmada hem öneride var; mevcut satır kaldırılmazsa "
                f"yanıtta iki kez gönderilir." for name in duplicate_headers(base, server_conf)]
    with tempfile.TemporaryDirectory(prefix="nobetci-nginx-") as tmp:
        conf_d = Path(tmp)
        (conf_d / "nobetci").mkdir()
        (conf_d / "default.conf").write_text(with_include(base), encoding="utf-8")
        (conf_d / "nobetci_http.conf").write_text(http_conf, encoding="utf-8")
        (conf_d / "nobetci" / "nobetci_server.conf").write_text(server_conf, encoding="utf-8")
        command = ["docker", "run", "--rm", "--pull", "never", "--network", "none",
                   "-v", f"{conf_d}:/etc/nginx/conf.d:ro"]
        for host in sorted(_hosts(base)):
            command += ["--add-host", f"{host}:127.0.0.1"]
        # İmajın başlangıç betikleri atlanır; yalnızca sözdizimi denemesi çalışır.
        command += ["--entrypoint", "nginx", image, "-t"]
        try:
            result = run(command, capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError) as exc:
            return SyntaxCheck(False, f"docker çalıştırılamadı: {exc}", warnings)
    output = (result.stdout + result.stderr).strip()
    return SyntaxCheck(result.returncode == 0 and "test is successful" in output, output, warnings)


# --- Öneri belgesi ----------------------------------------------------------

def observed_headers_from(verification: dict) -> dict[str, dict]:
    """verification.json içeriğinden {bulgu kimliği: ilk yanıtın başlıkları}."""
    return {fid: result["exchanges"][0]["response"]["headers"]
            for fid, result in verification.items() if result.get("exchanges")}


def render_advice(remedies: list[Remedy], target: str, created_at: str, check: SyntaxCheck | None) -> str:
    """Uygulama ve sistem ekibi için Türkçe öneri belgesi (Markdown)."""
    lines = [
        "# nobetci sertleştirme önerileri",
        "",
        f"- Hedef: `{target}`",
        f"- Oluşturulma (UTC): {created_at}",
        "- **Bu öneriler otomatik uygulanmadı.** Aşağıdaki adımlar elle, değişiklik yönetimiyle uygulanmalıdır.",
        "",
        "## Özet",
        "",
        "| Öneri | Bulgular | nginx ile |",
        "|---|---|---|",
    ]
    for r in remedies:
        status = "tam çözüm" if r.fixes_fully else "geçici önlem; kalıcı çözüm uygulamada"
        lines.append(f"| {r.title} | {', '.join(r.finding_ids)} | {status} |")

    lines += ["", "## Sözdizimi denemesi (nginx -t)", ""]
    if check is None:
        lines.append("Deneme yapılmadı.")
    else:
        lines.append("Mevcut yapılandırmanın kopyasıyla birlikte geçici, ağsız bir konteynerde denendi: "
                     + ("**geçti**." if check.ok else "**başarısız** (ayrıntı: nginx_t.txt)."))
        lines += [f"- Uyarı: {w}" for w in check.warnings]

    for r in remedies:
        lines += ["", f"## {r.title}", "", f"İlgili bulgular: {', '.join(r.finding_ids)}", ""]
        if r.http_conf or r.server_conf:
            lines += ["**nginx önlemi:**", "", "```nginx"]
            if r.http_conf:
                lines += ["# http düzeyi (nobetci_http.conf)", *r.http_conf]
            if r.server_conf:
                lines += ["# server düzeyi (nobetci/nobetci_server.conf)", *r.server_conf]
            lines += ["```", ""]
        if r.tradeoff:
            lines += [f"**Bedeli / dikkat:** {r.tradeoff}", ""]
        lines += [f"**Uygulama düzeyinde:** {r.app_advice}"]

    lines += [
        "", "## Kurulum adımları", "",
        "1. `conf.d/` klasörünün içeriğini nginx'in `/etc/nginx/conf.d/` klasörüne kopyalayın.",
        "2. `server { }` bloğunun içine şu satırı ekleyin: "
        "`include /etc/nginx/conf.d/nobetci/nobetci_server.conf;`",
        "3. Yukarıdaki uyarılarda adı geçen başlıkların eski `add_header` satırlarını kaldırın.",
        "4. `nginx -t` ile deneyin, ardından `nginx -s reload` ile yeniden yükleyin.",
        "5. `nobetci retest` ile önce/sonra karşılaştırması yapın.",
        "",
    ]
    return "\n".join(lines)
