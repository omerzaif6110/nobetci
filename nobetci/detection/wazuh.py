"""Doğrulanan bulgulardan Wazuh özel kuralları (XML) üretir ve wazuh-logtest ile dener.

Kurallar nginx access log'unu çözen hazır Wazuh kurallarının (31100 / 31108) altına bağlanır
ve log'daki `url` alanına (istek yolu + sorgu dizesi) PCRE2 deseniyle bakar.

Tespit sınırı: access log yalnızca istek satırını görür; istek gövdesi, yanıt başlıkları
ve Authorization başlığı log'da yoktur. Bu yüzden:
- SQLi, hassas dosya ve açık yönlendirme için kesin URL kuralları üretilir,
- yetkisiz veri ifşası için "aynı IP'den kısa sürede çok istek" (sıklık) kuralı üretilir,
- güvenlik başlıkları ve CORS için kural üretilmez; nedeni XML'e not olarak yazılır.

Her kural için bir saldırı örneği (kural tetiklenmeli) ve bir masum örnek (tetiklenmemeli)
hazırlanır. Wazuh varsa kurallar geçici olarak yüklenip wazuh-logtest ile denenir.
"""

from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from nobetci.models import Finding

BASE_SIDS = "31100,31108"          # Wazuh'un nginx/web access log kuralları
TEST_RULES_PATH = "/var/ossec/etc/rules/nobetci_test_rules.xml"
FREQUENCY, TIMEFRAME = 10, 60       # yetkisiz erişim: 60 sn içinde aynı IP'den 10 istek
LOG_TEMPLATE = '172.30.20.1 - - [05/Dec/2026:09:20:42 +0000] "GET {target} HTTP/1.1" {status} 512 "-" "nobetci-logtest"'

NO_LOG_SIGNAL = {
    "missing_headers": "Güvenlik başlıkları yanıtta yer alır; nginx access log'unda görünmez. "
                       "Kural yerine nginx sertleştirmesiyle (nobetci harden) kapatılır.",
    "cors": "CORS, istek Origin başlığına ve yanıt başlıklarına bağlıdır; access log'da görünmez. "
            "Kural yerine nginx sertleştirmesiyle kapatılır.",
    "unknown": "Türü belirlenemeyen bulgular için otomatik kural üretilmez (manuel inceleme).",
}


@dataclass
class TestCase:
    label: str              # "saldırı" ya da "masum"
    lines: list[str]
    expected: str | None    # tetiklenmesi beklenen kural kimliği; None = bizim kurallarımız sessiz kalmalı


@dataclass
class RuleSpec:
    rule_id: str
    level: int
    url_regex: str
    description: str
    mitre: list[str]
    groups: str
    finding_ids: list[str]
    tests: list[TestCase] = field(default_factory=list)
    frequency_child: dict | None = None   # {"id":..., "level":..., "description":...}

    def ids(self) -> list[str]:
        return [self.rule_id] + ([self.frequency_child["id"]] if self.frequency_child else [])


def log_line(target: str, status: int) -> str:
    return LOG_TEMPLATE.format(target=target, status=status)


def _parts(finding: Finding) -> tuple[str, str]:
    parts = urlsplit(finding.url)
    return parts.path or "/", finding.param


def build_rules(findings: list[Finding], base_id: int) -> tuple[list[RuleSpec], list[str]]:
    """Doğrulanan bulgular için kural tanımları ve kural üretilemeyenler için notlar döndürür."""
    specs: list[RuleSpec] = []
    notes: list[str] = []
    by_key: dict[tuple, RuleSpec] = {}
    next_id = base_id

    def new_id() -> str:
        nonlocal next_id
        next_id += 1
        return str(next_id - 1)

    for finding in (f for f in findings if f.verified):
        path, param = _parts(finding)
        key = (finding.type, path, param)
        if key in by_key:                       # aynı uç nokta + parametre için tek kural
            by_key[key].finding_ids.append(finding.id)
            continue
        p = re.escape(path)

        if finding.type == "sqli" and param:
            q = re.escape(param)
            spec = RuleSpec(
                new_id(), 12,
                rf"(?i)^{p}\?(.*&)?{q}=[^&]*(%27|%22|'|%23|--|%2d%2d|%20(or|and)%20|\+(or|and)\+|union(%20|\+)select)",
                f"nobetci: SQL enjeksiyonu denemesi - {path} ({param} parametresi)",
                ["T1190"], "attack,sql_injection,", [finding.id],
                [TestCase("saldırı", [log_line(f"{path}?{param}=nobetci%27", 500)], None),
                 TestCase("masum", [log_line(f"{path}?{param}=elma", 200)], None)],
            )
        elif finding.type == "open_redirect":
            q = re.escape(param or "to")
            spec = RuleSpec(
                new_id(), 8,
                rf"(?i)^{p}\?(.*&)?{q}=(https?(:|%3a)|%2f%2f|//|%5c)",
                f"nobetci: Açık yönlendirme denemesi - {path} ({param or 'to'} parametresi dış adres)",
                ["T1190"], "attack,open_redirect,", [finding.id],
                [TestCase("saldırı", [log_line(f"{path}?{param or 'to'}=https%3A%2F%2Fnobetci-test.invalid%2F", 302)], None),
                 TestCase("masum", [log_line(f"{path}?{param or 'to'}=%2Fprofile", 302)], None)],
            )
        elif finding.type == "sensitive_exposure":
            ending = r"?(\?|$)" if path.endswith("/") else r"(\?|$)"
            regex = rf"(?i)^{re.escape(path.rstrip('/'))}{'/' if path.endswith('/') else ''}{ending}"
            spec = RuleSpec(
                new_id(), 10, regex,
                f"nobetci: Hassas dosya/dizin erişimi - {path}",
                ["T1083"], "attack,sensitive_file,", [finding.id],
                [TestCase("saldırı", [log_line(path, 200)], None),
                 TestCase("masum", [log_line("/assets/public/favicon_js.ico", 200)], None)],
            )
        elif finding.type == "broken_access":
            base = new_id()
            spec = RuleSpec(
                base, 5, rf"(?i)^{p}(\?|$)",
                f"nobetci: Kimlik doğrulaması olmadan veri döndüren API'ye erişim - {path}",
                ["T1530"], "web,access,", [finding.id],
                [TestCase("saldırı", [log_line(path, 200)] * FREQUENCY, None),
                 TestCase("masum", [log_line(path, 200)], None)],
                frequency_child={
                    "id": new_id(), "level": 10,
                    "description": f"nobetci: Olası toplu veri çekme - {path} ({TIMEFRAME} sn içinde aynı IP'den "
                                   f"{FREQUENCY}+ istek)",
                },
            )
        else:
            note = NO_LOG_SIGNAL.get(finding.type, NO_LOG_SIGNAL["unknown"])
            if note not in notes:
                notes.append(note)
            continue

        # Beklenen sonuçlar: saldırı örneği en özel kuralı, masum örnek hiçbirimizi tetiklememeli.
        attack, benign = spec.tests
        attack.expected = spec.frequency_child["id"] if spec.frequency_child else spec.rule_id
        benign.expected = spec.rule_id if spec.frequency_child else None  # tek erişim: yalnızca düşük seviye kayıt
        by_key[key] = spec
        specs.append(spec)
    return specs, notes


def render_xml(specs: list[RuleSpec], notes: list[str]) -> str:
    """Kural tanımlarını Wazuh'un okuyacağı XML'e çevirir (özel karakterler otomatik kaçışlanır)."""
    group = ET.Element("group", name="web,attack,nobetci,")
    for spec in specs:
        group.append(ET.Comment(f" Kaynak bulgu(lar): {', '.join(spec.finding_ids)} "))
        rule = ET.SubElement(group, "rule", id=spec.rule_id, level=str(spec.level))
        ET.SubElement(rule, "if_sid").text = BASE_SIDS
        ET.SubElement(rule, "url", type="pcre2").text = spec.url_regex
        ET.SubElement(rule, "description").text = spec.description
        mitre = ET.SubElement(rule, "mitre")
        for technique in spec.mitre:
            ET.SubElement(mitre, "id").text = technique
        ET.SubElement(rule, "group").text = spec.groups
        if spec.frequency_child:
            child = spec.frequency_child
            freq = ET.SubElement(group, "rule", id=child["id"], level=str(child["level"]),
                                 frequency=str(FREQUENCY), timeframe=str(TIMEFRAME))
            ET.SubElement(freq, "if_matched_sid").text = spec.rule_id
            ET.SubElement(freq, "same_srcip")
            ET.SubElement(freq, "description").text = child["description"]
            ET.SubElement(ET.SubElement(freq, "mitre"), "id").text = "T1530"
            ET.SubElement(freq, "group").text = "attack,data_collection,"
    for note in notes:
        group.append(ET.Comment(f" Kural üretilmedi: {note} "))
    ET.indent(group, space="  ")
    header = ("<!--\n  nobetci tarafından doğrulanan bulgulardan üretilen Wazuh kuralları.\n"
              "  Kurulum: /var/ossec/etc/rules/ altına kopyalayıp wazuh-manager'ı yeniden başlatın.\n-->\n")
    return header + ET.tostring(group, encoding="unicode") + "\n"


# --- wazuh-logtest ----------------------------------------------------------

@dataclass
class TestResult:
    rule_id: str
    label: str
    expected: str | None
    fired: str | None
    ok: bool
    message: str


def parse_fired_rule(output: str) -> str | None:
    """wazuh-logtest çıktısındaki SON olayın tetiklediği kural kimliği."""
    blocks = output.split("**Phase 1")
    match = re.search(r"\*\*Phase 3: Completed filtering \(rules\)\.\s+id: '(\d+)'", blocks[-1])
    return match.group(1) if match else None


def run_logtest(container: str, xml: str, specs: list[RuleSpec], run=subprocess.run) -> list[TestResult]:
    """Kuralları konteynere GEÇİCİ olarak kopyalar, her örneği ayrı bir logtest oturumunda dener, sonra siler.

    Çalışan wazuh-manager yeniden başlatılmaz; kurallar kalıcı olarak yüklenmez.
    """
    def docker(args, stdin=None):
        return run(["docker", "exec", "-i", container, *args], input=stdin, capture_output=True,
                   text=True, timeout=60)

    ours = {rule_id for spec in specs for rule_id in spec.ids()}
    written = docker(["sh", "-c", f"cat > {TEST_RULES_PATH} && chmod 644 {TEST_RULES_PATH}"], stdin=xml)
    if written.returncode != 0:
        raise RuntimeError(f"Kural dosyası konteynere yazılamadı: {written.stderr.strip()}")
    results = []
    try:
        for spec in specs:
            for case in spec.tests:
                out = docker(["/var/ossec/bin/wazuh-logtest"], stdin="\n".join(case.lines) + "\n")
                text = out.stdout + out.stderr
                if "ERROR" in text and "Phase 1" not in text:
                    raise RuntimeError("wazuh-logtest kuralları yükleyemedi: " + text.strip()[-300:])
                fired = parse_fired_rule(text)
                if case.expected is None:
                    ok = fired not in ours
                    message = "sessiz kaldı" if ok else f"YANLIŞ ALARM: {fired} tetiklendi"
                else:
                    ok = fired == case.expected
                    if ok:
                        message = f"{fired} tetiklendi"
                    elif fired:
                        message = f"başka kural öne geçti: {fired}"
                    else:
                        message = "hiçbir kural tetiklenmedi"
                results.append(TestResult(spec.rule_id, case.label, case.expected, fired, ok, message))
    finally:
        docker(["rm", "-f", TEST_RULES_PATH])
    return results
