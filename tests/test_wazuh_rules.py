"""Wazuh kural üretici testleri (Docker ve Wazuh olmadan).

wazuh_logtest_output.txt: lab'daki Wazuh 4.14 manager'ında gerçek wazuh-logtest çıktısı
(bir SQLi satırı + bir masum arama satırı, tek oturumda).
"""

import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from nobetci.detection.wazuh import (
    FREQUENCY,
    TEST_RULES_PATH,
    build_rules,
    parse_fired_rule,
    render_xml,
    run_logtest,
)
from nobetci.models import Finding

BASE = "http://127.0.0.1:8080"
LOGTEST_OUTPUT = (Path(__file__).parent / "fixtures" / "wazuh_logtest_output.txt").read_text(encoding="utf-8")


def f(fid, ftype, url, param="", verified=True):
    return Finding(id=fid, type=ftype, cwe=None, severity="high", url=url, method="GET", param=param,
                   evidence="", verified=verified)


FINDINGS = [
    f("F-sqli", "sqli", BASE + "/rest/products/search?q=elma%27", "q"),
    f("F-sqli2", "sqli", BASE + "/rest/products/search?q=x%27%28", "q"),      # aynı uç nokta: aynı kural
    f("F-access", "broken_access", BASE + "/api/Feedbacks"),
    f("F-redir", "open_redirect", BASE + "/redirect?to=https://github.com/x", "to"),
    f("F-ftp", "sensitive_exposure", BASE + "/ftp/"),
    f("F-kdbx", "sensitive_exposure", BASE + "/ftp/incident-support.kdbx"),
    f("F-csp", "missing_headers", BASE + "/"),
    f("F-cors", "cors", BASE + "/api/Products"),
    f("F-old", "sqli", BASE + "/rest/other?id=1", "id", verified=False),     # doğrulanmamış: kural yok
]


@pytest.fixture
def built():
    return build_rules(FINDINGS, 100500)


def spec_for(specs, finding_id):
    return next(s for s in specs if finding_id in s.finding_ids)


def url_of(log_line: str) -> str:
    return re.search(r'"GET (\S+) HTTP', log_line).group(1)


# --- Kural tanımları --------------------------------------------------------

def test_ids_are_sequential_from_base(built):
    specs, _ = built
    all_ids = [rule_id for s in specs for rule_id in s.ids()]
    assert all_ids == [str(i) for i in range(100500, 100500 + len(all_ids))]


def test_same_endpoint_shares_one_rule(built):
    specs, _ = built
    assert spec_for(specs, "F-sqli") is spec_for(specs, "F-sqli2")
    assert spec_for(specs, "F-sqli").finding_ids == ["F-sqli", "F-sqli2"]


def test_unverified_findings_get_no_rule(built):
    specs, _ = built
    assert all("F-old" not in s.finding_ids for s in specs)


def test_types_without_log_signal_get_notes_not_rules(built):
    specs, notes = built
    assert all(not ({"F-csp", "F-cors"} & set(s.finding_ids)) for s in specs)
    assert any("başlık" in n for n in notes) and any("CORS" in n for n in notes)


def test_broken_access_has_frequency_child(built):
    specs, _ = built
    spec = spec_for(specs, "F-access")
    assert spec.level == 5 and spec.frequency_child["level"] == 10
    attack, benign = spec.tests
    assert len(attack.lines) == FREQUENCY and attack.expected == spec.frequency_child["id"]
    assert len(benign.lines) == 1 and benign.expected == spec.rule_id


# Wazuh PCRE2 kullanır; buradaki desenler (grup, karakter sınıfı, (?i)) Python re ile aynı davranır.
@pytest.mark.parametrize("finding_id", ["F-sqli", "F-redir", "F-ftp", "F-kdbx", "F-access"])
def test_attack_sample_matches_and_benign_does_not(built, finding_id):
    specs, _ = built
    spec = spec_for(specs, finding_id)
    attack, benign = spec.tests
    assert re.search(spec.url_regex, url_of(attack.lines[0]))
    if spec.frequency_child is None:
        assert not re.search(spec.url_regex, url_of(benign.lines[0]))


@pytest.mark.parametrize("url, expected", [
    ("/rest/products/search?q=test%27", True),
    ("/rest/products/search?q=a%20or%201=1", True),
    ("/rest/products/search?x=1&q=--", True),
    ("/rest/products/search?q=union+select", True),
    ("/rest/products/search?q=apple", False),
    ("/rest/products/search?other=%27", False),       # başka parametre
    ("/rest/products/searchX?q=%27", False),          # başka uç nokta
])
def test_sqli_regex_precision(built, url, expected):
    specs, _ = built
    assert bool(re.search(spec_for(specs, "F-sqli").url_regex, url)) is expected


@pytest.mark.parametrize("url, expected", [
    ("/redirect?to=https%3A%2F%2Fevil.example", True),
    ("/redirect?to=//evil.example", True),
    ("/redirect?to=http://evil.example", True),
    ("/redirect?to=%2Fprofile", False),
])
def test_redirect_regex(built, url, expected):
    specs, _ = built
    assert bool(re.search(spec_for(specs, "F-redir").url_regex, url)) is expected


def test_directory_rule_matches_listing_not_files(built):
    specs, _ = built
    regex = spec_for(specs, "F-ftp").url_regex
    assert re.search(regex, "/ftp/") and re.search(regex, "/ftp")
    assert not re.search(regex, "/ftp/legal.md")


# --- XML --------------------------------------------------------------------

def test_xml_is_valid_and_escaped(built):
    xml = render_xml(*built)
    root = ET.fromstring(xml)                    # geçerli XML olmalı
    assert root.tag == "group"
    assert "&amp;" in xml and "[^&]" not in xml  # & karakteri kaçışlanmış
    rule = root.find("rule[@id='100500']")
    assert rule.find("if_sid").text == "31100,31108"
    assert rule.find("url").get("type") == "pcre2"
    assert rule.find("mitre/id").text == "T1190"


def test_xml_frequency_rule(built):
    root = ET.fromstring(render_xml(*built))
    freq = next(r for r in root.findall("rule") if r.get("frequency"))
    assert freq.get("timeframe") == "60"
    assert freq.find("same_srcip") is not None
    assert freq.find("if_matched_sid").text.startswith("1005")


def test_xml_contains_source_findings_and_notes(built):
    xml = render_xml(*built)
    assert "Kaynak bulgu(lar): F-sqli, F-sqli2" in xml
    assert "Kural üretilmedi" in xml


# --- wazuh-logtest ----------------------------------------------------------

def test_parse_real_logtest_output_takes_last_event():
    # Gerçek çıktıda iki olay var: SQLi (100101) ve masum arama (31100). Son olay döner.
    assert parse_fired_rule(LOGTEST_OUTPUT) == "31100"


def test_parse_ignores_decoder_status_id():
    # Phase 2'deki "id: '500'" HTTP durum kodudur, kural kimliği değildir.
    first_event = LOGTEST_OUTPUT.split("**Phase 1")[1]
    assert "id: '500'" in first_event
    assert parse_fired_rule("**Phase 1" + first_event) == "100101"


def test_parse_without_rule():
    assert parse_fired_rule("**Phase 1: Completed pre-decoding.\n") is None


class FakeDocker:
    """docker exec çağrılarını kaydeder; logtest için verilen eşlemeden kural kimliği döndürür."""

    def __init__(self, fire, write_ok=True):
        self.fire, self.write_ok, self.calls = fire, write_ok, []

    def __call__(self, command, input=None, **kwargs):
        self.calls.append((command, input))
        if "sh" in command:
            return subprocess.CompletedProcess(command, 0 if self.write_ok else 1, "", "izin yok")
        if "wazuh-logtest" in command[-1]:
            lines = input.strip().splitlines()
            rule = self.fire(lines)
            out = "".join(f"**Phase 1: x\n**Phase 3: Completed filtering (rules).\n\tid: '{rule}'\n" for _ in lines)
            return subprocess.CompletedProcess(command, 0, out, "")
        return subprocess.CompletedProcess(command, 0, "", "")


def ideal_wazuh(lines):
    url = url_of(lines[-1])
    if "search" in url and "%27" in url:
        return "100500"
    if "Feedbacks" in url:
        return "100502" if len(lines) >= FREQUENCY else "100501"
    return "31100"


def test_logtest_all_pass_and_file_removed():
    specs, notes = build_rules(FINDINGS[:3], 100500)
    docker = FakeDocker(ideal_wazuh)
    results = run_logtest("wazuh", render_xml(specs, notes), specs, run=docker)
    assert [r.ok for r in results] == [True, True, True, True]
    commands = [c for c, _ in docker.calls]
    assert TEST_RULES_PATH in commands[0][-1]                 # önce dosya yazıldı
    assert commands[-1][-2:] == ["-f", TEST_RULES_PATH]       # en sonda silindi


def test_logtest_reports_shadowing_rule():
    specs, notes = build_rules(FINDINGS[:1], 100500)
    results = run_logtest("wazuh", render_xml(specs, notes), specs, run=FakeDocker(lambda lines: "100101"))
    attack = results[0]
    assert not attack.ok and "öne geçti: 100101" in attack.message


def test_logtest_reports_false_positive():
    specs, notes = build_rules(FINDINGS[:1], 100500)
    results = run_logtest("wazuh", render_xml(specs, notes), specs, run=FakeDocker(lambda lines: "100500"))
    benign = results[1]
    assert not benign.ok and "YANLIŞ ALARM" in benign.message


def test_logtest_write_failure_raises_and_removes_nothing():
    specs, notes = build_rules(FINDINGS[:1], 100500)
    docker = FakeDocker(ideal_wazuh, write_ok=False)
    with pytest.raises(RuntimeError, match="yazılamadı"):
        run_logtest("wazuh", render_xml(specs, notes), specs, run=docker)
    assert len(docker.calls) == 1
