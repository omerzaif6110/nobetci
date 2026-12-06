"""Rapor verisi toplama testleri: önceki adımların çıktıları geçici bir out/ klasörüne yazılır."""

import json

import pytest

from nobetci.config import load_config
from nobetci.detection.wazuh import build_rules, render_xml
from nobetci.models import Finding, save_findings
from nobetci.report.builder import collect_report_data

BASE = "http://127.0.0.1:8080"


def f(fid, ftype, severity, verified, note="", **kw):
    kw.setdefault("param", "")
    return Finding(id=fid, type=ftype, cwe=None, severity=severity, url=BASE + kw.pop("path", "/"),
                   method="GET", evidence="", verified=verified, verify_note=note, **kw)


FINDINGS = [
    f("F-low", "missing_headers", "medium", True, "CSP script-src içinde 'unsafe-eval' var.",
      plugin_id="10055", title="CSP: script-src unsafe-eval", path="/ftp/"),
    f("F-sqli", "sqli", "high", True, "SQLITE_ERROR", param="q", path="/rest/products/search?q=a%27"),
    f("F-redir", "open_redirect", "high", False, "Dış adrese yönlendirme yapılmadı", param="to",
      path="/redirect?to=x"),
    f("F-manual", "unknown", "info", False, "Otomatik doğrulayıcı yok; manuel inceleme gerekli.",
      title="Modern Web Application"),
]


@pytest.fixture
def cfg(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(f'operator: "Test Operatör"\ntarget: "{BASE}"\noutput_dir: "{tmp_path / "out"}"\n'
                    "scope:\n  allowed_hosts: [127.0.0.1, localhost]\n", encoding="utf-8")
    return load_config(path)


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data, ensure_ascii=False), encoding="utf-8")


def test_empty_output_dir_does_not_crash(cfg):
    data = collect_report_data(cfg)
    assert data["findings"] == [] and data["summary"]["total"] == 0
    assert data["summary"]["raw_alerts"] is None
    for section in ("rules", "hardening", "evidence", "retest"):
        assert data[section] == {"available": False}
    assert data["meta"]["operator"] == "Test Operatör"
    assert data["meta"]["allowed_hosts"] == ["127.0.0.1", "localhost"]


def test_findings_sorted_and_labelled(cfg):
    save_findings(FINDINGS, cfg.output_dir / "findings.json")
    data = collect_report_data(cfg)
    # Önce doğrulananlar (şiddete göre), sonra manuel, en son elenenler
    assert [r["id"] for r in data["findings"]] == ["F-sqli", "F-low", "F-manual", "F-redir"]
    sqli = data["findings"][0]
    assert (sqli["status"], sqli["type_label"], sqli["severity_label"]) == ("DOĞRULANDI", "SQL enjeksiyonu", "Yüksek")
    assert [m["id"] for m in data["manual"]] == ["F-manual"]


def test_summary_counts(cfg):
    save_findings(FINDINGS, cfg.output_dir / "findings.json")
    write(cfg.output_dir / "zap_alerts.json", {"alerts": [{}] * 623})
    summary = collect_report_data(cfg)["summary"]
    assert (summary["raw_alerts"], summary["total"], summary["verified"], summary["eliminated"], summary["manual"]) \
        == (623, 4, 2, 1, 1)
    # Şiddet dağılımı yalnızca doğrulanmış bulguları sayar (elenen yüksek şiddetli yönlendirme sayılmaz)
    assert {s["severity"]: s["count"] for s in summary["by_severity"]} == {"high": 1, "medium": 1, "low": 0, "info": 0}


def test_rules_section_reads_xml_comments_and_logtest(cfg):
    specs, notes = build_rules(FINDINGS, 100500)
    write(cfg.output_dir / "rules" / "nobetci_rules.xml", render_xml(specs, notes))
    write(cfg.output_dir / "rules" / "logtest.json", [{"ok": True}, {"ok": True}, {"ok": False}])
    rules = collect_report_data(cfg)["rules"]
    assert [r["id"] for r in rules["rules"]] == ["100500"]
    assert rules["rules"][0]["level"] == "12" and "SQL" in rules["rules"][0]["description"]
    assert any("access log" in n for n in rules["notes"])          # CSP için kural üretilmedi notu
    assert rules["logtest_passed"] == 2


def test_hardening_section(cfg):
    save_findings(FINDINGS, cfg.output_dir / "findings.json")
    write(cfg.output_dir / "hardening" / "ONERILER.md", "# öneriler")
    write(cfg.output_dir / "hardening" / "nginx_t.txt", "nginx: configuration file /etc/nginx/nginx.conf test is successful")
    hardening = collect_report_data(cfg)["hardening"]
    assert hardening["syntax_checked"] and hardening["syntax_ok"]
    titles = [r["title"] for r in hardening["remedies"]]
    assert any("CSP" in t for t in titles) and any("SQL" in t for t in titles)


def test_evidence_section_uses_latest_and_manifest(cfg):
    write(cfg.output_dir / "evidence" / "latest.json", {
        "run_id": "EV-1", "zip": "out/evidence/EV-1.zip", "zip_sha256": "ab" * 32,
        "custody_head": "cd" * 32, "file_count": 2, "created_at": "2026-12-05T00:00:00Z"})
    write(cfg.output_dir / "evidence" / "EV-1" / "manifest.json", {
        "case": {"operator": "Paketi Toplayan"}, "notes": ["Wazuh kapalı"],
        "files": [{"path": "F-sqli/http_1.txt", "sha256": "ef" * 32, "size": 10}]})
    evidence = collect_report_data(cfg)["evidence"]
    assert evidence["zip_sha256"] == "ab" * 32 and evidence["custody_head"] == "cd" * 32
    assert evidence["operator"] == "Paketi Toplayan"               # paketi kim topladıysa o yazılır
    assert evidence["files"][0]["path"] == "F-sqli/http_1.txt" and evidence["notes"] == ["Wazuh kapalı"]


def test_retest_section(cfg):
    write(cfg.output_dir / "retest.json", {
        "created_at": "2026-12-06T00:00:00Z", "target": BASE, "tested_url": "http://127.0.0.1:8081",
        "staged": True, "summary": {"KAPANDI": 1}, "rows": [{"id": "F-low", "change": "KAPANDI"}],
        "outcomes": {"F-low": {"exchanges": ["büyük veri"]}}})
    retest = collect_report_data(cfg)["retest"]
    assert retest["staged"] and retest["summary"] == {"KAPANDI": 1}
    assert "outcomes" not in retest                               # ham istek/yanıtlar rapora taşınmaz
