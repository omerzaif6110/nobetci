import json
from pathlib import Path

from typer.testing import CliRunner

from nobetci.cli import app

runner = CliRunner()
EXAMPLE_CONFIG = str(Path(__file__).parent.parent / "examples" / "config.yaml")


def test_help_lists_commands():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ["scan", "verify", "rules", "harden", "retest", "evidence", "report", "run", "check"]:
        assert command in result.output


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "nobetci" in result.output


def test_check_with_example_config():
    result = runner.invoke(app, ["check", "--config", EXAMPLE_CONFIG])
    assert result.exit_code == 0
    assert "Kapsam kontrolü geçti" in result.output


def test_check_rejects_out_of_scope_target(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(
        'operator: "x"\ntarget: "http://example.com"\nscope:\n  allowed_hosts: [localhost]\n',
        encoding="utf-8",
    )
    result = runner.invoke(app, ["check", "--config", str(config)])
    assert result.exit_code == 2
    assert "HATA" in result.output


def test_missing_config_gives_clear_error(tmp_path):
    result = runner.invoke(app, ["scan", "--config", str(tmp_path / "yok.yaml")])
    assert result.exit_code == 2
    assert "bulunamadı" in result.output


def test_scan_imports_zap_json(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(
        'operator: "x"\ntarget: "http://127.0.0.1:8080"\n'
        f'output_dir: "{tmp_path / "out"}"\n'
        "scope:\n  allowed_hosts: [127.0.0.1]\n",
        encoding="utf-8",
    )
    fixture = Path(__file__).parent / "fixtures" / "zap_alerts.json"
    result = runner.invoke(app, ["scan", "-c", str(config), "--zap-json", str(fixture)])
    assert result.exit_code == 0, result.output
    assert "9 bulgu kaydedildi" in result.output
    assert "SQL enjeksiyonu" in result.output
    assert json.loads((tmp_path / "out" / "findings.json").read_text(encoding="utf-8"))


def test_scan_bad_zap_json(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{bozuk", encoding="utf-8")
    result = runner.invoke(app, ["scan", "-c", EXAMPLE_CONFIG, "--zap-json", str(bad)])
    assert result.exit_code == 2
    assert "okunamadı" in result.output


def test_every_command_has_help():
    for command in (["scan"], ["verify"], ["rules"], ["harden"], ["retest"], ["report"], ["run"],
                    ["evidence", "collect"], ["evidence", "verify"]):
        result = runner.invoke(app, [*command, "--help"])
        assert result.exit_code == 0, command


def test_scan_when_zap_is_down(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(
        'operator: "x"\ntarget: "http://127.0.0.1:8080"\n'
        f'output_dir: "{tmp_path / "out"}"\n'
        "scope:\n  allowed_hosts: [127.0.0.1]\n"
        'zap:\n  api_url: "http://127.0.0.1:1"\n  api_key: "test"\n',
        encoding="utf-8",
    )
    result = runner.invoke(app, ["scan", "-c", str(config)])
    assert result.exit_code == 3
    assert "ZAP API'ye bağlanılamadı" in result.output
    assert "start-zap.sh" in result.output


def test_verify_without_findings_file(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(
        f'operator: "x"\ntarget: "http://127.0.0.1:8080"\noutput_dir: "{tmp_path / "out"}"\n'
        "scope:\n  allowed_hosts: [127.0.0.1]\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["verify", "-c", str(config)])
    assert result.exit_code == 2
    assert "Önce 'nobetci scan'" in result.output


def test_evidence_verify_missing_package(tmp_path):
    result = runner.invoke(app, ["evidence", "verify", str(tmp_path / "yok.zip")])
    assert result.exit_code == 2
    assert "Paket bulunamadı" in result.output


def test_evidence_verify_not_a_zip(tmp_path):
    bad = tmp_path / "bozuk.zip"
    bad.write_text("zip değil", encoding="utf-8")
    result = runner.invoke(app, ["evidence", "verify", str(bad)])
    assert result.exit_code == 1
    assert "okunamadı" in result.output


def test_evidence_collect_requires_verified_findings(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "findings.json").write_text(json.dumps([{
        "id": "F-1", "type": "sqli", "cwe": 89, "severity": "high", "url": "http://127.0.0.1:8080/",
        "method": "GET", "param": "q", "evidence": "", "verified": False}]), encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(f'operator: "x"\ntarget: "http://127.0.0.1:8080"\noutput_dir: "{out}"\n'
                      "scope:\n  allowed_hosts: [127.0.0.1]\n", encoding="utf-8")
    result = runner.invoke(app, ["evidence", "collect", "-c", str(config)])
    assert result.exit_code == 1
    assert "Doğrulanmış bulgu yok" in result.output


def test_rules_without_findings_file(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(f'operator: "x"\ntarget: "http://127.0.0.1:8080"\noutput_dir: "{tmp_path / "out"}"\n'
                      "scope:\n  allowed_hosts: [127.0.0.1]\n", encoding="utf-8")
    result = runner.invoke(app, ["rules", "-c", str(config)])
    assert result.exit_code == 2


def test_rules_no_test_writes_xml(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "findings.json").write_text(json.dumps([{
        "id": "F-1", "type": "sqli", "cwe": 89, "severity": "high",
        "url": "http://127.0.0.1:8080/rest/products/search?q=a%27", "method": "GET", "param": "q",
        "evidence": "", "verified": True}]), encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(f'operator: "x"\ntarget: "http://127.0.0.1:8080"\noutput_dir: "{out}"\n'
                      "scope:\n  allowed_hosts: [127.0.0.1]\n", encoding="utf-8")
    result = runner.invoke(app, ["rules", "-c", str(config), "--no-test"])
    assert result.exit_code == 0, result.output
    assert "1 kural tanımı üretildi" in result.output
    assert 'id="100500"' in (out / "rules" / "nobetci_rules.xml").read_text(encoding="utf-8")


def test_harden_without_findings(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(f'operator: "x"\ntarget: "http://127.0.0.1:8080"\noutput_dir: "{tmp_path / "out"}"\n'
                      "scope:\n  allowed_hosts: [127.0.0.1]\n", encoding="utf-8")
    assert runner.invoke(app, ["harden", "-c", str(config)]).exit_code == 2


def test_harden_no_check_writes_files(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "findings.json").write_text(json.dumps([{
        "id": "F-1", "type": "sqli", "cwe": 89, "severity": "high",
        "url": "http://127.0.0.1:8080/rest/products/search?q=a%27", "method": "GET", "param": "q",
        "evidence": "", "verified": True}]), encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(f'operator: "x"\ntarget: "http://127.0.0.1:8080"\noutput_dir: "{out}"\n'
                      "scope:\n  allowed_hosts: [127.0.0.1]\n", encoding="utf-8")
    result = runner.invoke(app, ["harden", "-c", str(config), "--no-check"])
    assert result.exit_code == 0, result.output
    assert "UYGULANMADI" in result.output
    hardening = out / "hardening"
    assert "map " in (hardening / "conf.d" / "nobetci_http.conf").read_text(encoding="utf-8")
    assert "return 403" in (hardening / "conf.d" / "nobetci" / "nobetci_server.conf").read_text(encoding="utf-8")
    assert "Deneme yapılmadı." in (hardening / "ONERILER.md").read_text(encoding="utf-8")


def test_retest_without_findings(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(f'operator: "x"\ntarget: "http://127.0.0.1:8080"\noutput_dir: "{tmp_path / "out"}"\n'
                      "scope:\n  allowed_hosts: [127.0.0.1]\n", encoding="utf-8")
    assert runner.invoke(app, ["retest", "-c", str(config)]).exit_code == 2


def test_retest_target_down_does_not_report_fixes(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "findings.json").write_text(json.dumps([{
        "id": "F-1", "type": "sqli", "cwe": 89, "severity": "high",
        "url": "http://127.0.0.1:1/rest/products/search?q=a%27", "method": "GET", "param": "q",
        "evidence": "", "verified": True}]), encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(f'operator: "x"\ntarget: "http://127.0.0.1:1"\noutput_dir: "{out}"\n'
                      "scope:\n  allowed_hosts: [127.0.0.1]\n", encoding="utf-8")
    result = runner.invoke(app, ["retest", "-c", str(config)])
    assert result.exit_code == 3
    assert "ulaşılamadı" in result.output and "KAPANDI" not in result.output
    assert not (out / "retest.json").exists()


def test_report_with_empty_output_dir(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(f'operator: "Ömer"\ntarget: "http://127.0.0.1:8080"\noutput_dir: "{tmp_path / "out"}"\n'
                      "scope:\n  allowed_hosts: [127.0.0.1]\n", encoding="utf-8")
    result = runner.invoke(app, ["report", "-c", str(config)])
    assert result.exit_code == 0, result.output
    assert "YOK (adım çalıştırılmadı)" in result.output
    html = (tmp_path / "out" / "rapor.html").read_text(encoding="utf-8")
    assert "Ömer" in html and "çalıştırılmadı" in html


def test_report_custom_output(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(f'operator: "x"\ntarget: "http://127.0.0.1:8080"\noutput_dir: "{tmp_path / "out"}"\n'
                      "scope:\n  allowed_hosts: [127.0.0.1]\n", encoding="utf-8")
    target = tmp_path / "baska" / "r.html"
    assert runner.invoke(app, ["report", "-c", str(config), "-o", str(target)]).exit_code == 0
    assert target.read_text(encoding="utf-8").startswith("<!doctype html>")


def offline_config(tmp_path):
    """Kapalı bir porta işaret eden yapılandırma: testte hiçbir gerçek hedefe istek gitmez."""
    config = tmp_path / "config.yaml"
    config.write_text(
        f'operator: "Test"\ntarget: "http://127.0.0.1:1"\noutput_dir: "{tmp_path / "out"}"\n'
        "scope:\n  allowed_hosts: [127.0.0.1]\n"
        "wazuh:\n  enabled: false\n",
        encoding="utf-8",
    )
    return config


def test_run_end_to_end_offline(tmp_path):
    # Test verisindeki adresler gerçek lab'ı (8080) gösteriyor; testte kapalı porta çevrilir ki
    # doğrulama adımı çalışan hiçbir sisteme istek atmasın.
    original = (Path(__file__).parent / "fixtures" / "zap_alerts.json").read_text(encoding="utf-8")
    fixture = tmp_path / "zap_alerts.json"
    fixture.write_text(original.replace("127.0.0.1:8080", "127.0.0.1:1"), encoding="utf-8")
    result = runner.invoke(app, ["run", "-c", str(offline_config(tmp_path)), "--zap-json", str(fixture), "--no-pcap"])
    assert result.exit_code == 0, result.output
    for banner in ("[1/7] Tarama", "[2/7] Doğrulama", "[7/7] Rapor"):
        assert banner in result.output
    # Hedef kapalı: hiçbir bulgu doğrulanamaz, kanıt adımı hata verir ama akış sürer ve rapor üretilir
    assert "Yeniden test (geçici kopyada)    ATLANDI" in result.output
    assert "Adli kanıt paketi                HATA" in result.output
    assert (tmp_path / "out" / "rapor.html").is_file()
    findings = json.loads((tmp_path / "out" / "findings.json").read_text(encoding="utf-8"))
    assert findings and not any(f["verified"] for f in findings)
    assert all("127.0.0.1:1/" in f["url"] or f["url"].endswith("127.0.0.1:1") for f in findings)


def test_run_stops_when_scan_fails_but_still_reports(tmp_path):
    bad = tmp_path / "bozuk.json"
    bad.write_text("{", encoding="utf-8")
    result = runner.invoke(app, ["run", "-c", str(offline_config(tmp_path)), "--zap-json", str(bad)])
    assert result.exit_code == 1
    assert "akış durduruldu" in result.output
    assert "[2/7] Doğrulama" not in result.output
    assert (tmp_path / "out" / "rapor.html").is_file()
