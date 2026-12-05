"""Kanıt toplama, paketleme ve paket doğrulama testleri (tshark ve Docker olmadan)."""

import json
import subprocess
import zipfile
from pathlib import Path

import pytest
import requests
from requests.adapters import BaseAdapter

from nobetci.config import load_config
from nobetci.evidence import collector as collector_module
from nobetci.evidence import custody
from nobetci.evidence.collector import Capture, collect, http_text
from nobetci.evidence.package import build_manifest, package, record_verification, verify_package
from nobetci.models import Finding

LAB = json.loads((Path(__file__).parent / "fixtures" / "http_lab.json").read_text(encoding="utf-8"))
BASE = "http://127.0.0.1:8080"


class LoggingHTTP(BaseAdapter):
    """Kayıtlı lab yanıtlarını döndürür ve her isteği nginx gibi access log'a yazar."""

    def __init__(self, log_path: Path):
        super().__init__()
        self.log_path = log_path

    def send(self, request, **kwargs):
        data = LAB.get(f"{request.method} {request.url}", {"status": 404, "headers": {}, "body": ""})
        target = request.url.replace(BASE, "")
        with self.log_path.open("a", encoding="utf-8") as log:
            log.write(f'172.30.20.1 - - [05/Dec/2026:09:20:42 +0000] "{request.method} {target} HTTP/1.1" '
                      f'{data["status"]} 30 "-" "python-requests"\n')
        response = requests.Response()
        response.status_code, response.reason = data["status"], "TEST"
        response.headers.update(data["headers"])
        response._content = data["body"].encode("utf-8")
        response.url, response.request = request.url, request
        return response

    def close(self):
        pass


class FakeDocker:
    """`docker exec` çağrılarını taklit eder: Wazuh alarm dosyası bellekte tutulur."""

    def __init__(self, nginx_log: Path):
        self.nginx_log = nginx_log
        self.alerts = '{"rule":{"id":"502"},"full_log":"ossec: Manager started."}\n'

    def __call__(self, command, **kwargs):
        if "stat" in command:
            out = str(len(self.alerts.encode()))
        else:  # tail -c +N: o ana kadar nginx'e yazılan SQLi satırları için alarm üret
            for line in self.nginx_log.read_text(encoding="utf-8").splitlines():
                if "%27" in line and line not in self.alerts:
                    self.alerts += json.dumps({"rule": {"id": "100101"}, "full_log": line}) + "\n"
            start = int(command[-2].lstrip("+")) - 1
            out = self.alerts.encode()[start:].decode()
        return subprocess.CompletedProcess(command, 0, stdout=out, stderr="")


@pytest.fixture
def env(tmp_path):
    nginx_log = tmp_path / "access.log"
    nginx_log.write_text("eski satır /rest/products/search?q=eski\n", encoding="utf-8")
    config = tmp_path / "config.yaml"
    config.write_text(
        'operator: "Test Operatör"\n'
        f'target: "{BASE}"\noutput_dir: "{tmp_path / "out"}"\n'
        "scope:\n  allowed_hosts: [127.0.0.1]\n"
        f'nginx:\n  access_log: "{nginx_log}"\n'
        'wazuh:\n  enabled: true\n  container: "wazuh-test"\n',
        encoding="utf-8",
    )
    cfg = load_config(config)
    session = cfg.session()
    session.mount("http://", LoggingHTTP(nginx_log))
    return cfg, session, nginx_log, tmp_path


def findings():
    sqli = Finding(id="F-sqli", type="sqli", cwe=89, severity="high", param="q", method="GET",
                   url=BASE + "/rest/products/search?q=elma%27", evidence="", verified=True)
    access = Finding(id="F-access", type="broken_access", cwe=862, severity="medium", param="", method="GET",
                     url=BASE + "/api/Feedbacks", evidence="", verified=True)
    unverified = Finding(id="F-redir", type="open_redirect", cwe=601, severity="high", param="to", method="GET",
                         url=BASE + "/redirect?to=x", evidence="", verified=False)
    return [sqli, access, unverified]


def run_collect(env, raw_files=()):
    cfg, session, nginx_log, tmp_path = env
    run_dir = tmp_path / "out" / "evidence" / "EV-test"
    col, results = collect(cfg, findings(), run_dir, raw_files=raw_files, session=session, capture=False,
                           wazuh_run=FakeDocker(nginx_log), wazuh_wait=0)
    return cfg, run_dir, col, results


def make_package(env):
    cfg, run_dir, col, results = run_collect(env)
    summary = package(cfg, run_dir, build_manifest(cfg, run_dir, results, col.notes))
    return cfg, run_dir, summary


# --- Toplama ----------------------------------------------------------------

def test_only_verified_findings_get_folders(env):
    _, run_dir, _, results = run_collect(env)
    assert sorted(p.name for p in run_dir.iterdir() if p.name.startswith("F-")) == ["F-access", "F-sqli"]
    assert all(r["still_verified"] for r in results)


def test_sqli_folder_contents(env):
    _, run_dir, _, _ = run_collect(env)
    folder = run_dir / "F-sqli"
    assert sorted(p.name for p in folder.iterdir()) == [
        "http_1.txt", "http_2.txt", "nginx_access.log", "result.json", "wazuh_alerts.json"]
    assert "HTTP/1.1 500" in (folder / "http_2.txt").read_text(encoding="utf-8")


def test_nginx_lines_only_from_this_collection(env):
    _, run_dir, _, _ = run_collect(env)
    lines = (run_dir / "F-sqli" / "nginx_access.log").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2                       # normal + tırnaklı istek
    assert not any("eski" in line for line in lines)


def test_wazuh_alerts_matched_by_exact_nginx_line(env):
    _, run_dir, _, _ = run_collect(env)
    sqli_alerts = (run_dir / "F-sqli" / "wazuh_alerts.json").read_text(encoding="utf-8").splitlines()
    assert [json.loads(a)["rule"]["id"] for a in sqli_alerts] == ["100101"]
    # /api/Feedbacks için alarm yok: tespit boşluğu kanıta olduğu gibi yansır
    assert (run_dir / "F-access" / "wazuh_alerts.json").read_text(encoding="utf-8") == ""


def test_every_file_recorded_in_custody(env):
    _, run_dir, _, _ = run_collect(env)
    entries = custody.read_entries(run_dir / "custody.log")
    recorded = {e["detail"]["file"] for e in entries if e["action"] == "collected"}
    on_disk = {p.relative_to(run_dir).as_posix() for p in run_dir.rglob("*") if p.is_file()} - {"custody.log"}
    assert recorded == on_disk
    assert all(e["operator"] == "Test Operatör" for e in entries)
    assert custody.verify_chain(run_dir / "custody.log") == []


def test_raw_scanner_output_copied_as_context(env):
    raw = env[3] / "zap_alerts.json"
    raw.write_text('{"alerts": []}', encoding="utf-8")
    _, run_dir, _, _ = run_collect(env, raw_files=[raw])
    assert (run_dir / "context" / "zap_alerts.json").is_file()
    assert (run_dir / "context" / "findings.json").is_file()


def test_existing_evidence_folder_is_never_overwritten(env):
    run_collect(env)
    with pytest.raises(FileExistsError):
        run_collect(env)


def test_wazuh_down_is_noted_not_fatal(env):
    cfg, session, _, tmp_path = env

    def broken(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, stdout="", stderr="No such container: wazuh-test")

    col, results = collect(cfg, findings(), tmp_path / "ev", session=session, capture=False,
                           wazuh_run=broken, wazuh_wait=0)
    assert len(results) == 2
    assert any("Wazuh" in note and "No such container" in note for note in col.notes)
    assert not (tmp_path / "ev" / "F-sqli" / "wazuh_alerts.json").exists()


def test_missing_tshark_is_reported(monkeypatch, tmp_path):
    def no_tshark(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(collector_module.subprocess, "Popen", no_tshark)
    capture = Capture("lo", 8080, tmp_path / "c.pcap")
    assert capture.error == "tshark bulunamadı"


def test_http_text_marks_binary_body():
    exchange = {"time": "2026-12-05T00:00:00Z",
                "request": {"method": "GET", "url": BASE + "/ftp/a.kdbx", "headers": {}},
                "response": {"status": 200, "reason": "OK", "headers": {}, "body_size": 3246,
                             "body_sha256": "ab" * 32, "body_excerpt": None}}
    text = http_text(exchange)
    assert "GET /ftp/a.kdbx HTTP/1.1" in text and "Host: 127.0.0.1:8080" in text
    assert "[ikili içerik saklanmadı: 3246 bayt]" in text


# --- Paketleme ve doğrulama -------------------------------------------------

def test_package_creates_zip_sidecar_and_summary(env):
    cfg, run_dir, summary = make_package(env)
    zip_path = Path(summary["zip"])
    assert zip_path.is_file()
    sidecar = Path(f"{zip_path}.sha256").read_text(encoding="utf-8")
    assert sidecar == f"{summary['zip_sha256']}  {zip_path.name}\n"     # sha256sum -c biçimi
    latest = json.loads((run_dir.parent / "latest.json").read_text(encoding="utf-8"))
    assert latest["custody_head"] == custody.head_hash(run_dir / "custody.log")


def test_manifest_contents(env):
    cfg, run_dir, _ = make_package(env)
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["case"]["operator"] == "Test Operatör"
    assert manifest["case"]["target"] == BASE
    assert manifest["tool"]["name"] == "nobetci"
    assert {f["id"] for f in manifest["findings"]} == {"F-sqli", "F-access"}
    assert all(len(f["sha256"]) == 64 for f in manifest["files"])
    assert custody.read_entries(run_dir / "custody.log")[-1]["action"] == "packaged"


def test_intact_package_passes(env):
    _, _, summary = make_package(env)
    checks, digest = verify_package(summary["zip"])
    assert all(c.ok for c in checks), [c.message for c in checks if not c.ok]
    assert digest == summary["zip_sha256"]


def test_verification_is_appended_to_working_log_not_zip(env):
    _, run_dir, summary = make_package(env)
    checks, digest = verify_package(summary["zip"])
    entry = record_verification(summary["zip"], checks, "Denetçi", digest)
    assert entry["action"] == "verified" and entry["detail"]["result"] == "geçti"
    # Paketin kendisi değişmedi; tekrar doğrulama yine geçer
    checks_again, digest_again = verify_package(summary["zip"])
    assert digest_again == digest and all(c.ok for c in checks_again)


def rebuild_zip(zip_path: Path, change):
    """Paketi açıp `change(dosyalar)` ile değiştirir ve aynı adla yeniden yazar."""
    with zipfile.ZipFile(zip_path) as archive:
        files = {name: archive.read(name) for name in archive.namelist()}
    change(files)
    with zipfile.ZipFile(zip_path, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)


def failed(checks):
    return " | ".join(c.message for c in checks if not c.ok)


def test_tampered_evidence_file_detected(env):
    _, _, summary = make_package(env)

    def change(files):
        files["EV-test/F-sqli/http_2.txt"] = files["EV-test/F-sqli/http_2.txt"].replace(b"500", b"200")

    rebuild_zip(Path(summary["zip"]), change)
    message = failed(verify_package(summary["zip"])[0])
    assert "Paket hash'i değişmiş" in message
    assert "hash tutmuyor: F-sqli/http_2.txt" in message


def test_added_and_removed_files_detected(env):
    _, _, summary = make_package(env)

    def change(files):
        del files["EV-test/F-access/http_1.txt"]
        files["EV-test/F-access/sahte.txt"] = b"eklenen dosya"

    rebuild_zip(Path(summary["zip"]), change)
    message = failed(verify_package(summary["zip"])[0])
    assert "eksik: F-access/http_1.txt" in message
    assert "sahte.txt" in message


def test_file_and_manifest_both_forged_detected(env):
    # Saldırgan dosyayı değiştirip manifest'teki hash'i de güncellese bile
    # gözetim zinciri ve "packaged" satırı tutmaz.
    _, _, summary = make_package(env)

    def change(files):
        import hashlib
        new = b"sahte kanit\n"
        files["EV-test/F-sqli/http_2.txt"] = new
        manifest = json.loads(files["EV-test/manifest.json"])
        for f in manifest["files"]:
            if f["path"] == "F-sqli/http_2.txt":
                f["sha256"] = hashlib.sha256(new).hexdigest()
        files["EV-test/manifest.json"] = json.dumps(manifest).encode()

    rebuild_zip(Path(summary["zip"]), change)
    message = failed(verify_package(summary["zip"])[0])
    assert "Zincirde kaydı olmayan" in message
    assert "Manifest paketlemeden sonra değiştirilmiş" in message


def test_tampered_custody_inside_zip_detected(env):
    _, _, summary = make_package(env)

    def change(files):
        lines = files["EV-test/custody.log"].decode().splitlines()
        del lines[1]
        files["EV-test/custody.log"] = ("\n".join(lines) + "\n").encode()

    rebuild_zip(Path(summary["zip"]), change)
    message = failed(verify_package(summary["zip"])[0])
    assert "Gözetim zinciri bozuk" in message
    assert "Çalışma kaydı paketteki zincirle uyuşmuyor" in message


def test_missing_sidecar_is_a_failure(env):
    _, _, summary = make_package(env)
    Path(f"{summary['zip']}.sha256").unlink()
    assert "Yan dosya" in failed(verify_package(summary["zip"])[0])
