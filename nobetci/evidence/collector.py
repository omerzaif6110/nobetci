"""Doğrulanan bulgular için adli kanıt toplama.

Her doğrulanan bulgu için ayrı bir klasör oluşturulur. Doğrulama isteği tshark kaydı
altında yeniden gönderilir; böylece aynı anın üç bağımsız kaydı elde edilir:
  - http_N.txt          ham HTTP istek ve yanıtı (aracın gördüğü)
  - capture.pcap        ağ trafiği (tshark'ın gördüğü)
  - nginx_access.log    sunucunun yazdığı log satırları (sunucunun gördüğü)
  - wazuh_alerts.json   Wazuh'un ürettiği alarmlar (SIEM'in gördüğü; Wazuh açıksa)
Toplanan her dosya hash'lenir ve gözetim zincirine "collected" olarak işlenir.

Log satırları dosya ofsetiyle alınır: istekten önce dosyanın boyutu not edilir,
sonra yalnızca o noktadan sonra eklenen satırlar okunur. Böylece eski satırlar karışmaz.
"""

from __future__ import annotations

import hashlib
import json
import select
import signal
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit

from nobetci.config import Config
from nobetci.evidence import custody
from nobetci.models import Finding, save_findings, utc_now
from nobetci.verify import run_verifier

CAPTURE_READY_TIMEOUT = 10
# tshark "Capturing on" yazdıktan sonra kayıt birkaç yüz ms içinde gerçekten başlıyor;
# beklemeden istek atılırsa ilk paketler kaçıyor (canlı lab'da görüldü).
CAPTURE_SETTLE_SECONDS = 1.0
WAZUH_WAIT_SECONDS = 8


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def http_text(exchange: dict) -> str:
    """Kaydedilmiş istek/yanıtı okunabilir ham HTTP metnine çevirir."""
    request, response = exchange["request"], exchange["response"]
    parts = urlsplit(request["url"])
    target = parts.path + (f"?{parts.query}" if parts.query else "")
    headers = {"Host": parts.netloc, **request["headers"]}

    lines = [f"# Zaman (UTC): {exchange['time']}", f"{request['method']} {target} HTTP/1.1"]
    lines += [f"{k}: {v}" for k, v in headers.items()]
    lines += ["", f"HTTP/1.1 {response['status']} {response['reason']}"]
    lines += [f"{k}: {v}" for k, v in response["headers"].items()]
    lines.append("")
    if response["body_excerpt"] is None:
        lines.append(f"[ikili içerik saklanmadı: {response['body_size']} bayt]")
    else:
        lines.append(response["body_excerpt"])
    lines += ["", f"# Gövde: {response['body_size']} bayt, SHA-256 {response['body_sha256']}"]
    return "\n".join(lines) + "\n"


class FileTail:
    """Bir log dosyasına bundan sonra eklenecek satırları okur."""

    def __init__(self, path: Path | None):
        self.path = path
        self.offset = path.stat().st_size if path and path.is_file() else 0

    def read_new(self) -> list[str]:
        if not self.path or not self.path.is_file():
            return []
        with self.path.open("rb") as handle:
            handle.seek(self.offset)
            data = handle.read()
        self.offset += len(data)
        return data.decode("utf-8", "replace").splitlines()


class WazuhTail:
    """Wazuh manager konteynerindeki alarm dosyasına eklenen satırları okur (docker exec)."""

    def __init__(self, container: str, path: str, run=subprocess.run):
        self.container, self.path, self.run = container, path, run
        self.offset = int(self._exec(["stat", "-c", "%s", path]).strip())

    def _exec(self, command: list[str]) -> str:
        result = self.run(["docker", "exec", self.container, *command],
                          capture_output=True, text=True, timeout=20)
        if result.returncode != 0:
            raise RuntimeError(result.stderr.strip() or "docker exec başarısız")
        return result.stdout

    def read_new(self) -> list[str]:
        # tail -c +N: N. bayttan itibaren (1 tabanlı)
        data = self._exec(["tail", "-c", f"+{self.offset + 1}", self.path])
        self.offset += len(data.encode("utf-8"))
        return data.splitlines()


class Capture:
    """tshark ile pcap kaydı. Başlatılamazsa `error` dolu olur ve kayıt atlanır."""

    def __init__(self, interface: str, port: int, path: Path):
        self.path, self.process, self.error = path, None, ""
        command = ["tshark", "-i", interface, "-f", f"tcp port {port}", "-F", "pcap", "-w", str(path), "-q"]
        try:
            self.process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        except FileNotFoundError:
            self.error = "tshark bulunamadı"
            return
        # tshark hazır olduğunda stderr'e "Capturing on ..." yazar; ondan önce istek atılmaz.
        deadline = time.monotonic() + CAPTURE_READY_TIMEOUT
        while time.monotonic() < deadline:
            ready, _, _ = select.select([self.process.stderr], [], [], 0.5)
            if ready:
                line = self.process.stderr.readline()
                if "Capturing on" in line:
                    time.sleep(CAPTURE_SETTLE_SECONDS)
                    return
                if not line and self.process.poll() is not None:
                    break
        self.error = "tshark kayda başlayamadı (yetki ya da arayüz sorunu)"
        self.stop()

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            time.sleep(0.5)  # son paketlerin yazılması için
            self.process.send_signal(signal.SIGINT)
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()


def _target_port(cfg: Config) -> int:
    parts = urlsplit(cfg.target)
    return parts.port or (443 if parts.scheme == "https" else 80)


def _matching(lines: list[str], finding: Finding) -> list[str]:
    path = urlsplit(finding.url).path
    return [line for line in lines if path in line]


def _alerts_for(alert_lines: list[str], nginx_lines: list[str]) -> list[str]:
    """Wazuh alarmlarından, full_log alanı bu bulgunun nginx satırlarından biri olanları seçer.

    Aynı URL'yi paylaşan bulgular (ör. aynı sayfadaki farklı CSP zayıflıkları) böylece
    birbirinin alarmını almaz.
    """
    wanted = set(nginx_lines)
    selected = []
    for line in alert_lines:
        try:
            if json.loads(line).get("full_log") in wanted:
                selected.append(line)
        except ValueError:
            continue
    return selected


class Collector:
    def __init__(self, cfg: Config, run_dir: Path, session=None, capture: bool = True, wazuh_run=subprocess.run):
        self.cfg, self.run_dir = cfg, run_dir
        self.session = session or cfg.session()
        self.capture = capture
        self.custody_path = run_dir / "custody.log"
        self.notes: list[str] = []
        self.nginx_lines: dict[str, list[str]] = {}
        self.wazuh = None
        if cfg.wazuh_enabled and cfg.wazuh_container:
            try:
                self.wazuh = WazuhTail(cfg.wazuh_container, cfg.wazuh_alerts_path, run=wazuh_run)
            except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as exc:
                self.notes.append(f"Wazuh alarmları alınamadı: {exc}")
        else:
            self.notes.append("Wazuh kapalı; alarm satırları toplanmadı.")

    def _store(self, path: Path, finding_id: str | None) -> None:
        custody.append(self.custody_path, "collected", self.cfg.operator, {
            "file": str(path.relative_to(self.run_dir)),
            "sha256": sha256_file(path),
            "size": path.stat().st_size,
            "finding": finding_id,
        })

    def write(self, relative: str, content: str | bytes, finding_id: str | None = None) -> Path:
        path = self.run_dir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        self._store(path, finding_id)
        return path

    def collect_finding(self, finding: Finding) -> dict:
        folder = finding.id
        (self.run_dir / folder).mkdir(parents=True, exist_ok=True)
        nginx = FileTail(self.cfg.nginx_access_log)

        capture = None
        if self.capture:
            capture = Capture(self.cfg.capture_interface, _target_port(self.cfg), self.run_dir / folder / "capture.pcap")
            if capture.error and capture.error not in self.notes:
                self.notes.append(f"pcap alınamadı: {capture.error}")

        outcome = run_verifier(finding, self.session)   # doğrulama isteği yeniden gönderilir

        if capture:
            capture.stop()
            if not capture.error and capture.path.is_file():
                self._store(capture.path, finding.id)
            elif capture.path.exists():
                capture.path.unlink()  # yarım kalmış kayıt pakete girmesin

        for index, exchange in enumerate(outcome.exchanges, start=1):
            self.write(f"{folder}/http_{index}.txt", http_text(exchange), finding.id)

        nginx_lines = _matching(nginx.read_new(), finding)
        if self.cfg.nginx_access_log:
            self.write(f"{folder}/nginx_access.log", "\n".join(nginx_lines) + ("\n" if nginx_lines else ""),
                       finding.id)

        self.nginx_lines[finding.id] = nginx_lines
        result = {"finding": finding.to_dict(), "collected_at": utc_now(),
                  "still_verified": outcome.verified, "note": outcome.note,
                  "nginx_lines": len(nginx_lines)}
        self.write(f"{folder}/result.json", json.dumps(result, ensure_ascii=False, indent=2) + "\n", finding.id)
        return result

    def collect_wazuh(self, findings: list[Finding], wait: float = WAZUH_WAIT_SECONDS) -> None:
        """Tüm istekler bittikten sonra Wazuh'un işlemesi beklenir ve alarmlar bulgulara dağıtılır."""
        if not self.wazuh:
            return
        time.sleep(wait)
        try:
            lines = self.wazuh.read_new()
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            self.notes.append(f"Wazuh alarmları okunamadı: {exc}")
            return
        for finding in findings:
            matches = _alerts_for(lines, self.nginx_lines.get(finding.id, []))
            self.write(f"{finding.id}/wazuh_alerts.json", "\n".join(matches) + ("\n" if matches else ""),
                       finding.id)


def collect(cfg: Config, findings: list[Finding], run_dir: Path, raw_files: list[Path] = (),
            session=None, capture: bool = True, wazuh_run=subprocess.run, wazuh_wait: float = WAZUH_WAIT_SECONDS):
    """Doğrulanan bulgular için kanıt toplar. Dönüş: (toplayıcı, bulgu sonuçları)."""
    run_dir.mkdir(parents=True, exist_ok=False)  # var olan bir kanıt klasörünün üzerine yazılmaz
    collector = Collector(cfg, run_dir, session=session, capture=capture, wazuh_run=wazuh_run)

    # Bağlam: ham tarayıcı çıktısı ve bulgu listesinin o anki kopyası
    for raw in raw_files:
        if raw.is_file():
            collector.write(f"context/{raw.name}", raw.read_bytes())
    verified = [f for f in findings if f.verified]
    snapshot = run_dir / "context" / "findings.json"
    save_findings(findings, snapshot)
    collector._store(snapshot, None)

    results = [collector.collect_finding(f) for f in verified]
    collector.collect_wazuh(verified, wait=wazuh_wait)
    return collector, results
