"""Sertleştirme önerilerini canlı sisteme dokunmadan, geçici bir nginx kopyasında denemek.

Akış (context manager):
1. Mevcut nginx yapılandırmasının KOPYASI out/stage/conf.d/ altına yazılır; önerilerle çakışan
   eski add_header satırları kopyada yorum satırına çevrilir, server bloğuna include eklenir.
2. Çalışan proxy konteynerinin bağlı olduğu Docker ağları okunur (yalnızca okuma).
3. `nobetci-stage` adlı geçici bir nginx konteyneri 127.0.0.1:<port> üzerinde başlatılır ve
   arka uca (Juice Shop) ulaşabilmesi için aynı ağlara bağlanır. İmaj indirilmez (--pull never).
4. İş bitince, hata olsa bile, konteyner silinir.

Kaynak yapılandırma dosyası yalnızca okunur; çalışan proxy'ye ve dosyalarına dokunulmaz.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import requests

from nobetci.remediation.nginx import duplicate_headers, with_include

STAGE_NAME = "nobetci-stage"


class StageError(Exception):
    """Geçici kopya başlatılamadı."""


def disable_headers(base_conf: str, names: list[str]) -> str:
    """Kopyada, önerinin yerine geçeceği add_header satırlarını yorum satırına çevirir."""
    if not names:
        return base_conf
    pattern = re.compile(r"^(\s*)(add_header\s+(" + "|".join(map(re.escape, names)) + r")\b.*)$",
                         re.IGNORECASE | re.MULTILINE)
    return pattern.sub(r"\1# nobetci (kopyada devre dışı, öneri yerine geçti): \2", base_conf)


def staged_config(base_conf: str, server_conf: str) -> str:
    return with_include(disable_headers(base_conf, duplicate_headers(base_conf, server_conf)))


class Stage:
    def __init__(self, workdir: Path, base_conf: str, http_conf: str, server_conf: str,
                 proxy_container: str, image: str, port: int, session=None, run=subprocess.run,
                 ready_timeout: float = 20.0):
        self.workdir, self.base_conf = workdir, base_conf
        self.http_conf, self.server_conf = http_conf, server_conf
        self.proxy_container, self.image, self.port = proxy_container, image, port
        self.session, self.run, self.ready_timeout = session, run, ready_timeout
        self.url = f"http://127.0.0.1:{port}"

    def _docker(self, *args: str, check: bool = True) -> str:
        result = self.run(["docker", *args], capture_output=True, text=True, timeout=60)
        if check and result.returncode != 0:
            raise StageError(f"docker {args[0]} başarısız: {result.stderr.strip() or result.stdout.strip()}")
        return result.stdout

    def networks(self) -> tuple[str, list[str]]:
        """(port yayınlanabilecek ilk ağ, diğer ağlar). İç (internal) ağlarda port yayınlanamaz."""
        names = list(json.loads(self._docker("inspect", "-f", "{{json .NetworkSettings.Networks}}",
                                             self.proxy_container)))
        internal = {n: self._docker("network", "inspect", "-f", "{{.Internal}}", n).strip() == "true"
                    for n in names}
        public = [n for n in names if not internal[n]]
        if not public:
            raise StageError(f"{self.proxy_container} konteynerinin port yayınlanabilecek bir ağı yok.")
        return public[0], [n for n in names if n != public[0]]

    def write_files(self) -> None:
        conf_d = self.workdir / "conf.d"
        if conf_d.exists():
            shutil.rmtree(conf_d)
        (conf_d / "nobetci").mkdir(parents=True)
        (conf_d / "default.conf").write_text(staged_config(self.base_conf, self.server_conf), encoding="utf-8")
        (conf_d / "nobetci_http.conf").write_text(self.http_conf, encoding="utf-8")
        (conf_d / "nobetci" / "nobetci_server.conf").write_text(self.server_conf, encoding="utf-8")

    def wait_ready(self) -> None:
        deadline = time.monotonic() + self.ready_timeout
        while time.monotonic() < deadline:
            try:
                if self.session.get(self.url + "/", timeout=3, allow_redirects=False).status_code < 500:
                    return
            except requests.RequestException:
                pass
            time.sleep(0.5)
        raise StageError(f"Geçici kopya {self.ready_timeout:.0f} sn içinde yanıt vermedi ({self.url}).")

    def __enter__(self) -> "Stage":
        self.write_files()
        primary, others = self.networks()
        self._docker("rm", "-f", STAGE_NAME, check=False)        # önceki yarım kalmış çalıştırmadan kalan
        try:
            self._docker("create", "--name", STAGE_NAME, "--pull", "never",
                         "-p", f"127.0.0.1:{self.port}:80", "--network", primary,
                         "-v", f"{(self.workdir / 'conf.d').resolve()}:/etc/nginx/conf.d:ro", self.image)
            for network in others:
                self._docker("network", "connect", network, STAGE_NAME)
            self._docker("start", STAGE_NAME)
            if self.session is not None:
                self.wait_ready()
        except Exception:
            self._docker("rm", "-f", STAGE_NAME, check=False)
            raise
        return self

    def __exit__(self, *exc) -> None:
        self._docker("rm", "-f", STAGE_NAME, check=False)
