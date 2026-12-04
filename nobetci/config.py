"""YAML yapılandırma yükleme ve kapsam (allowlist) kontrolü.

Kapsam kuralları:
- İzinli listeye yalnızca yerel/lab hedefleri yazılabilir: loopback ya da özel
  (RFC 1918) IP/CIDR, "localhost", tek parçalı Docker servis adları
  (ör. "juice-shop") ve .localhost / .test / .local uzantılı adlar.
- Bir URL'ye istek atılmadan önce host'u bu listeyle karşılaştırılır.
  Eşleşmezse ScopeError fırlatılır ve istek hiç gönderilmez.
- Host adları DNS ile çözülmez; birebir eşleşme aranır (kapalı varsayılan).
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import requests
import yaml

LOCAL_NAME_SUFFIXES = (".localhost", ".test", ".local")
HOSTNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


class ConfigError(Exception):
    """Yapılandırma dosyası eksik ya da hatalı."""


class ScopeError(Exception):
    """İzinli listede olmayan bir hedefe istek atılmaya çalışıldı."""


def _as_network(entry: str):
    """Girdi bir IP ya da CIDR ise ip_network döndürür, değilse None."""
    try:
        return ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None


def validate_scope_entry(entry: str) -> str:
    """İzinli liste girdisini doğrular; yerel/lab dışı bir girdi ise ConfigError."""
    value = str(entry).strip().lower()
    if not value:
        raise ConfigError("Kapsam listesinde boş girdi var.")

    network = _as_network(value)
    if network is not None:
        if not (network.is_loopback or network.is_private):
            raise ConfigError(
                f"Kapsam girdisi reddedildi: {value} yerel ya da özel bir ağ değil. "
                "Yalnızca loopback ve özel (lab) adresleri izinlidir."
            )
        return value

    if not HOSTNAME_RE.match(value) or not re.search(r"[a-z]", value):
        raise ConfigError(f"Kapsam girdisi geçersiz: {value}")

    is_single_label = "." not in value
    if value == "localhost" or is_single_label or value.endswith(LOCAL_NAME_SUFFIXES):
        return value

    raise ConfigError(
        f"Kapsam girdisi reddedildi: {value} internet üzerindeki bir alan adı olabilir. "
        "Yalnızca localhost, Docker servis adları ve .localhost/.test/.local adları izinlidir."
    )


def check_url(url: str, allowed_hosts: list[str]) -> None:
    """URL kapsam içindeyse sessizce döner, değilse ScopeError fırlatır."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ScopeError(f"Desteklenmeyen şema engellendi: {url}")

    host = parts.hostname  # küçük harfe çevrilmiş, kullanıcı bilgisi ve port ayrılmış
    if not host:
        raise ScopeError(f"Host bilgisi olmayan URL engellendi: {url}")

    try:
        host_ip = ipaddress.ip_address(host)
    except ValueError:
        host_ip = None

    for entry in allowed_hosts:
        network = _as_network(entry)
        if network is not None:
            if host_ip is not None and host_ip in network:
                return
        elif host == entry:
            return

    raise ScopeError(
        f"Kapsam dışı hedef engellendi: {host}. "
        "Bu host yapılandırmadaki izinli listede (scope.allowed_hosts) yok."
    )


class ScopedSession(requests.Session):
    """Her isteği (yönlendirmeler dahil) göndermeden önce kapsam kontrolünden geçiren oturum."""

    def __init__(self, allowed_hosts: list[str]):
        super().__init__()
        self.allowed_hosts = list(allowed_hosts)

    def send(self, request, **kwargs):
        # requests yönlendirmeleri de send() üzerinden gönderir; böylece
        # kapsam dışına yapılan bir yönlendirme de burada durdurulur.
        check_url(request.url, self.allowed_hosts)
        return super().send(request, **kwargs)


@dataclass
class Config:
    operator: str
    target: str
    allowed_hosts: list[str]
    output_dir: Path
    zap_api_url: str
    zap_api_key: str
    wazuh_enabled: bool
    nginx_access_log: Path | None
    capture_interface: str

    def check_url(self, url: str) -> None:
        check_url(url, self.allowed_hosts)

    def session(self) -> ScopedSession:
        return ScopedSession(self.allowed_hosts)


def _section(data: dict, name: str) -> dict:
    value = data.get(name) or {}
    if not isinstance(value, dict):
        raise ConfigError(f"'{name}' bölümü bir sözlük (anahtar: değer) olmalı.")
    return value


def load_config(path: str | Path) -> Config:
    """YAML dosyasını okur, doğrular ve Config döndürür."""
    path = Path(path)
    if not path.is_file():
        raise ConfigError(f"Yapılandırma dosyası bulunamadı: {path}")

    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"YAML okunamadı: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("Yapılandırma dosyası bir sözlük (anahtar: değer) olmalı.")

    operator = str(data.get("operator") or "").strip()
    if not operator:
        raise ConfigError("'operator' alanı zorunlu (kanıt paketine yazılır).")

    target = str(data.get("target") or "").strip()
    if not target:
        raise ConfigError("'target' alanı zorunlu.")

    raw_hosts = _section(data, "scope").get("allowed_hosts")
    if not isinstance(raw_hosts, list) or not raw_hosts:
        raise ConfigError("'scope.allowed_hosts' boş olmayan bir liste olmalı.")
    allowed_hosts = [validate_scope_entry(h) for h in raw_hosts]

    zap = _section(data, "zap")
    zap_api_url = str(zap.get("api_url") or "http://127.0.0.1:8090")
    # API anahtarı dosyaya yazılmak zorunda değil; ortam değişkeni önceliklidir.
    zap_api_key = os.environ.get("NOBETCI_ZAP_API_KEY") or str(zap.get("api_key") or "")

    access_log = _section(data, "nginx").get("access_log")

    config = Config(
        operator=operator,
        target=target,
        allowed_hosts=allowed_hosts,
        output_dir=Path(data.get("output_dir") or "out"),
        zap_api_url=zap_api_url,
        zap_api_key=zap_api_key,
        wazuh_enabled=bool(_section(data, "wazuh").get("enabled", False)),
        nginx_access_log=Path(access_log) if access_log else None,
        capture_interface=str(_section(data, "capture").get("interface") or "lo"),
    )

    # Hedefin ve ZAP API adresinin kendisi de kapsam içinde olmalı.
    try:
        config.check_url(config.target)
        config.check_url(config.zap_api_url)
    except ScopeError as exc:
        raise ConfigError(f"Yapılandırma kapsam kontrolünden geçemedi: {exc}") from exc

    return config
