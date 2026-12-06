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
from dataclasses import dataclass, field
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


# Aktif taramada yalnızca MVP türlerine yönelik ZAP kuralları açılır:
# 0 dizin listeleme, 20019 dış yönlendirme, 40018 SQLi. (CORS pasif taramada yakalanır.)
# Az kural = az istek; Juice Shop'taki bellek sızıntısı yüzünden bu önemli.
DEFAULT_ACTIVE_SCANNERS = ["0", "20019", "40018"]


@dataclass
class ZapSettings:
    api_url: str = "http://127.0.0.1:8090"
    api_key: str = ""
    context_name: str = "nobetci"
    seed_paths: list[str] = field(default_factory=list)
    spider_minutes: int = 3
    active_scan: bool = True
    active_scan_minutes: int = 10
    active_scanners: list[str] = field(default_factory=lambda: list(DEFAULT_ACTIVE_SCANNERS))
    threads: int = 2
    delay_ms: int = 100


@dataclass
class Config:
    operator: str
    target: str
    allowed_hosts: list[str]
    output_dir: Path
    zap: ZapSettings
    wazuh_enabled: bool
    nginx_access_log: Path | None
    capture_interface: str
    unauth_api_paths: list[str] = field(default_factory=list)
    sensitive_paths: list[str] = field(default_factory=list)
    # Wazuh manager Docker konteynerinin adı ve içindeki alarm dosyası
    wazuh_container: str = ""
    wazuh_alerts_path: str = "/var/ossec/logs/alerts/alerts.json"
    # Üretilen kuralların kimlik aralığının başlangıcı (yerel kurallar için 100000-120000 ayrılmıştır)
    wazuh_rule_id_base: int = 100500
    # Önerilerin sözdizimi denemesi için: mevcut nginx yapılandırması ve yerel nginx imajı
    nginx_config_path: Path | None = None
    nginx_image: str = "nginx:1.30.7-alpine"
    # retest --stage: çalışan proxy konteyneri (ağları okunur) ve geçici kopyanın portu
    nginx_container: str = "nginx-proxy"
    stage_port: int = 8081

    def check_url(self, url: str) -> None:
        check_url(url, self.allowed_hosts)

    def session(self) -> ScopedSession:
        return ScopedSession(self.allowed_hosts)

    def seed_urls(self) -> list[str]:
        """Başlangıç yollarını hedefe ekleyerek tam URL listesi üretir."""
        base = self.target.rstrip("/")
        return [base + path for path in self.zap.seed_paths]


def _section(data: dict, name: str) -> dict:
    value = data.get(name) or {}
    if not isinstance(value, dict):
        raise ConfigError(f"'{name}' bölümü bir sözlük (anahtar: değer) olmalı.")
    return value


def _positive_int(section: dict, key: str, default: int) -> int:
    value = section.get(key, default)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ConfigError(f"'zap.{key}' sıfır ya da pozitif bir tam sayı olmalı.")
    return value


def _read_api_key(zap: dict) -> str:
    """Öncelik: NOBETCI_ZAP_API_KEY ortam değişkeni > api_key_file > api_key."""
    if os.environ.get("NOBETCI_ZAP_API_KEY"):
        return os.environ["NOBETCI_ZAP_API_KEY"]
    key_file = zap.get("api_key_file")
    if key_file:
        key_path = Path(key_file).expanduser()
        # Dosya yoksa burada hata verilmez: ZAP kullanılmayan komutlar (check, report...)
        # anahtar olmadan da çalışabilmeli. Eksik anahtar, ZAP'e bağlanırken bildirilir.
        if key_path.is_file():
            return key_path.read_text(encoding="utf-8").strip()
    return str(zap.get("api_key") or "")


def _stage_port(nginx: dict) -> int:
    value = nginx.get("stage_port", 8081)
    if not isinstance(value, int) or isinstance(value, bool) or not 1024 <= value <= 65535:
        raise ConfigError("'nginx.stage_port' 1024-65535 arasında bir port olmalı.")
    return value


def _rule_id_base(wazuh: dict) -> int:
    value = wazuh.get("rule_id_base", 100500)
    if not isinstance(value, int) or not 100000 <= value <= 119900:
        raise ConfigError("'wazuh.rule_id_base' 100000 ile 119900 arasında olmalı (Wazuh yerel kural aralığı).")
    return value


def _path_list(section: dict, section_name: str, key: str) -> list[str]:
    value = section.get(key) or []
    if not isinstance(value, list) or not all(isinstance(p, str) and p.startswith("/") for p in value):
        raise ConfigError(f"'{section_name}.{key}' '/' ile başlayan yollardan oluşan bir liste olmalı.")
    return value


def _load_zap(zap: dict) -> ZapSettings:
    seed_paths = _path_list(zap, "zap", "seed_paths")
    scanners = zap.get("active_scanners", DEFAULT_ACTIVE_SCANNERS)
    if not isinstance(scanners, list):
        raise ConfigError("'zap.active_scanners' bir liste olmalı.")

    return ZapSettings(
        api_url=str(zap.get("api_url") or "http://127.0.0.1:8090"),
        api_key=_read_api_key(zap),
        context_name=str(zap.get("context_name") or "nobetci"),
        seed_paths=seed_paths,
        spider_minutes=_positive_int(zap, "spider_minutes", 3),
        active_scan=bool(zap.get("active_scan", True)),
        active_scan_minutes=_positive_int(zap, "active_scan_minutes", 10),
        active_scanners=[str(s) for s in scanners],
        threads=_positive_int(zap, "threads", 2),
        delay_ms=_positive_int(zap, "delay_ms", 100),
    )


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

    access_log = _section(data, "nginx").get("access_log")

    config = Config(
        operator=operator,
        target=target,
        allowed_hosts=allowed_hosts,
        output_dir=Path(data.get("output_dir") or "out"),
        zap=_load_zap(_section(data, "zap")),
        wazuh_enabled=bool(_section(data, "wazuh").get("enabled", False)),
        nginx_access_log=Path(access_log) if access_log else None,
        capture_interface=str(_section(data, "capture").get("interface") or "lo"),
        unauth_api_paths=_path_list(_section(data, "verify"), "verify", "unauth_api_paths"),
        sensitive_paths=_path_list(_section(data, "verify"), "verify", "sensitive_paths"),
        wazuh_container=str(_section(data, "wazuh").get("container") or ""),
        wazuh_alerts_path=str(_section(data, "wazuh").get("alerts_path")
                              or "/var/ossec/logs/alerts/alerts.json"),
        wazuh_rule_id_base=_rule_id_base(_section(data, "wazuh")),
        nginx_config_path=Path(_section(data, "nginx")["config_path"])
        if _section(data, "nginx").get("config_path") else None,
        nginx_image=str(_section(data, "nginx").get("image") or "nginx:1.30.7-alpine"),
        nginx_container=str(_section(data, "nginx").get("container") or "nginx-proxy"),
        stage_port=_stage_port(_section(data, "nginx")),
    )

    # Hedef, ZAP API adresi ve başlangıç adresleri de kapsam içinde olmalı.
    try:
        config.check_url(config.target)
        config.check_url(config.zap.api_url)
        for url in config.seed_urls():
            config.check_url(url)
    except ScopeError as exc:
        raise ConfigError(f"Yapılandırma kapsam kontrolünden geçemedi: {exc}") from exc

    return config
