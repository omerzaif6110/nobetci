"""ZAP REST API istemcisi: bağlam, spider, pasif/aktif tarama, uyarı çekme.

Güvenlik önlemleri:
- ZAP API'ye giden her istek ScopedSession üzerinden gider (kapsam kontrolü).
- ZAP'e verilen her hedef URL önce kapsam kontrolünden geçer.
- ZAP içinde de bir bağlam (context) kurulur; ZAP yalnızca hedef adresin altındaki
  sayfalara istek atar, sayfalardaki dış linkleri (github.com vb.) takip etmez.
- Aktif tarama yalnızca seçili kurallarla, sınırlı iş parçacığı ve süreyle çalışır.
"""

from __future__ import annotations

import re
import time

import requests

from nobetci.config import Config


class ZapError(Exception):
    """ZAP'e ulaşılamadı ya da ZAP bir hata döndürdü."""


ZAP_START_HINT = (
    "ZAP çalışıyor mu? Başlatmak için: scripts/start-zap.sh "
    "(daemon modu, yalnızca 127.0.0.1)."
)


class ZapClient:
    def __init__(self, cfg: Config, session=None, sleep=time.sleep, clock=time.monotonic,
                 poll_seconds: float = 2.0):
        self.cfg = cfg
        self.api_url = cfg.zap.api_url.rstrip("/")
        self.api_key = cfg.zap.api_key
        self.session = session or cfg.session()
        self.sleep = sleep
        self.clock = clock
        self.poll_seconds = poll_seconds

    # --- Düşük seviye çağrı -------------------------------------------------

    def call(self, component: str, kind: str, name: str, **params) -> dict:
        """ZAP API çağrısı: /JSON/<bileşen>/<view|action>/<ad>/"""
        if not self.api_key:
            raise ZapError(
                "ZAP API anahtarı bulunamadı. scripts/start-zap.sh anahtarı üretir; "
                "ya da NOBETCI_ZAP_API_KEY ortam değişkenini ayarlayın."
            )
        url = f"{self.api_url}/JSON/{component}/{kind}/{name}/"
        params = {k: str(v) for k, v in params.items()}
        params["apikey"] = self.api_key
        try:
            response = self.session.get(url, params=params, timeout=60)
        except requests.ConnectionError as exc:
            raise ZapError(f"ZAP API'ye bağlanılamadı ({self.api_url}). {ZAP_START_HINT}") from exc
        except requests.Timeout as exc:
            raise ZapError(f"ZAP API yanıt vermedi ({self.api_url}).") from exc

        try:
            data = response.json()
        except ValueError as exc:
            raise ZapError(f"ZAP API beklenmeyen yanıt döndürdü (HTTP {response.status_code}).") from exc

        if response.status_code != 200 or "code" in data:
            message = data.get("message") or data.get("code") or f"HTTP {response.status_code}"
            if data.get("code") == "bad_api_key":
                message += " (NOBETCI_ZAP_API_KEY ya da zap.api_key_file doğru mu?)"
            raise ZapError(f"ZAP hata döndürdü [{component}/{name}]: {message}")
        return data

    def _wait(self, status_fn, max_minutes: int, stop_fn) -> bool:
        """status_fn 100'e ulaşana kadar bekler. Süre dolarsa stop_fn çağrılır, False döner."""
        deadline = self.clock() + max_minutes * 60
        while status_fn() < 100:
            if self.clock() >= deadline:
                stop_fn()
                return False
            self.sleep(self.poll_seconds)
        return True

    # --- Adımlar ------------------------------------------------------------

    def version(self) -> str:
        return self.call("core", "view", "version")["version"]

    def new_session(self) -> None:
        """Temiz bir ZAP oturumu açar.

        ZAP önceki taramaların isteklerini ve uyarılarını oturumda tutar. Temizlenmezse
        yeni tarama eski uyarıları da döndürür ve önce/sonra karşılaştırması bozulur.
        """
        self.call("core", "action", "newSession", overwrite="true")

    def setup_context(self, name: str, target: str) -> str:
        """Hedefle sınırlı bir ZAP bağlamı kurar ve kimliğini döndürür."""
        try:
            self.call("context", "action", "removeContext", contextName=name)
        except ZapError:
            pass  # önceki çalıştırmadan kalan bağlam yoksa sorun değil
        context_id = self.call("context", "action", "newContext", contextName=name)["contextId"]
        regex = "^" + re.escape(target.rstrip("/")) + "(/.*)?$"
        self.call("context", "action", "includeInContext", contextName=name, regex=regex)
        return context_id

    def access_url(self, url: str) -> None:
        self.cfg.check_url(url)
        self.call("core", "action", "accessUrl", url=url, followRedirects="false")

    def spider(self, target: str, context_name: str) -> bool:
        self.cfg.check_url(target)
        zap = self.cfg.zap
        self.call("spider", "action", "setOptionThreadCount", Integer=zap.threads)
        self.call("spider", "action", "setOptionMaxDuration", Integer=zap.spider_minutes)
        scan_id = self.call("spider", "action", "scan", url=target, contextName=context_name,
                            subtreeOnly="true")["scan"]
        return self._wait(
            lambda: int(self.call("spider", "view", "status", scanId=scan_id)["status"]),
            zap.spider_minutes,
            lambda: self.call("spider", "action", "stop", scanId=scan_id),
        )

    def wait_passive(self, max_minutes: int = 2) -> bool:
        """Pasif taramanın kuyruğu boşalana kadar bekler."""
        def progress() -> int:
            left = int(self.call("pscan", "view", "recordsToScan")["recordsToScan"])
            return 100 if left == 0 else 0
        return self._wait(progress, max_minutes, lambda: None)

    def setup_policy(self, policy: str) -> list[str]:
        """Yalnızca seçili kuralları açan bir aktif tarama politikası kurar.

        ZAP kurulumunda bulunmayan kurallar (ör. beta eklentisindekiler) atlanır;
        atlananların listesi döndürülür.
        """
        zap = self.cfg.zap
        installed = {s["id"] for s in self.call("ascan", "view", "scanners")["scanners"]}
        enabled = [i for i in zap.active_scanners if i in installed]
        missing = [i for i in zap.active_scanners if i not in installed]
        if not enabled:
            raise ZapError("İstenen aktif tarama kurallarının hiçbiri bu ZAP kurulumunda yok.")
        try:
            self.call("ascan", "action", "removeScanPolicy", scanPolicyName=policy)
        except ZapError:
            pass
        self.call("ascan", "action", "addScanPolicy", scanPolicyName=policy)
        self.call("ascan", "action", "disableAllScanners", scanPolicyName=policy)
        self.call("ascan", "action", "enableScanners", ids=",".join(enabled), scanPolicyName=policy)
        self.call("ascan", "action", "setOptionThreadPerHost", Integer=zap.threads)
        self.call("ascan", "action", "setOptionDelayInMs", Integer=zap.delay_ms)
        return missing

    def active_scan(self, url: str, context_id: str, policy: str, recurse: bool) -> bool:
        self.cfg.check_url(url)
        scan_id = self.call("ascan", "action", "scan", url=url, recurse=str(recurse).lower(),
                            inScopeOnly="true", scanPolicyName=policy, contextId=context_id)["scan"]
        return self._wait(
            lambda: int(self.call("ascan", "view", "status", scanId=scan_id)["status"]),
            self.cfg.zap.active_scan_minutes,
            lambda: self.call("ascan", "action", "stop", scanId=scan_id),
        )

    def alerts(self, base_url: str, page_size: int = 500) -> list[dict]:
        """Hedefe ait tüm uyarıları sayfa sayfa çeker."""
        collected: list[dict] = []
        while True:
            page = self.call("core", "view", "alerts", baseurl=base_url,
                             start=len(collected), count=page_size)["alerts"]
            collected.extend(page)
            if len(page) < page_size:
                return collected


def run_scan(cfg: Config, client: ZapClient, log=print, active: bool = True) -> list[dict]:
    """Uçtan uca ZAP taraması yapar ve ham uyarı listesini döndürür."""
    zap = cfg.zap
    log(f"ZAP bağlantısı tamam (sürüm {client.version()}).")
    client.new_session()
    log("Temiz ZAP oturumu açıldı (önceki taramaların uyarıları karışmaz).")

    context_id = client.setup_context(zap.context_name, cfg.target)
    log(f"Kapsam bağlamı kuruldu: {zap.context_name} -> {cfg.target}")

    seeds = cfg.seed_urls()
    for url in [cfg.target] + seeds:
        client.access_url(url)
    log(f"{len(seeds) + 1} başlangıç adresi ziyaret edildi.")

    log(f"Spider başladı (en fazla {zap.spider_minutes} dk, {zap.threads} iş parçacığı)...")
    if not client.spider(cfg.target, zap.context_name):
        log("Spider süre sınırına ulaştı ve durduruldu.")

    log("Pasif taramanın bitmesi bekleniyor...")
    client.wait_passive()

    if active and zap.active_scan:
        policy = f"{zap.context_name}-policy"
        missing = client.setup_policy(policy)
        if missing:
            log(f"UYARI: Bu ZAP kurulumunda olmayan kurallar atlandı: {', '.join(missing)}")
        enabled = [i for i in zap.active_scanners if i not in missing]
        # Başlangıç adresi varsa yalnızca onlar taranır (az istek); yoksa tüm site.
        targets = [(url, False) for url in seeds] or [(cfg.target, True)]
        log(f"Aktif tarama başladı: {len(targets)} adres, kurallar {', '.join(enabled)}")
        for url, recurse in targets:
            log(f"  -> {url}")
            if not client.active_scan(url, context_id, policy, recurse):
                log("     süre sınırına ulaşıldı, durduruldu.")
        client.wait_passive()
    else:
        log("Aktif tarama atlandı.")

    alerts = client.alerts(cfg.target)
    log(f"{len(alerts)} ZAP uyarısı alındı.")
    return alerts
