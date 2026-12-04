"""ZAP istemcisi testleri: gerçek ZAP yerine sahte bir HTTP adaptörü kullanılır."""

import json
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
from requests.adapters import BaseAdapter

from nobetci.config import ConfigError, ScopeError, load_config
from nobetci.scanner.zap import ZapClient, ZapError, run_scan

FIXTURE_ALERTS = json.loads(
    (Path(__file__).parent / "fixtures" / "zap_alerts.json").read_text(encoding="utf-8")
)["alerts"]

CONFIG = """
operator: "Test"
target: "http://127.0.0.1:8080"
output_dir: "{out}"
scope:
  allowed_hosts: [127.0.0.1]
zap:
  api_url: "http://127.0.0.1:8090"
  api_key: "test-anahtari"
  seed_paths: {seeds}
  spider_minutes: 1
  active_scan_minutes: 1
"""


def make_config(tmp_path, seeds='["/rest/products/search?q=elma", "/ftp/"]'):
    path = tmp_path / "config.yaml"
    path.write_text(CONFIG.format(out=tmp_path / "out", seeds=seeds), encoding="utf-8")
    return load_config(path)


class FakeZap(BaseAdapter):
    """ZAP API'yi taklit eder; gelen her çağrıyı kaydeder."""

    def __init__(self, spider_progress=("50", "100"), alerts=FIXTURE_ALERTS):
        super().__init__()
        self.calls = []                      # (ad, parametreler)
        self.spider_progress = list(spider_progress)
        self.alerts = alerts
        self.contexts = set()

    def respond(self, name, params):
        if name == "version":
            return 200, {"version": "2.17.0"}
        if name == "removeContext" and params["contextName"] not in self.contexts:
            return 400, {"code": "context_not_found", "message": "Context Not Found"}
        if name == "newContext":
            self.contexts.add(params["contextName"])
            return 200, {"contextId": "1"}
        if name == "scan":
            return 200, {"scan": "0"}
        if name == "status":
            # Spider için sırayla ilerleme döndür; son değer tekrar eder.
            value = self.spider_progress.pop(0) if len(self.spider_progress) > 1 else self.spider_progress[0]
            return 200, {"status": value}
        if name == "scanners":
            return 200, {"scanners": [{"id": i} for i in ("0", "20019", "40018", "40019")]}
        if name == "recordsToScan":
            return 200, {"recordsToScan": "0"}
        if name == "alerts":
            start, count = int(params["start"]), int(params["count"])
            return 200, {"alerts": self.alerts[start:start + count]}
        return 200, {"Result": "OK"}

    def send(self, request, **kwargs):
        parts = urlsplit(request.url)
        segments = parts.path.strip("/").split("/")   # JSON/<bileşen>/<tür>/<ad>
        params = {k: v[0] for k, v in parse_qs(parts.query).items()}
        name = segments[3]
        self.calls.append((name, params))
        status, body = self.respond(name, params)
        response = requests.Response()
        response.status_code = status
        response._content = json.dumps(body).encode()
        response.url = request.url
        response.request = request
        return response

    def close(self):
        pass

    def names(self):
        return [name for name, _ in self.calls]

    def params_of(self, name):
        return [params for n, params in self.calls if n == name]


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def make_client(cfg, fake, clock=None):
    clock = clock or FakeClock()
    session = cfg.session()
    session.mount("http://", fake)
    return ZapClient(cfg, session=session, sleep=clock.sleep, clock=clock)


# --- Uçtan uca akış ---------------------------------------------------------

def test_run_scan_full_flow(tmp_path):
    cfg = make_config(tmp_path)
    fake = FakeZap()
    alerts = run_scan(cfg, make_client(cfg, fake), log=lambda _: None)

    assert len(alerts) == len(FIXTURE_ALERTS)
    names = fake.names()
    # Sıra: sürüm -> yeni oturum -> bağlam -> ziyaret -> spider -> pasif -> aktif -> uyarılar
    assert names.index("version") < names.index("newSession") < names.index("newContext")
    assert names.index("newContext") < names.index("accessUrl")
    assert names.index("accessUrl") < names.index("addScanPolicy") < names.index("alerts")


def test_context_limits_zap_to_target(tmp_path):
    cfg = make_config(tmp_path)
    fake = FakeZap()
    run_scan(cfg, make_client(cfg, fake), log=lambda _: None)
    (include,) = fake.params_of("includeInContext")
    assert include["regex"] == r"^http://127\.0\.0\.1:8080(/.*)?$"


def test_seeds_are_visited_without_following_redirects(tmp_path):
    cfg = make_config(tmp_path)
    fake = FakeZap()
    run_scan(cfg, make_client(cfg, fake), log=lambda _: None)
    visited = fake.params_of("accessUrl")
    assert [p["url"] for p in visited] == [
        "http://127.0.0.1:8080",
        "http://127.0.0.1:8080/rest/products/search?q=elma",
        "http://127.0.0.1:8080/ftp/",
    ]
    assert all(p["followRedirects"] == "false" for p in visited)


def test_active_scan_only_on_seeds_with_limited_rules(tmp_path):
    cfg = make_config(tmp_path)
    fake = FakeZap()
    run_scan(cfg, make_client(cfg, fake), log=lambda _: None)

    (enable,) = fake.params_of("enableScanners")
    assert enable["ids"] == "0,20019,40018"
    assert fake.params_of("setOptionThreadPerHost")[0]["Integer"] == "2"

    active = [p for p in fake.params_of("scan") if "scanPolicyName" in p]
    assert [p["url"] for p in active] == cfg.seed_urls()
    assert all(p["recurse"] == "false" and p["inScopeOnly"] == "true" for p in active)


def test_without_seeds_active_scan_covers_whole_target(tmp_path):
    cfg = make_config(tmp_path, seeds="[]")
    fake = FakeZap()
    run_scan(cfg, make_client(cfg, fake), log=lambda _: None)
    active = [p for p in fake.params_of("scan") if "scanPolicyName" in p]
    assert [(p["url"], p["recurse"]) for p in active] == [("http://127.0.0.1:8080", "true")]


def test_no_active_scan(tmp_path):
    cfg = make_config(tmp_path)
    fake = FakeZap()
    run_scan(cfg, make_client(cfg, fake), log=lambda _: None, active=False)
    assert "addScanPolicy" not in fake.names()
    assert all("scanPolicyName" not in p for p in fake.params_of("scan"))


def test_api_key_sent_on_every_call(tmp_path):
    cfg = make_config(tmp_path)
    fake = FakeZap()
    run_scan(cfg, make_client(cfg, fake), log=lambda _: None)
    assert all(params.get("apikey") == "test-anahtari" for _, params in fake.calls)


# --- Süre sınırı ve sayfalama -----------------------------------------------

def test_spider_stopped_when_time_limit_reached(tmp_path):
    cfg = make_config(tmp_path)
    fake = FakeZap(spider_progress=("10",))  # hiç bitmeyen spider
    clock = FakeClock()
    client = make_client(cfg, fake, clock)
    assert client.spider(cfg.target, "nobetci") is False
    assert "stop" in fake.names()
    assert clock.now >= 60  # spider_minutes: 1


def test_alerts_are_paginated(tmp_path):
    cfg = make_config(tmp_path)
    fake = FakeZap()
    alerts = make_client(cfg, fake).alerts(cfg.target, page_size=3)
    assert len(alerts) == len(FIXTURE_ALERTS)
    expected_starts = [str(i) for i in range(0, len(FIXTURE_ALERTS) + 1, 3)]
    assert [p["start"] for p in fake.params_of("alerts")] == expected_starts


# --- Hata durumları ---------------------------------------------------------

class DownAdapter(BaseAdapter):
    def send(self, request, **kwargs):
        raise requests.ConnectionError("Connection refused")

    def close(self):
        pass


def test_zap_down_gives_clear_error(tmp_path):
    cfg = make_config(tmp_path)
    session = cfg.session()
    session.mount("http://", DownAdapter())
    with pytest.raises(ZapError, match="bağlanılamadı"):
        ZapClient(cfg, session=session).version()


def test_bad_api_key(tmp_path):
    cfg = make_config(tmp_path)
    fake = FakeZap()
    fake.respond = lambda name, params: (400, {"code": "bad_api_key", "message": "Bad API Key"})
    with pytest.raises(ZapError, match="api_key_file"):
        make_client(cfg, fake).version()


def test_missing_api_key_stops_before_any_request(tmp_path):
    cfg = make_config(tmp_path)
    cfg.zap.api_key = ""
    fake = FakeZap()
    with pytest.raises(ZapError, match="anahtarı bulunamadı"):
        make_client(cfg, fake).version()
    assert fake.calls == []


def test_out_of_scope_url_never_reaches_zap(tmp_path):
    cfg = make_config(tmp_path)
    fake = FakeZap()
    client = make_client(cfg, fake)
    with pytest.raises(ScopeError):
        client.access_url("http://example.com/")
    with pytest.raises(ScopeError):
        client.active_scan("http://10.0.0.1/", "1", "p", recurse=False)
    assert fake.calls == []


def test_seed_paths_cannot_leave_target_host(tmp_path):
    # Yollar hedefin sonuna eklenir; "//example.com/" gibi bir yol bile hedef host'ta kalır.
    cfg = make_config(tmp_path, seeds='["//example.com/", "/@example.com/"]')
    for url in cfg.seed_urls():
        assert urlsplit(url).hostname == "127.0.0.1"


def test_seed_path_without_slash_rejected(tmp_path):
    with pytest.raises(ConfigError, match="seed_paths"):
        make_config(tmp_path, seeds='["@example.com/"]')


def test_missing_scanner_skipped_with_warning(tmp_path):
    cfg = make_config(tmp_path)
    cfg.zap.active_scanners = ["40018", "40040"]   # 40040 beta eklentisinde, kurulu değil
    fake = FakeZap()
    logs = []
    run_scan(cfg, make_client(cfg, fake), log=logs.append)
    (enable,) = fake.params_of("enableScanners")
    assert enable["ids"] == "40018"
    assert any("40040" in line and "atlandı" in line for line in logs)


def test_no_installed_scanner_is_an_error(tmp_path):
    cfg = make_config(tmp_path)
    cfg.zap.active_scanners = ["40040"]
    with pytest.raises(ZapError, match="hiçbiri"):
        make_client(cfg, FakeZap()).setup_policy("p")
