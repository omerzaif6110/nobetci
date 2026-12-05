from pathlib import Path

import pytest
import requests
from requests.adapters import BaseAdapter

from nobetci.config import (
    ConfigError,
    ScopedSession,
    ScopeError,
    check_url,
    load_config,
    validate_scope_entry,
)

EXAMPLE_CONFIG = Path(__file__).parent.parent / "examples" / "config.yaml"
ALLOWED = ["localhost", "127.0.0.1", "172.30.10.0/24", "juice-shop"]


def write_config(tmp_path, body: str) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(body, encoding="utf-8")
    return path


MINIMAL = """
operator: "Test Operatör"
target: "{target}"
scope:
  allowed_hosts: {hosts}
"""


# --- Yapılandırma yükleme ---------------------------------------------------

def test_example_config_loads():
    cfg = load_config(EXAMPLE_CONFIG)
    assert cfg.target == "http://127.0.0.1:8080"
    assert "juice-shop" in cfg.allowed_hosts
    assert cfg.wazuh_enabled is True
    assert cfg.wazuh_container == "wsa-wazuh-wazuh.manager-1"


def test_missing_file_raises(tmp_path):
    with pytest.raises(ConfigError, match="bulunamadı"):
        load_config(tmp_path / "yok.yaml")


def test_operator_required(tmp_path):
    path = write_config(tmp_path, 'target: "http://localhost"\nscope:\n  allowed_hosts: [localhost]\n')
    with pytest.raises(ConfigError, match="operator"):
        load_config(path)


def test_empty_allowlist_rejected(tmp_path):
    path = write_config(tmp_path, MINIMAL.format(target="http://localhost", hosts="[]"))
    with pytest.raises(ConfigError, match="allowed_hosts"):
        load_config(path)


def test_target_out_of_scope_rejected(tmp_path):
    path = write_config(tmp_path, MINIMAL.format(target="http://10.0.0.5", hosts="[localhost]"))
    with pytest.raises(ConfigError, match="kapsam"):
        load_config(path)


def test_zap_api_out_of_scope_rejected(tmp_path):
    body = MINIMAL.format(target="http://juice-shop:3000", hosts="[juice-shop]")
    path = write_config(tmp_path, body)  # varsayılan ZAP adresi 127.0.0.1, listede yok
    with pytest.raises(ConfigError, match="kapsam"):
        load_config(path)


def test_zap_api_key_from_env(tmp_path, monkeypatch):
    monkeypatch.setenv("NOBETCI_ZAP_API_KEY", "ortamdan-gelen")
    cfg = load_config(EXAMPLE_CONFIG)
    assert cfg.zap.api_key == "ortamdan-gelen"


# --- İzinli liste girdileri -------------------------------------------------

@pytest.mark.parametrize(
    "entry",
    ["localhost", "127.0.0.1", "::1", "172.30.10.0/24", "10.0.0.0/8", "juice-shop", "app.test", "lab.localhost"],
)
def test_local_entries_accepted(entry):
    assert validate_scope_entry(entry) == entry


@pytest.mark.parametrize(
    "entry",
    ["8.8.8.8", "0.0.0.0/0", "example.com", "juice-shop.example.org", "2130706433", "", "http://localhost"],
)
def test_non_local_entries_rejected(entry):
    with pytest.raises(ConfigError):
        validate_scope_entry(entry)


# --- URL kapsam kontrolü ----------------------------------------------------

@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:8080/",
        "http://127.0.0.1:8080/rest/products/search?q=a",
        "https://172.30.10.10/",
        "http://juice-shop:3000/api/Users",
        "http://LOCALHOST/",
    ],
)
def test_urls_in_scope(url):
    check_url(url, ALLOWED)


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/",
        "http://localhost@evil.example/",       # kullanıcı bilgisi hilesi
        "http://127.0.0.1.evil.example/",       # alt alan adı hilesi
        "http://172.30.11.1/",                   # komşu ağ, listede yok
        "file:///etc/passwd",
        "ftp://localhost/",
        "http:///yol",
    ],
)
def test_urls_out_of_scope(url):
    with pytest.raises(ScopeError):
        check_url(url, ALLOWED)


# --- Kapsamlı HTTP oturumu --------------------------------------------------

class FakeAdapter(BaseAdapter):
    """Ağa çıkmadan önceden tanımlı yanıt döndüren sahte adaptör."""

    def __init__(self, status=200, headers=None):
        super().__init__()
        self.status = status
        self.headers = headers or {}
        self.sent_urls = []

    def send(self, request, **kwargs):
        self.sent_urls.append(request.url)
        response = requests.Response()
        response.status_code = self.status
        response.headers.update(self.headers)
        response.url = request.url
        response.request = request
        response._content = b""
        return response

    def close(self):
        pass


def test_session_allows_in_scope_request():
    session = ScopedSession(ALLOWED)
    adapter = FakeAdapter()
    session.mount("http://", adapter)
    assert session.get("http://127.0.0.1:8080/").status_code == 200
    assert adapter.sent_urls == ["http://127.0.0.1:8080/"]


def test_session_blocks_out_of_scope_before_sending():
    session = ScopedSession(ALLOWED)
    adapter = FakeAdapter()
    session.mount("http://", adapter)
    with pytest.raises(ScopeError):
        session.get("http://example.com/")
    assert adapter.sent_urls == []


def test_session_blocks_redirect_out_of_scope():
    session = ScopedSession(ALLOWED)
    adapter = FakeAdapter(status=302, headers={"Location": "http://evil.example/"})
    session.mount("http://", adapter)
    with pytest.raises(ScopeError, match="evil.example"):
        session.get("http://127.0.0.1:8080/redirect")
    assert adapter.sent_urls == ["http://127.0.0.1:8080/redirect"]


# --- ZAP ayarları -----------------------------------------------------------

ZAP_BASE = """
operator: "x"
target: "http://127.0.0.1:8080"
scope:
  allowed_hosts: [127.0.0.1]
"""


def test_zap_defaults(tmp_path, monkeypatch):
    monkeypatch.delenv("NOBETCI_ZAP_API_KEY", raising=False)
    cfg = load_config(write_config(tmp_path, ZAP_BASE))
    assert cfg.zap.threads == 2
    assert cfg.zap.active_scan is True
    assert "40018" in cfg.zap.active_scanners
    assert cfg.zap.api_key == ""


def test_seed_urls_joined_with_target(tmp_path):
    body = ZAP_BASE + 'zap:\n  seed_paths: ["/ftp/", "/api/Products"]\n'
    cfg = load_config(write_config(tmp_path, body))
    assert cfg.seed_urls() == ["http://127.0.0.1:8080/ftp/", "http://127.0.0.1:8080/api/Products"]


def test_seed_path_must_start_with_slash(tmp_path):
    body = ZAP_BASE + 'zap:\n  seed_paths: ["http://example.com/"]\n'
    with pytest.raises(ConfigError, match="seed_paths"):
        load_config(write_config(tmp_path, body))


def test_negative_threads_rejected(tmp_path):
    with pytest.raises(ConfigError, match="threads"):
        load_config(write_config(tmp_path, ZAP_BASE + "zap:\n  threads: -1\n"))


def test_api_key_file(tmp_path, monkeypatch):
    monkeypatch.delenv("NOBETCI_ZAP_API_KEY", raising=False)
    key_file = tmp_path / "key"
    key_file.write_text("dosyadaki-anahtar\n", encoding="utf-8")
    body = ZAP_BASE + f'zap:\n  api_key: "yedek"\n  api_key_file: "{key_file}"\n'
    assert load_config(write_config(tmp_path, body)).zap.api_key == "dosyadaki-anahtar"


def test_env_key_beats_key_file(tmp_path, monkeypatch):
    monkeypatch.setenv("NOBETCI_ZAP_API_KEY", "ortam")
    key_file = tmp_path / "key"
    key_file.write_text("dosya", encoding="utf-8")
    body = ZAP_BASE + f'zap:\n  api_key_file: "{key_file}"\n'
    assert load_config(write_config(tmp_path, body)).zap.api_key == "ortam"


def test_missing_key_file_is_not_a_config_error(tmp_path, monkeypatch):
    monkeypatch.delenv("NOBETCI_ZAP_API_KEY", raising=False)
    body = ZAP_BASE + f'zap:\n  api_key_file: "{tmp_path / "yok"}"\n'
    assert load_config(write_config(tmp_path, body)).zap.api_key == ""


def test_rule_id_base_must_be_in_local_range(tmp_path):
    body = ZAP_BASE + "wazuh:\n  rule_id_base: 5000\n"
    with pytest.raises(ConfigError, match="rule_id_base"):
        load_config(write_config(tmp_path, body))
