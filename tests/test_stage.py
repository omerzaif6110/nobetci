"""Geçici nginx kopyası (retest --stage) testleri; Docker olmadan."""

import json
import subprocess
from pathlib import Path

import pytest
import requests
from requests.adapters import BaseAdapter

from nobetci.config import load_config
from nobetci.models import Finding
from nobetci.remediation.stage import STAGE_NAME, Stage, StageError, disable_headers, staged_config
from nobetci.retest import rebase, run_retest

BASE = "http://127.0.0.1:8080"
STAGED = "http://127.0.0.1:8081"
LAB = json.loads((Path(__file__).parent / "fixtures" / "http_lab.json").read_text(encoding="utf-8"))

LAB_CONF = """server_tokens off;
upstream juice_shop { server juice-shop:3000; }
server {
    listen 80;
    add_header Content-Security-Policy "default-src 'self'" always;
    add_header Referrer-Policy "no-referrer" always;
    location / { proxy_pass http://juice_shop; }
}
"""
SERVER_CONF = 'add_header Content-Security-Policy "default-src \'self\'; form-action \'self\'" always;\n'


class FakeDocker:
    """docker komutlarını kaydeder; inspect için lab'daki gerçek ağ yapısını döndürür."""

    def __init__(self, fail_on=None, networks=("wsa-lab-edge", "wsa-lab-internal")):
        self.calls, self.fail_on, self.networks = [], fail_on, networks

    def __call__(self, command, **kwargs):
        args = command[1:]
        self.calls.append(args)
        if args[0] == self.fail_on:
            return subprocess.CompletedProcess(command, 1, "", f"{args[0]} hatası")
        if args[:1] == ["inspect"]:
            return subprocess.CompletedProcess(command, 0, json.dumps({n: {} for n in self.networks}), "")
        if args[:2] == ["network", "inspect"]:
            return subprocess.CompletedProcess(command, 0, "true\n" if args[-1].endswith("internal") else "false\n", "")
        return subprocess.CompletedProcess(command, 0, "", "")

    def verbs(self):
        return [" ".join(a[:2]) if a[0] == "network" else a[0] for a in self.calls]


def make_stage(tmp_path, docker, session=None):
    return Stage(tmp_path / "stage", LAB_CONF, "# http\n", SERVER_CONF, "nginx-proxy",
                 "nginx:1.30.7-alpine", 8081, session=session, run=docker)


# --- Kopya yapılandırma -----------------------------------------------------

def test_conflicting_header_disabled_only_in_copy():
    staged = staged_config(LAB_CONF, SERVER_CONF)
    assert "# nobetci (kopyada devre dışı, öneri yerine geçti): add_header Content-Security-Policy" in staged
    assert 'add_header Referrer-Policy "no-referrer" always;' in staged         # çakışmayan satır aynen kalır
    assert "include /etc/nginx/conf.d/nobetci/nobetci_server.conf;" in staged
    assert "# nobetci" not in LAB_CONF                                          # kaynak metin değişmedi


def test_disable_headers_without_conflict_is_identity():
    assert disable_headers(LAB_CONF, []) == LAB_CONF


# --- Konteyner yaşam döngüsü ------------------------------------------------

def test_stage_lifecycle_order_and_isolation(tmp_path):
    docker = FakeDocker()
    with make_stage(tmp_path, docker) as stage:
        assert stage.url == STAGED
    assert docker.verbs() == ["inspect", "network inspect", "network inspect", "rm", "create",
                              "network connect", "start", "rm"]
    create = next(a for a in docker.calls if a[0] == "create")
    assert create[create.index("--name") + 1] == STAGE_NAME
    assert ["--pull", "never"] == create[3:5]
    assert create[create.index("-p") + 1] == "127.0.0.1:8081:80"               # yalnızca loopback
    assert create[create.index("--network") + 1] == "wsa-lab-edge"            # port yayınlanabilen ağ
    assert create[create.index("-v") + 1].endswith("/stage/conf.d:/etc/nginx/conf.d:ro")
    assert ["network", "connect", "wsa-lab-internal", STAGE_NAME] in docker.calls


def test_stage_writes_copy_under_output_dir(tmp_path):
    with make_stage(tmp_path, FakeDocker()):
        pass
    conf_d = tmp_path / "stage" / "conf.d"
    assert {p.relative_to(conf_d).as_posix() for p in conf_d.rglob("*") if p.is_file()} == {
        "default.conf", "nobetci_http.conf", "nobetci/nobetci_server.conf"}


def test_container_removed_even_if_retest_fails(tmp_path):
    docker = FakeDocker()
    with pytest.raises(RuntimeError):
        with make_stage(tmp_path, docker):
            raise RuntimeError("yeniden test sırasında hata")
    assert docker.calls[-1] == ["rm", "-f", STAGE_NAME]


def test_container_removed_if_start_fails(tmp_path):
    docker = FakeDocker(fail_on="start")
    with pytest.raises(StageError, match="start"):
        with make_stage(tmp_path, docker):
            pass
    assert docker.calls[-1] == ["rm", "-f", STAGE_NAME]


def test_only_internal_networks_is_an_error(tmp_path):
    docker = FakeDocker(networks=("wsa-lab-internal",))
    with pytest.raises(StageError, match="port yayınlanabilecek"):
        with make_stage(tmp_path, docker):
            pass
    assert "create" not in docker.verbs()


class Unready(BaseAdapter):
    def send(self, request, **kwargs):
        raise requests.ConnectionError("henüz hazır değil")

    def close(self):
        pass


def test_stage_that_never_answers_is_removed(tmp_path):
    session = requests.Session()
    session.mount("http://", Unready())
    stage = Stage(tmp_path / "stage", LAB_CONF, "", SERVER_CONF, "nginx-proxy", "nginx:x", 8081,
                  session=session, run=FakeDocker(), ready_timeout=0.2)
    with pytest.raises(StageError, match="yanıt vermedi"):
        with stage:
            pass
    assert stage.run.calls[-1] == ["rm", "-f", STAGE_NAME]


# --- Kopyaya karşı yeniden test ---------------------------------------------

def test_rebase_keeps_id():
    finding = Finding(id="F-1", type="sqli", cwe=89, severity="high", url=BASE + "/s?q=1", method="GET",
                      param="q", evidence="", verified=True)
    moved = rebase(finding, BASE, STAGED)
    assert moved.url == STAGED + "/s?q=1" and moved.id == "F-1"
    assert finding.url == BASE + "/s?q=1"                                      # özgün bulgu değişmedi


class FakeHTTP(BaseAdapter):
    def __init__(self, responses):
        super().__init__()
        self.responses, self.sent = responses, []

    def send(self, request, **kwargs):
        self.sent.append(request.url)
        data = self.responses.get(f"{request.method} {request.url}", {"status": 404, "headers": {}, "body": ""})
        response = requests.Response()
        response.status_code, response.reason = data["status"], "TEST"
        response.headers.update(data["headers"])
        response._content = data["body"].encode("utf-8")
        response.url, response.request = request.url, request
        return response

    def close(self):
        pass


def test_retest_against_stage_sends_requests_only_to_copy(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(f'operator: "x"\ntarget: "{BASE}"\nscope:\n  allowed_hosts: [127.0.0.1]\n', encoding="utf-8")
    cfg = load_config(path)
    # Kopya: lab yanıtlarının aynısı, CSP'ye form-action eklenmiş ve 8081 portunda
    staged = {}
    for key, data in LAB.items():
        data = json.loads(json.dumps(data))
        if "Content-Security-Policy" in data["headers"]:
            data["headers"]["Content-Security-Policy"] += "; form-action 'self'"
        staged[key.replace(BASE, STAGED)] = data
    staged[f"GET {STAGED}/"] = {"status": 200, "headers": {}, "body": "<html>"}
    adapter = FakeHTTP(staged)
    session = cfg.session()
    session.mount("http://", adapter)

    finding = Finding(id="F-nofb", type="missing_headers", cwe=693, severity="medium", url=BASE + "/ftp/",
                      method="GET", param="", evidence="", verified=True, plugin_id="10055",
                      title="CSP: Failure to Define Directive with No Fallback",
                      verify_note="default-src'ye düşmeyen yönergeler eksik: form-action.")
    rows, _ = run_retest(cfg, [finding], session=session, base_url=STAGED)
    assert rows[0].change == "KAPANDI" and rows[0].url == BASE + "/ftp/"
    assert all(url.startswith(STAGED) for url in adapter.sent)                 # canlıya hiç istek gitmedi
