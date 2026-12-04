import json
import re

import pytest

from nobetci.models import Finding, load_findings, make_id, save_findings, utc_now


def sample(**overrides) -> Finding:
    data = dict(
        id="F-0000000001",
        type="sqli",
        cwe=89,
        severity="high",
        url="http://127.0.0.1:8080/rest/products/search?q=test",
        method="GET",
        param="q",
        evidence="SQLITE_ERROR",
    )
    data.update(overrides)
    return Finding(**data)


def test_utc_now_format():
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", utc_now())


def test_defaults():
    finding = sample()
    assert finding.verified is False
    assert finding.first_seen.endswith("Z")


def test_make_id_is_deterministic():
    assert make_id("sqli", "GET", "/a") == make_id("sqli", "GET", "/a")
    assert make_id("sqli", "GET", "/a") != make_id("sqli", "GET", "/b")
    assert re.fullmatch(r"F-[0-9a-f]{10}", make_id("x"))


def test_invalid_type_rejected():
    with pytest.raises(ValueError, match="tür"):
        sample(type="xss")


def test_invalid_severity_rejected():
    with pytest.raises(ValueError, match="şiddet"):
        sample(severity="critical")


def test_dict_roundtrip():
    finding = sample(verified=True)
    assert Finding.from_dict(finding.to_dict()) == finding


def test_from_dict_ignores_unknown_keys():
    data = sample().to_dict()
    data["extra"] = "yok sayılır"
    assert Finding.from_dict(data) == sample(first_seen=data["first_seen"])


def test_save_and_load(tmp_path):
    findings = [sample(), sample(id="F-0000000002", type="cors", cwe=264, severity="medium")]
    path = save_findings(findings, tmp_path / "alt" / "findings.json")
    assert load_findings(path) == findings
    # Dosya düz bir JSON listesi olmalı (başka araçlarla da okunabilsin)
    raw = path.read_text(encoding="utf-8")
    assert json.loads(raw)[0]["type"] == "sqli"


def test_load_rejects_non_list(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text('{"findings": []}', encoding="utf-8")
    with pytest.raises(ValueError):
        load_findings(path)
