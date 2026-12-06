"""Rapor verisi: önceki adımların out/ altına yazdığı dosyaları okuyup tek bir yapıda toplar.

Hiçbir adım zorunlu değildir. Dosyası olmayan bölüm {"available": False} olarak işaretlenir ve
raporda "bu adım çalıştırılmadı" diye gösterilir; rapor üretimi bu yüzden durmaz.
Bu modül hiçbir hedefe istek atmaz; yalnızca yerel dosyaları okur.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from dataclasses import asdict
from pathlib import Path

from jinja2 import Environment, PackageLoader

from nobetci import __version__
from nobetci.config import Config
from nobetci.models import SEVERITIES, SEVERITY_LABELS, TYPE_LABELS, load_findings, utc_now
from nobetci.remediation.nginx import build_remedies, observed_headers_from
from nobetci.verify import status_of

SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
# Durum ve önce/sonra sonuçlarının rapordaki renk sınıfı
BADGE_CLASS = {
    "DOĞRULANDI": "bad", "ELENDİ": "good", "MANUEL": "neutral",
    "KAPANDI": "good", "KAPALI": "good", "ENGELLENDİ": "warn",
    "HÂLÂ AÇIK": "bad", "YENİDEN AÇILDI": "bad", "BELİRSİZ": "neutral",
}
STATUS_ORDER = {"DOĞRULANDI": 0, "MANUEL": 1, "ELENDİ": 2}


def _read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def _findings(out: Path) -> list[dict]:
    path = out / "findings.json"
    if not path.is_file():
        return []
    rows = []
    for f in load_findings(path):
        row = asdict(f)
        row.update(status=status_of(f), type_label=TYPE_LABELS[f.type], severity_label=SEVERITY_LABELS[f.severity])
        rows.append(row)
    return sorted(rows, key=lambda r: (STATUS_ORDER[r["status"]], SEVERITY_ORDER[r["severity"]], r["id"]))


def _summary(findings: list[dict], raw_alerts: int | None) -> dict:
    verified = [f for f in findings if f["status"] == "DOĞRULANDI"]
    return {
        "raw_alerts": raw_alerts,
        "total": len(findings),
        "verified": len(verified),
        "eliminated": sum(f["status"] == "ELENDİ" for f in findings),
        "manual": sum(f["status"] == "MANUEL" for f in findings),
        "by_severity": [{"severity": s, "label": SEVERITY_LABELS[s], "count": sum(f["severity"] == s for f in verified)}
                        for s in SEVERITIES],
    }


def _rules(out: Path) -> dict:
    xml_path = out / "rules" / "nobetci_rules.xml"
    if not xml_path.is_file():
        return {"available": False}
    # Yorumlar ("Kural üretilmedi: ...") da okunur; varsayılan ayrıştırıcı onları atlar.
    parser = ET.XMLParser(target=ET.TreeBuilder(insert_comments=True))
    root = ET.fromstring(xml_path.read_text(encoding="utf-8"), parser=parser)
    rules = [{"id": r.get("id"), "level": r.get("level"), "description": r.findtext("description", ""),
              "frequency": r.get("frequency")} for r in root.findall("rule")]
    notes = [c.text.strip().removeprefix("Kural üretilmedi:").strip()
             for c in root.iter(ET.Comment) if c.text and "Kural üretilmedi" in c.text]
    logtest = _read_json(out / "rules" / "logtest.json")
    return {
        "available": True, "path": str(xml_path), "rules": rules, "notes": notes,
        "logtest": logtest,
        "logtest_passed": sum(t["ok"] for t in logtest) if logtest else None,
    }


def _hardening(out: Path) -> dict:
    conf_dir = out / "hardening"
    if not (conf_dir / "ONERILER.md").is_file():
        return {"available": False}
    findings_path = out / "findings.json"
    verification = _read_json(out / "verification.json") or {}
    remedies = build_remedies(load_findings(findings_path), observed_headers_from(verification)) \
        if findings_path.is_file() else []
    nginx_t = (conf_dir / "nginx_t.txt").read_text(encoding="utf-8") if (conf_dir / "nginx_t.txt").is_file() else ""
    return {
        "available": True, "path": str(conf_dir),
        "remedies": [asdict(r) for r in remedies],
        "syntax_checked": bool(nginx_t),
        "syntax_ok": "test is successful" in nginx_t,
    }


def _evidence(out: Path) -> dict:
    latest = _read_json(out / "evidence" / "latest.json")
    if not latest:
        return {"available": False}
    manifest = _read_json(out / "evidence" / latest["run_id"] / "manifest.json") or {}
    return {
        "available": True, **latest,
        "operator": manifest.get("case", {}).get("operator"),
        "files": manifest.get("files", []),
        "notes": manifest.get("notes", []),
    }


def _retest(out: Path) -> dict:
    document = _read_json(out / "retest.json")
    if not document:
        return {"available": False}
    return {"available": True, **{k: document[k] for k in ("created_at", "tested_url", "staged", "summary", "rows")}}


def collect_report_data(cfg: Config) -> dict:
    out = cfg.output_dir
    raw = _read_json(out / "zap_alerts.json")
    findings = _findings(out)
    return {
        "meta": {
            "tool": "nobetci", "version": __version__, "generated_at": utc_now(),
            "operator": cfg.operator, "target": cfg.target, "allowed_hosts": cfg.allowed_hosts,
        },
        "summary": _summary(findings, len(raw["alerts"]) if raw else None),
        "findings": findings,
        "manual": [f for f in findings if f["status"] == "MANUEL"],
        "rules": _rules(out),
        "hardening": _hardening(out),
        "evidence": _evidence(out),
        "retest": _retest(out),
    }


def render_report(data: dict) -> str:
    """Rapor verisini tek dosyalık HTML'e çevirir.

    autoescape açıktır: bulgulardaki metinler hedef uygulamadan gelir ve saldırgan kontrolünde
    olabilir (ör. yanıt gövdesinde <script>); hepsi HTML olarak değil düz metin olarak basılır.
    """
    env = Environment(loader=PackageLoader("nobetci.report", "templates"), autoescape=True,
                      trim_blocks=True, lstrip_blocks=True)
    return env.get_template("report.html.j2").render(**data, badge_class=BADGE_CLASS)
