"""HTML rapor şablonu testleri."""

import re

from nobetci.report.builder import BADGE_CLASS, render_report

EMPTY = {
    "meta": {"tool": "nobetci", "version": "0.1.0", "generated_at": "2026-12-06T00:00:00Z",
             "operator": "Ömer Test", "target": "http://127.0.0.1:8080", "allowed_hosts": ["127.0.0.1"]},
    "summary": {"raw_alerts": None, "total": 0, "verified": 0, "eliminated": 0, "manual": 0,
                "by_severity": [{"severity": "high", "label": "Yüksek", "count": 0}]},
    "findings": [], "manual": [],
    "rules": {"available": False}, "hardening": {"available": False},
    "evidence": {"available": False}, "retest": {"available": False},
}

FINDING = {"id": "F-1", "type": "sqli", "type_label": "SQL enjeksiyonu", "severity": "high",
           "severity_label": "Yüksek", "status": "DOĞRULANDI", "cwe": 89, "title": "SQL Injection",
           "method": "GET", "url": "http://127.0.0.1:8080/s?q=a", "param": "q",
           "verify_note": "SQLITE_ERROR"}


def full():
    data = {**EMPTY,
            "summary": {"raw_alerts": 623, "total": 1, "verified": 1, "eliminated": 0, "manual": 0,
                        "by_severity": [{"severity": "high", "label": "Yüksek", "count": 1},
                                        {"severity": "medium", "label": "Orta", "count": 0}]},
            "findings": [FINDING],
            "rules": {"available": True, "path": "out/rules/nobetci_rules.xml",
                      "rules": [{"id": "100500", "level": "12", "description": "SQLi kuralı", "frequency": None}],
                      "notes": ["Başlıklar log'da görünmez."], "logtest": [{"ok": True}] * 4, "logtest_passed": 4},
            "hardening": {"available": True, "path": "out/hardening", "syntax_checked": True, "syntax_ok": True,
                          "remedies": [{"title": "SQL enjeksiyonu", "finding_ids": ["F-1"], "fixes_fully": False,
                                        "app_advice": "Parametreli sorgu", "tradeoff": "O'Reilly engellenir",
                                        "http_conf": ["map $a $b {", "}"], "server_conf": ["if ($b) { return 403; }"]}]},
            "evidence": {"available": True, "zip": "out/evidence/EV-1.zip", "zip_sha256": "ab" * 32,
                         "custody_head": "cd" * 32, "created_at": "2026-12-05T00:00:00Z", "operator": "Ömer Test",
                         "file_count": 1, "notes": [],
                         "files": [{"path": "F-1/http_1.txt", "size": 10, "sha256": "ef" * 32}]},
            "retest": {"available": True, "created_at": "2026-12-06T00:00:00Z", "tested_url": "http://127.0.0.1:8081",
                       "staged": True, "summary": {"ENGELLENDİ": 1},
                       "rows": [{"id": "F-1", "type": "sqli", "title": "SQL Injection", "before": "AÇIK",
                                 "after": "KAPALI", "change": "ENGELLENDİ", "note_after": "İstek reddedildi"}]}}
    return data


def test_all_sections_present_with_turkish_text():
    html = render_report(full())
    for heading in ("1. Yönetici özeti", "2. Kapsam ve yöntem", "3. Bulgular", "4. Tespit kuralları",
                    "5. Sertleştirme önerileri", "6. Önce / sonra", "7. Adli kanıt paketi", "8. Tespit sınırları"):
        assert heading in html
    assert '<html lang="tr" translate="no">' in html and 'charset="utf-8"' in html
    assert '<meta name="google" content="notranslate">' in html     # rapor otomatik çevrilmez
    assert "Ömer Test" in html and "623" in html


def test_evidence_hashes_and_anchor_are_printed():
    html = render_report(full())
    assert "ab" * 32 in html and "cd" * 32 in html and "ef" * 32 in html
    assert "nobetci evidence verify out/evidence/EV-1.zip" in html


def test_staged_retest_and_badges():
    html = render_report(full())
    assert "geçici bir kopyasına" in html
    assert '<span class="badge b-warn">ENGELLENDİ</span>' in html
    assert '<span class="badge b-bad">DOĞRULANDI</span>' in html
    assert "4/4 deneme başarılı" in html


def test_missing_steps_are_reported_not_crashing():
    html = render_report(EMPTY)
    assert html.count("çalıştırılmadı") >= 4
    assert "Manuel inceleme gerektiren bulgu yok." in html


def test_untrusted_text_is_escaped():
    # Hedef uygulamadan gelen metin (ör. yanıt gövdesi) rapor açıldığında çalışmamalı
    data = full()
    data["findings"] = [{**FINDING, "verify_note": "<script>alert(1)</script>",
                         "title": '"><img src=x onerror=alert(1)>'}]
    html = render_report(data)
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x" not in html


def test_report_loads_nothing_from_outside():
    html = render_report(full())
    assert not re.search(r'(src|href)\s*=\s*"(https?:)?//', html)
    assert "<link" not in html and "<script" not in html and "@import" not in html


def test_every_status_has_a_badge_color():
    for status in ("DOĞRULANDI", "ELENDİ", "MANUEL", "KAPANDI", "KAPALI", "ENGELLENDİ",
                   "HÂLÂ AÇIK", "YENİDEN AÇILDI", "BELİRSİZ"):
        assert BADGE_CLASS[status] in {"good", "bad", "warn", "neutral"}
