"""Yeniden test: bulguları aynı doğrulayıcılarla tekrar sınar ve önceki durumla karşılaştırır.

Bulgu kimlikleri bulgunun kendisinden hesaplandığı için (bkz. models.make_id) aynı bulgu her
seferinde aynı kimliği taşır; "önce" ve "sonra" kimlik üzerinden eşleştirilir.

Yanlış "kapandı" sonucuna karşı iki koruma vardır:
1. Testten önce hedefin sağlıklı olduğu kontrol edilir. Uygulama çökmüşse (ör. 502) her
   bulgu kapanmış gibi görünürdü; bu durumda yeniden test hiç başlamaz.
2. İsteği gönderilemeyen bulgu "kapandı" değil "BELİRSİZ" sayılır.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace

import requests

from nobetci.config import Config
from nobetci.models import Finding, utc_now
from nobetci.verify import Outcome, run_verifier, status_of

OPEN, CLOSED, MANUAL, UNKNOWN = "AÇIK", "KAPALI", "MANUEL", "BELİRSİZ"
CHANGES = {
    (OPEN, CLOSED): "KAPANDI",
    (OPEN, OPEN): "HÂLÂ AÇIK",
    (CLOSED, OPEN): "YENİDEN AÇILDI",
    (CLOSED, CLOSED): "KAPALI",
}


# Kök nedeni uygulamada olan türler: bunlarda saldırı isteğinin 403/429 ile reddedilmesi
# açığın düzeldiğini değil, önüne geçici bir engel konduğunu gösterir.
APP_ROOT_CAUSE = {"sqli", "open_redirect", "broken_access"}
BLOCK_STATUSES = {403, 429}


class RetestError(Exception):
    """Yeniden test güvenilir biçimde yapılamaz (ör. hedef çalışmıyor)."""


@dataclass
class RetestRow:
    id: str
    type: str
    title: str
    url: str
    before: str
    after: str
    change: str
    note_before: str
    note_after: str


def state_before(finding: Finding) -> str:
    status = status_of(finding)
    return {"DOĞRULANDI": OPEN, "MANUEL": MANUAL}.get(status, CLOSED)


def state_after(finding: Finding, outcome: Outcome) -> str:
    if outcome.error:
        return UNKNOWN
    if outcome.verified:
        return OPEN
    if "manuel inceleme" in outcome.note.lower():
        return MANUAL
    return CLOSED


def change_of(before: str, after: str) -> str:
    if after == UNKNOWN:
        return "BELİRSİZ"
    if MANUAL in (before, after):
        return "MANUEL"
    return CHANGES[(before, after)]


def blocked_not_fixed(finding: Finding, outcome: Outcome) -> bool:
    """Açık kapanmış görünüyor ama yalnızca istek reddedildiği için mi (geçici önlem)?"""
    statuses = {e["response"]["status"] for e in outcome.exchanges}
    return finding.type in APP_ROOT_CAUSE and not outcome.verified and bool(statuses & BLOCK_STATUSES)


def rebase(finding: Finding, target: str, base_url: str) -> Finding:
    """Bulgunun adresini başka bir kopyaya (ör. geçici nginx) yönlendirir; kimlik aynı kalır."""
    if finding.url.startswith(target.rstrip("/")):
        return replace(finding, url=base_url.rstrip("/") + finding.url[len(target.rstrip("/")):])
    return finding


def check_target_health(cfg: Config, session, base_url: str | None = None) -> None:
    """Hedef yanıt vermiyorsa ya da sunucu hatası dönüyorsa RetestError fırlatır."""
    try:
        response = session.request("GET", base_url or cfg.target, allow_redirects=False, timeout=15)
    except requests.RequestException as exc:
        raise RetestError(f"Hedefe ulaşılamadı ({exc.__class__.__name__}); yeniden test yapılmadı.") from exc
    if response.status_code >= 500:
        raise RetestError(f"Hedef sağlıklı değil (HTTP {response.status_code}). Uygulama çökmüş olabilir; "
                          "bu durumda bulgular yanlışlıkla 'kapandı' görünürdü. Yeniden test yapılmadı.")


def run_retest(cfg: Config, findings: list[Finding], session=None,
               base_url: str | None = None) -> tuple[list[RetestRow], dict]:
    """Dönüş: (karşılaştırma satırları, {bulgu kimliği: yeni Outcome sözlüğü}).

    base_url verilirse istekler o adrese gönderilir (ör. önerilerin uygulandığı geçici kopya).
    """
    session = session or cfg.session()
    check_target_health(cfg, session, base_url)

    rows, outcomes = [], {}
    for finding in findings:
        probe = rebase(finding, cfg.target, base_url) if base_url else finding
        outcome = run_verifier(probe, session)
        outcomes[finding.id] = outcome.to_dict()
        before, after = state_before(finding), state_after(finding, outcome)
        change, note = change_of(before, after), outcome.note
        if change == "KAPANDI" and blocked_not_fixed(finding, outcome):
            change = "ENGELLENDİ"
            note = "İstek reddedildi (geçici önlem); kök neden uygulamada duruyor. " + note
        rows.append(RetestRow(
            id=finding.id, type=finding.type, title=finding.title, url=finding.url,
            before=before, after=after, change=change,
            note_before=finding.verify_note, note_after=note,
        ))
    return rows, outcomes


def summarize(rows: list[RetestRow]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        counts[row.change] = counts.get(row.change, 0) + 1
    return counts


def to_document(cfg: Config, rows: list[RetestRow], outcomes: dict, base_url: str | None = None) -> dict:
    """retest.json içeriği: rapor (Adım 8) bu dosyayı okur."""
    return {
        "created_at": utc_now(),
        "target": cfg.target,
        "tested_url": base_url or cfg.target,
        "staged": base_url is not None,
        "summary": summarize(rows),
        "rows": [asdict(row) for row in rows],
        "outcomes": outcomes,
    }
