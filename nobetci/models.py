"""Finding (bulgu) veri modeli ve JSON (de)serileştirme."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timezone
from pathlib import Path

# MVP'nin uçtan uca desteklediği türler. "unknown" = manuel inceleme gerekli.
FINDING_TYPES = (
    "sqli",
    "missing_headers",
    "cors",
    "sensitive_exposure",
    "open_redirect",
    "broken_access",
    "unknown",
)
SEVERITIES = ("high", "medium", "low", "info")

# CLI ve raporda gösterilecek Türkçe adlar
TYPE_LABELS = {
    "sqli": "SQL enjeksiyonu",
    "missing_headers": "Eksik/zayıf güvenlik başlığı",
    "cors": "Gevşek CORS",
    "sensitive_exposure": "Hassas dosya/dizin ifşası",
    "open_redirect": "Açık yönlendirme",
    "broken_access": "Yetkisiz veri ifşası",
    "unknown": "Manuel inceleme gerekli",
}
SEVERITY_LABELS = {"high": "Yüksek", "medium": "Orta", "low": "Düşük", "info": "Bilgi"}


def utc_now() -> str:
    """Şu anki zamanı UTC ISO 8601 biçiminde döndürür (ör. 2026-12-04T07:50:00Z)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def make_id(*parts: str) -> str:
    """Aynı girdiden her zaman aynı kimliği üretir.

    Kimlik rastgele değil; böylece aynı bulgu yeniden taramada aynı kimliği alır
    ve önce/sonra karşılaştırması yapılabilir.
    """
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return "F-" + digest[:10]


@dataclass
class Finding:
    id: str
    type: str
    cwe: int | None
    severity: str
    url: str
    method: str
    param: str
    evidence: str
    verified: bool = False
    first_seen: str = field(default_factory=utc_now)
    title: str = ""       # tarayıcının verdiği başlık (ör. ZAP uyarı adı)
    plugin_id: str = ""   # ZAP kural numarası
    attack: str = ""      # tarayıcının kullandığı yük (doğrulamada tekrar kullanılır)
    verify_note: str = "" # doğrulamanın kısa sonucu (neden doğrulandı / elendi)

    def __post_init__(self):
        if self.type not in FINDING_TYPES:
            raise ValueError(f"Bilinmeyen bulgu türü: {self.type}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"Bilinmeyen şiddet: {self.severity}")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        known = {f.name for f in fields(cls)}
        return cls(**{key: value for key, value in data.items() if key in known})


def save_findings(findings: list[Finding], path: str | Path) -> Path:
    """Bulguları okunabilir JSON olarak kaydeder."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = [finding.to_dict() for finding in findings]
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return path


def load_findings(path: str | Path) -> list[Finding]:
    """save_findings ile kaydedilmiş JSON dosyasını okur."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("Bulgu dosyası bir liste olmalı.")
    return [Finding.from_dict(item) for item in data]
