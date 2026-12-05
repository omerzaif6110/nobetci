"""Gözetim zinciri (chain of custody): hash zincirli, yalnızca sona ekleme yapılan kayıt.

Her satır bir JSON nesnesidir (JSON Lines). Her satır, bir önceki satırın hash'ini
(`prev_hash`) ve kendi hash'ini (`hash`) taşır. Herhangi bir satırda yapılan değişiklik,
silme ya da araya ekleme, zincirin o noktadan itibaren kopmasına yol açar.

Sınır: Dosyaya yazma yetkisi olan biri tüm zinciri baştan hesaplayabilir. Bunu yakalamak için
son hash (zincirin ucu) rapora ve ekrana yazılır; o değer dışarıda bir "çapa" görevi görür.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from nobetci.models import utc_now

GENESIS_HASH = "0" * 64


def entry_hash(entry: dict) -> str:
    """Satırın `hash` alanı hariç tüm içeriğinin SHA-256 değeri (anahtarlar sıralı)."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    canonical = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def read_entries(path: str | Path) -> list[dict]:
    path = Path(path)
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def head_hash(path: str | Path) -> str:
    """Zincirin ucundaki (son) satırın hash'i; kayıt boşsa başlangıç değeri."""
    entries = read_entries(path)
    return entries[-1]["hash"] if entries else GENESIS_HASH


def append(path: str | Path, action: str, operator: str, detail: dict) -> dict:
    """Zincire yeni bir satır ekler. Dosya yalnızca "a" (sona ekle) kipinde açılır."""
    path = Path(path)
    entries = read_entries(path)
    entry = {
        "seq": len(entries) + 1,
        "time": utc_now(),
        "action": action,
        "operator": operator,
        "detail": detail,
        "prev_hash": entries[-1]["hash"] if entries else GENESIS_HASH,
    }
    entry["hash"] = entry_hash(entry)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
    return entry


def verify_entries(entries: list[dict]) -> list[str]:
    """Zinciri baştan sona kontrol eder; bulunan sorunların listesini döndürür (boş = sağlam)."""
    problems = []
    expected_prev = GENESIS_HASH
    for index, entry in enumerate(entries, start=1):
        if entry.get("seq") != index:
            problems.append(f"Satır {index}: sıra numarası {entry.get('seq')} (beklenen {index}).")
        if entry.get("prev_hash") != expected_prev:
            problems.append(f"Satır {index}: önceki satırın hash'iyle eşleşmiyor (silme ya da araya ekleme).")
        if entry.get("hash") != entry_hash(entry):
            problems.append(f"Satır {index}: içerik değiştirilmiş (hash tutmuyor).")
        expected_prev = entry.get("hash")
    return problems


def verify_chain(path: str | Path) -> list[str]:
    return verify_entries(read_entries(path))
