"""Kanıt paketleme (manifest + zip) ve paket bütünlüğü doğrulaması.

Paketleme sırası:
1. Klasördeki her dosyanın SHA-256 değeriyle manifest.json yazılır.
2. Gözetim zincirine "packaged" satırı eklenir (manifest'in hash'iyle).
3. Klasör zip'lenir; zip'in kendi SHA-256 değeri yan dosyaya (<paket>.zip.sha256) yazılır.
   Yan dosya `sha256sum -c` ile de kontrol edilebilir.

Doğrulama (nobetci evidence verify) şunları kontrol eder:
- zip'in hash'i yan dosyadakiyle aynı mı,
- manifest'teki her dosya var mı ve hash'i tutuyor mu, manifest dışı dosya var mı,
- gözetim zinciri kopuk mu, her dosya zincirde aynı hash'le "collected" olarak kayıtlı mı,
- "packaged" satırındaki manifest hash'i gerçek manifest'le aynı mı,
- paketin yanındaki çalışma kaydı, paketteki zincirin devamı mı.
"""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
import zipfile
from dataclasses import dataclass
from pathlib import Path

from nobetci import __version__
from nobetci.config import Config
from nobetci.evidence import custody
from nobetci.evidence.collector import sha256_file
from nobetci.models import utc_now

SPECIAL_FILES = ("manifest.json", "custody.log")


@dataclass
class Check:
    ok: bool
    message: str


def tshark_version() -> str:
    try:
        result = subprocess.run(["tshark", "--version"], capture_output=True, text=True, timeout=10)
        return result.stdout.splitlines()[0] if result.stdout else "bilinmiyor"
    except (OSError, subprocess.SubprocessError):
        return "kurulu değil"


def build_manifest(cfg: Config, run_dir: Path, results: list[dict], notes: list[str]) -> dict:
    files = []
    for path in sorted(p for p in run_dir.rglob("*") if p.is_file()):
        relative = path.relative_to(run_dir).as_posix()
        if relative in SPECIAL_FILES:
            continue
        files.append({"path": relative, "sha256": sha256_file(path), "size": path.stat().st_size})
    return {
        "tool": {"name": "nobetci", "version": __version__},
        "environment": {"python": platform.python_version(), "os": platform.platform(),
                        "tshark": tshark_version()},
        "case": {"run_id": run_dir.name, "target": cfg.target, "operator": cfg.operator,
                 "created_at": utc_now()},
        "findings": [
            {"id": r["finding"]["id"], "type": r["finding"]["type"], "severity": r["finding"]["severity"],
             "url": r["finding"]["url"], "still_verified": r["still_verified"], "note": r["note"]}
            for r in results
        ],
        "notes": notes,
        "files": files,
    }


def package(cfg: Config, run_dir: Path, manifest: dict) -> dict:
    """Manifest'i yazar, zinciri günceller, zip'ler. Dönüş: paket özeti."""
    manifest_path = run_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                             encoding="utf-8")
    custody.append(run_dir / "custody.log", "packaged", cfg.operator, {
        "manifest_sha256": sha256_file(manifest_path),
        "file_count": len(manifest["files"]),
    })

    zip_path = run_dir.with_suffix(".zip")
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(p for p in run_dir.rglob("*") if p.is_file()):
            archive.write(path, f"{run_dir.name}/{path.relative_to(run_dir).as_posix()}")

    zip_sha256 = sha256_file(zip_path)
    Path(f"{zip_path}.sha256").write_text(f"{zip_sha256}  {zip_path.name}\n", encoding="utf-8")

    summary = {
        "run_id": run_dir.name,
        "zip": str(zip_path),
        "zip_sha256": zip_sha256,
        "custody_head": custody.head_hash(run_dir / "custody.log"),
        "file_count": len(manifest["files"]),
        "created_at": manifest["case"]["created_at"],
    }
    (run_dir.parent / "latest.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
                                                encoding="utf-8")
    return summary


def verify_package(zip_path: str | Path) -> tuple[list[Check], str]:
    """Paketin ve gözetim zincirinin bütünlüğünü kontrol eder. Dönüş: (kontroller, zip hash'i)."""
    zip_path = Path(zip_path)
    checks: list[Check] = []
    actual = sha256_file(zip_path)

    sidecar = Path(f"{zip_path}.sha256")
    if sidecar.is_file():
        expected = sidecar.read_text(encoding="utf-8").split()[0]
        checks.append(Check(actual == expected, "Paket hash'i yan dosyayla aynı." if actual == expected
                            else f"Paket hash'i değişmiş! beklenen {expected[:16]}..., bulunan {actual[:16]}..."))
    else:
        checks.append(Check(False, "Yan dosya (.sha256) bulunamadı; paket hash'i karşılaştırılamadı."))

    with zipfile.ZipFile(zip_path) as archive:
        names = {n for n in archive.namelist() if not n.endswith("/")}  # klasör girdileri dosya değil
        root = sorted(names)[0].split("/")[0]
        try:
            manifest_bytes = archive.read(f"{root}/manifest.json")
            custody_text = archive.read(f"{root}/custody.log").decode("utf-8")
        except KeyError as exc:
            return checks + [Check(False, f"Pakette zorunlu dosya yok: {exc}")], actual
        manifest = json.loads(manifest_bytes)
        listed = {f"{root}/{f['path']}" for f in manifest["files"]}

        bad = []
        for entry in manifest["files"]:
            name = f"{root}/{entry['path']}"
            if name not in names:
                bad.append(f"eksik: {entry['path']}")
            elif hashlib.sha256(archive.read(name)).hexdigest() != entry["sha256"]:
                bad.append(f"hash tutmuyor: {entry['path']}")
        checks.append(Check(not bad, f"Manifest'teki {len(manifest['files'])} dosyanın hash'i tutuyor."
                            if not bad else "Dosya sorunları: " + "; ".join(bad)))

        extra = sorted(n for n in names - listed if n.split("/", 1)[1] not in SPECIAL_FILES)
        checks.append(Check(not extra, "Manifest dışı dosya yok." if not extra
                            else "Manifest'te olmayan dosyalar: " + ", ".join(extra)))

    entries = [json.loads(line) for line in custody_text.splitlines() if line.strip()]
    problems = custody.verify_entries(entries)
    checks.append(Check(not problems, f"Gözetim zinciri sağlam ({len(entries)} satır)." if not problems
                        else "Gözetim zinciri bozuk: " + " ".join(problems)))

    collected = {(e["detail"].get("file"), e["detail"].get("sha256")) for e in entries if e["action"] == "collected"}
    unrecorded = [f["path"] for f in manifest["files"] if (f["path"], f["sha256"]) not in collected]
    checks.append(Check(not unrecorded, "Her dosya gözetim zincirinde aynı hash'le kayıtlı." if not unrecorded
                        else "Zincirde kaydı olmayan ya da hash'i farklı dosyalar: " + ", ".join(unrecorded)))

    packaged = [e for e in entries if e["action"] == "packaged"]
    manifest_ok = bool(packaged) and packaged[-1]["detail"]["manifest_sha256"] == hashlib.sha256(manifest_bytes).hexdigest()
    checks.append(Check(manifest_ok, "Manifest, paketleme anındaki hâliyle aynı." if manifest_ok
                        else "Manifest paketlemeden sonra değiştirilmiş ya da 'packaged' kaydı yok."))

    # Paketin yanındaki çalışma kaydı (doğrulama satırları buraya eklenir) paketteki zincirin devamı olmalı.
    working_log = zip_path.with_suffix("") / "custody.log"
    if working_log.is_file():
        working = custody.read_entries(working_log)
        prefix_ok = [e["hash"] for e in working[:len(entries)]] == [e["hash"] for e in entries]
        working_problems = custody.verify_entries(working)
        ok = prefix_ok and not working_problems
        checks.append(Check(ok, f"Çalışma kaydı paketteki zincirin devamı ({len(working)} satır)." if ok
                            else "Çalışma kaydı paketteki zincirle uyuşmuyor ya da bozuk."))
    return checks, actual


def read_operator(zip_path: str | Path) -> str:
    """Paketin manifest'indeki operatör adı (doğrulama satırına yazılır)."""
    try:
        with zipfile.ZipFile(zip_path) as archive:
            name = next(n for n in archive.namelist() if n.endswith("/manifest.json"))
            return json.loads(archive.read(name))["case"]["operator"]
    except (StopIteration, KeyError, ValueError, zipfile.BadZipFile):
        return "bilinmiyor"


def record_verification(zip_path: str | Path, checks: list[Check], operator: str, zip_sha256: str) -> dict | None:
    """Doğrulama sonucunu paketin yanındaki çalışma kaydına "verified" satırı olarak ekler.

    Paketin içine yazılmaz: yazılsaydı paketin hash'i değişirdi.
    """
    working_log = Path(zip_path).with_suffix("") / "custody.log"
    if not working_log.is_file():
        return None
    return custody.append(working_log, "verified", operator, {
        "zip_sha256": zip_sha256,
        "result": "geçti" if all(c.ok for c in checks) else "başarısız",
        "failed_checks": [c.message for c in checks if not c.ok],
    })
