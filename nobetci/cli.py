"""Komut satırı arayüzü.

Akış: scan -> verify -> rules -> harden -> retest -> evidence -> report
`run` komutu bu adımların hepsini sırayla çalıştırır.
"""

from __future__ import annotations

import json
import subprocess
import zipfile
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Optional

import typer

from nobetci import __version__
from nobetci.config import Config, ConfigError, ScopeError, load_config
from nobetci.detection.wazuh import build_rules, render_xml, run_logtest
from nobetci.report.builder import collect_report_data, render_report
from nobetci.remediation.stage import STAGE_NAME, Stage, StageError
from nobetci.retest import RetestError, run_retest, to_document
from nobetci.remediation.nginx import (build_remedies, check_syntax, observed_headers_from, render_advice,
                                       render_conf)
from nobetci.evidence.collector import collect
from nobetci.evidence.package import build_manifest, package, read_operator, record_verification, verify_package
from nobetci.models import SEVERITY_LABELS, TYPE_LABELS, Finding, load_findings, save_findings, utc_now
from nobetci.scanner.normalize import normalize_alerts
from nobetci.scanner.zap import ZapClient, ZapError, run_scan
from nobetci.verify import save_results, status_of, verify_all

app = typer.Typer(
    help="nobetci: web uygulaması bulgularını tara, doğrula, kapat ve adli kanıt olarak belgele.",
    no_args_is_help=True,
    add_completion=False,
)
evidence_app = typer.Typer(help="Adli kanıt paketi işlemleri.", no_args_is_help=True)
app.add_typer(evidence_app, name="evidence")

ConfigOption = Annotated[
    Path,
    typer.Option("--config", "-c", help="Yapılandırma dosyası (YAML)."),
]
DEFAULT_CONFIG = Path("config.yaml")


def _load(path: Path) -> Config:
    """Yapılandırmayı yükler; hata varsa açık bir mesajla çıkar (kod 2)."""
    try:
        return load_config(path)
    except (ConfigError, ScopeError) as exc:
        typer.secho(f"HATA: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)



def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"nobetci {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        Optional[bool],
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Sürümü göster."),
    ] = None,
) -> None:
    """nobetci: tespit et, kapat, belgele."""


@app.command()
def check(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """Yapılandırmayı ve kapsamı doğrular; hiçbir hedefe istek atmaz."""
    cfg = _load(config)
    typer.echo(f"Operatör      : {cfg.operator}")
    typer.echo(f"Hedef         : {cfg.target}")
    typer.echo(f"İzinli hostlar: {', '.join(cfg.allowed_hosts)}")
    typer.echo(f"ZAP API       : {cfg.zap.api_url}")
    typer.echo(f"Wazuh         : {'açık' if cfg.wazuh_enabled else 'kapalı'}")
    typer.secho("Kapsam kontrolü geçti.", fg=typer.colors.GREEN)


@app.command()
def scan(
    config: ConfigOption = DEFAULT_CONFIG,
    zap_json: Annotated[
        Optional[Path],
        typer.Option("--zap-json", help="Canlı tarama yerine ZAP'ten dışa aktarılmış uyarı JSON'unu içe aktar."),
    ] = None,
    no_active: Annotated[
        bool, typer.Option("--no-active", help="Yalnızca spider + pasif tarama yap (hedefe saldırı yükü gönderme).")
    ] = False,
) -> None:
    """ZAP ile hedefi tarar ve bulguları kaydeder."""
    cfg = _load(config)

    if zap_json is not None:
        try:
            alerts = json.loads(zap_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            typer.secho(f"HATA: ZAP JSON dosyası okunamadı: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=2)
    else:
        try:
            alerts = run_scan(cfg, ZapClient(cfg), log=typer.echo, active=not no_active)
        except ZapError as exc:
            typer.secho(f"HATA: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=3)
        except ScopeError as exc:
            typer.secho(f"HATA: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(code=2)
        # Ham ZAP çıktısı da saklanır: bulgunun kaynağı sonradan gösterilebilsin.
        raw_path = cfg.output_dir / "zap_alerts.json"
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        raw_path.write_text(json.dumps({"alerts": alerts}, ensure_ascii=False, indent=2), encoding="utf-8")
        typer.echo(f"Ham ZAP çıktısı: {raw_path}")

    findings = normalize_alerts(alerts)
    out_path = save_findings(findings, cfg.output_dir / "findings.json")
    _print_findings(findings)
    typer.secho(f"{len(findings)} bulgu kaydedildi: {out_path}", fg=typer.colors.GREEN)


def _print_findings(findings: list[Finding]) -> None:
    typer.echo(f"{'KİMLİK':<14} {'ŞİDDET':<7} {'TÜR':<29} {'YÖNTEM':<6} URL")
    for f in findings:
        url = f.url if len(f.url) <= 60 else f.url[:57] + "..."
        typer.echo(
            f"{f.id:<14} {SEVERITY_LABELS[f.severity]:<7} {TYPE_LABELS[f.type]:<29} {f.method:<6} {url}"
        )


@app.command()
def verify(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """Bulguları tür bazlı doğrular (yanlış pozitifleri eler)."""
    cfg = _load(config)
    findings_path = cfg.output_dir / "findings.json"
    if not findings_path.is_file():
        typer.secho(f"HATA: {findings_path} bulunamadı. Önce 'nobetci scan' çalıştırın.",
                    fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    try:
        findings, results = verify_all(cfg, load_findings(findings_path))
    except ScopeError as exc:
        typer.secho(f"HATA: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    save_findings(findings, findings_path)
    save_results(results, cfg.output_dir / "verification.json")

    typer.echo(f"{'KİMLİK':<14} {'DURUM':<11} {'TÜR':<29} AÇIKLAMA")
    counts = {"DOĞRULANDI": 0, "ELENDİ": 0, "MANUEL": 0}
    for f in findings:
        status = status_of(f)
        counts[status] += 1
        color = {"DOĞRULANDI": typer.colors.RED, "ELENDİ": typer.colors.GREEN}.get(status)
        note = f.verify_note if len(f.verify_note) <= 80 else f.verify_note[:77] + "..."
        typer.secho(f"{f.id:<14} {status:<11} {TYPE_LABELS[f.type]:<29} {note}", fg=color)
    typer.echo(f"Doğrulanan: {counts['DOĞRULANDI']}  Elenen: {counts['ELENDİ']}  "
               f"Manuel inceleme: {counts['MANUEL']}")
    typer.echo(f"Ham istek/yanıtlar: {cfg.output_dir / 'verification.json'}")


@app.command()
def rules(
    config: ConfigOption = DEFAULT_CONFIG,
    no_test: Annotated[bool, typer.Option("--no-test", help="wazuh-logtest ile deneme yapma.")] = False,
) -> None:
    """Doğrulanan bulgular için Wazuh tespit kuralları üretir."""
    cfg = _load(config)
    findings_path = cfg.output_dir / "findings.json"
    if not findings_path.is_file():
        typer.secho(f"HATA: {findings_path} bulunamadı. Önce 'scan' ve 'verify' çalıştırın.",
                    fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    specs, notes = build_rules(load_findings(findings_path), cfg.wazuh_rule_id_base)
    xml = render_xml(specs, notes)
    rules_dir = cfg.output_dir / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    xml_path = rules_dir / "nobetci_rules.xml"
    xml_path.write_text(xml, encoding="utf-8")

    typer.echo(f"{len(specs)} kural tanımı üretildi: {xml_path}")
    for spec in specs:
        typer.echo(f"  {', '.join(spec.ids()):<14} seviye {spec.level:<3} {spec.description}")
    for note in notes:
        typer.secho(f"  Kural yok: {note}", fg=typer.colors.YELLOW)

    if no_test or not specs:
        return
    if not (cfg.wazuh_enabled and cfg.wazuh_container):
        typer.secho("Wazuh kapalı; wazuh-logtest denemesi atlandı.", fg=typer.colors.YELLOW)
        return
    try:
        results = run_logtest(cfg.wazuh_container, xml, specs)
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        typer.secho(f"wazuh-logtest çalıştırılamadı, deneme atlandı: {exc}", fg=typer.colors.YELLOW)
        return

    typer.echo("wazuh-logtest sonuçları:")
    for r in results:
        mark, color = ("[ OK ]", typer.colors.GREEN) if r.ok else ("[HATA]", typer.colors.RED)
        typer.secho(f"  {mark} kural {r.rule_id:<7} {r.label:<8} -> {r.message}", fg=color)
    (rules_dir / "logtest.json").write_text(
        json.dumps([asdict(r) for r in results], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    passed = sum(r.ok for r in results)
    typer.echo(f"{passed}/{len(results)} deneme başarılı. Kurallar Wazuh'a otomatik YÜKLENMEDİ; "
               f"kurulum için dosyanın başındaki nota bakın.")
    if passed != len(results):
        raise typer.Exit(code=1)


@app.command()
def harden(
    config: ConfigOption = DEFAULT_CONFIG,
    no_check: Annotated[bool, typer.Option("--no-check", help="nginx -t sözdizimi denemesi yapma.")] = False,
) -> None:
    """nginx sertleştirme parçaları ve uygulama düzeyi öneriler üretir (otomatik uygulamaz)."""
    cfg = _load(config)
    findings_path = cfg.output_dir / "findings.json"
    if not findings_path.is_file():
        typer.secho(f"HATA: {findings_path} bulunamadı. Önce 'scan' ve 'verify' çalıştırın.",
                    fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    verification_path = cfg.output_dir / "verification.json"
    verification = json.loads(verification_path.read_text(encoding="utf-8")) if verification_path.is_file() else {}

    remedies = build_remedies(load_findings(findings_path), observed_headers_from(verification))
    if not remedies:
        typer.echo("Doğrulanmış ve nginx'te önlem alınabilecek bulgu yok.")
        return

    out_dir = cfg.output_dir / "hardening"
    (out_dir / "conf.d" / "nobetci").mkdir(parents=True, exist_ok=True)
    http_text, server_text = render_conf(remedies, "http"), render_conf(remedies, "server")
    (out_dir / "conf.d" / "nobetci_http.conf").write_text(http_text, encoding="utf-8")
    (out_dir / "conf.d" / "nobetci" / "nobetci_server.conf").write_text(server_text, encoding="utf-8")

    typer.echo(f"{len(remedies)} öneri üretildi:")
    for r in remedies:
        status = "tam çözüm" if r.fixes_fully else "kısmi/geçici"
        typer.echo(f"  {status:<13} {r.title:<45} {', '.join(r.finding_ids)}")

    check = None
    if not no_check:
        base_path = cfg.nginx_config_path
        base = base_path.read_text(encoding="utf-8") if base_path and base_path.is_file() else None
        if base_path and base is None:
            typer.secho(f"  NOT: {base_path} bulunamadı; öneriler boş bir server bloğuyla denenecek.",
                        fg=typer.colors.YELLOW)
        check = check_syntax(http_text, server_text, base, cfg.nginx_image)
        (out_dir / "nginx_t.txt").write_text(check.output + "\n", encoding="utf-8")
        mark, color = ("[ OK ]", typer.colors.GREEN) if check.ok else ("[HATA]", typer.colors.RED)
        last = check.output.splitlines()[-1] if check.output else ""
        typer.secho(f"{mark} nginx -t: {last}", fg=color)
        for warning in check.warnings:
            typer.secho(f"  UYARI: {warning}", fg=typer.colors.YELLOW)

    (out_dir / "ONERILER.md").write_text(render_advice(remedies, cfg.target, utc_now(), check), encoding="utf-8")
    typer.echo(f"Dosyalar: {out_dir}/ (conf.d/, ONERILER.md)")
    typer.secho("Öneriler otomatik UYGULANMADI; kurulum adımları ONERILER.md içinde.", fg=typer.colors.YELLOW)
    if check is not None and not check.ok:
        raise typer.Exit(code=1)


@app.command()
def retest(
    config: ConfigOption = DEFAULT_CONFIG,
    stage: Annotated[bool, typer.Option(
        "--stage", help="Önerileri canlıya dokunmadan geçici bir nginx kopyasında uygula ve orada test et.")] = False,
) -> None:
    """Bulguları yeniden test eder ve önce/sonra karşılaştırması yapar."""
    cfg = _load(config)
    findings_path = cfg.output_dir / "findings.json"
    if not findings_path.is_file():
        typer.secho(f"HATA: {findings_path} bulunamadı. Önce 'scan' ve 'verify' çalıştırın.",
                    fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    findings = load_findings(findings_path)

    try:
        if stage:
            hardening = cfg.output_dir / "hardening" / "conf.d"
            http_file, server_file = hardening / "nobetci_http.conf", hardening / "nobetci" / "nobetci_server.conf"
            if not (http_file.is_file() and server_file.is_file()):
                typer.secho("HATA: Öneri dosyaları yok. Önce 'nobetci harden' çalıştırın.",
                            fg=typer.colors.RED, err=True)
                raise typer.Exit(code=2)
            if not (cfg.nginx_config_path and cfg.nginx_config_path.is_file()):
                typer.secho("HATA: 'nginx.config_path' ayarlı değil ya da dosya yok.", fg=typer.colors.RED, err=True)
                raise typer.Exit(code=2)
            session = cfg.session()
            stage_ctx = Stage(cfg.output_dir / "stage", cfg.nginx_config_path.read_text(encoding="utf-8"),
                              http_file.read_text(encoding="utf-8"), server_file.read_text(encoding="utf-8"),
                              cfg.nginx_container, cfg.nginx_image, cfg.stage_port, session=session)
            cfg.check_url(stage_ctx.url)
            typer.echo(f"Geçici kopya başlatılıyor: {stage_ctx.url} (konteyner: {STAGE_NAME})")
            with stage_ctx:
                typer.echo("Öneriler kopyaya uygulandı; yeniden test kopyaya karşı yapılıyor.")
                rows, outcomes = run_retest(cfg, findings, session=session, base_url=stage_ctx.url)
            typer.echo(f"Geçici kopya silindi ({STAGE_NAME}).")
            base_url = stage_ctx.url
        else:
            rows, outcomes = run_retest(cfg, findings)
            base_url = None
    except StageError as exc:
        typer.secho(f"HATA: Geçici kopya başlatılamadı: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=3)
    except RetestError as exc:
        typer.secho(f"HATA: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=3)
    except ScopeError as exc:
        typer.secho(f"HATA: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    colors = {"KAPANDI": typer.colors.GREEN, "ENGELLENDİ": typer.colors.YELLOW, "HÂLÂ AÇIK": typer.colors.RED,
              "YENİDEN AÇILDI": typer.colors.RED, "BELİRSİZ": typer.colors.YELLOW}
    typer.echo(f"{'KİMLİK':<14} {'ÖNCE':<9} {'SONRA':<9} {'SONUÇ':<15} {'TÜR':<29} AÇIKLAMA (SONRA)")
    for row in rows:
        note = row.note_after if len(row.note_after) <= 60 else row.note_after[:57] + "..."
        typer.secho(f"{row.id:<14} {row.before:<9} {row.after:<9} {row.change:<15} "
                    f"{TYPE_LABELS[row.type]:<29} {note}", fg=colors.get(row.change))

    document = to_document(cfg, rows, outcomes, base_url)
    history = cfg.output_dir / "retest" / f"RT-{document['created_at'].replace('-', '').replace(':', '')}.json"
    history.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    history.write_text(text, encoding="utf-8")
    (cfg.output_dir / "retest.json").write_text(text, encoding="utf-8")   # rapor en sonuncuyu okur

    summary = "  ".join(f"{name}: {count}" for name, count in document["summary"].items())
    typer.echo(f"Özet: {summary}")
    typer.echo(f"Kayıt: {history}")


@evidence_app.command("collect")
def evidence_collect(
    config: ConfigOption = DEFAULT_CONFIG,
    no_pcap: Annotated[bool, typer.Option("--no-pcap", help="tshark ile ağ kaydı alma.")] = False,
) -> None:
    """Doğrulanan bulgular için kanıt toplar ve paketler."""
    cfg = _load(config)
    findings_path = cfg.output_dir / "findings.json"
    if not findings_path.is_file():
        typer.secho(f"HATA: {findings_path} bulunamadı. Önce 'scan' ve 'verify' çalıştırın.",
                    fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    findings = load_findings(findings_path)
    if not any(f.verified for f in findings):
        typer.secho("Doğrulanmış bulgu yok; önce 'nobetci verify' çalıştırın.", fg=typer.colors.YELLOW, err=True)
        raise typer.Exit(code=1)

    run_id = "EV-" + utc_now().replace("-", "").replace(":", "")
    run_dir = cfg.output_dir / "evidence" / run_id
    raw = [cfg.output_dir / "zap_alerts.json", cfg.output_dir / "verification.json"]
    typer.echo(f"Kanıt toplanıyor: {run_dir}")
    try:
        collector, results = collect(cfg, findings, run_dir, raw_files=raw, capture=not no_pcap)
    except ScopeError as exc:
        typer.secho(f"HATA: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    for r in results:
        files = sorted(p.name for p in (run_dir / r["finding"]["id"]).iterdir())
        state = "hâlâ doğrulanıyor" if r["still_verified"] else "ARTIK DOĞRULANMIYOR"
        typer.echo(f"  {r['finding']['id']}  {state:<20} {', '.join(files)}")
    for note in collector.notes:
        typer.secho(f"  NOT: {note}", fg=typer.colors.YELLOW)

    summary = package(cfg, run_dir, build_manifest(cfg, run_dir, results, collector.notes))
    typer.secho(f"Paket            : {summary['zip']}", fg=typer.colors.GREEN)
    typer.echo(f"Paket SHA-256    : {summary['zip_sha256']}")
    typer.echo(f"Zincir ucu (hash): {summary['custody_head']}")
    typer.echo(f"Dosya sayısı     : {summary['file_count']}")


@evidence_app.command("verify")
def evidence_verify(
    package_path: Annotated[Path, typer.Argument(metavar="PAKET", help="Doğrulanacak kanıt paketi (.zip).")],
) -> None:
    """Kanıt paketinin ve gözetim zincirinin bütünlüğünü kontrol eder."""
    if not package_path.is_file():
        typer.secho(f"HATA: Paket bulunamadı: {package_path}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)
    try:
        checks, zip_sha256 = verify_package(package_path)
    except (zipfile.BadZipFile, json.JSONDecodeError, KeyError, IndexError) as exc:
        typer.secho(f"HATA: Paket okunamadı ya da biçimi bozuk: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1)

    typer.echo(f"Paket SHA-256: {zip_sha256}")
    for check in checks:
        mark, color = ("[ OK ]", typer.colors.GREEN) if check.ok else ("[HATA]", typer.colors.RED)
        typer.secho(f"{mark} {check.message}", fg=color)

    passed = all(c.ok for c in checks)
    entry = record_verification(package_path, checks, read_operator(package_path), zip_sha256)
    if entry:
        typer.echo(f"Doğrulama gözetim zincirine eklendi (satır {entry['seq']}).")
    if passed:
        typer.secho("SONUÇ: Paket ve gözetim zinciri bütün.", fg=typer.colors.GREEN)
    else:
        typer.secho("SONUÇ: Paket bütünlüğü BOZUK.", fg=typer.colors.RED)
        raise typer.Exit(code=1)


@app.command()
def report(
    config: ConfigOption = DEFAULT_CONFIG,
    output: Annotated[Optional[Path], typer.Option("--output", "-o", help="Rapor dosyası (varsayılan: <output_dir>/rapor.html).")] = None,
) -> None:
    """Türkçe HTML rapor üretir (hedefe istek atmaz, yalnızca out/ altındaki sonuçları okur)."""
    cfg = _load(config)
    data = collect_report_data(cfg)
    path = output or cfg.output_dir / "rapor.html"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_report(data), encoding="utf-8")

    s = data["summary"]
    typer.echo(f"Bulgular: {s['total']} (doğrulanan {s['verified']}, elenen {s['eliminated']}, manuel {s['manual']})")
    sections = {"rules": "Tespit kuralları", "hardening": "Sertleştirme", "retest": "Önce/sonra", "evidence": "Kanıt paketi"}
    for key, label in sections.items():
        state = "var" if data[key]["available"] else "YOK (adım çalıştırılmadı)"
        typer.echo(f"  {label:<18}: {state}")
    if data["evidence"]["available"]:
        typer.echo(f"  Paket SHA-256     : {data['evidence']['zip_sha256']}")
    typer.secho(f"Rapor: {path}", fg=typer.colors.GREEN)
    typer.echo(f"Açmak için: xdg-open {path}")


@app.command()
def _run_step(number: int, total: int, title: str, command, **options) -> str:
    """Bir alt komutu çalıştırır; sonucu TAMAM ya da HATA olarak döndürür (akışı kendisi durdurmaz)."""
    typer.secho(f"\n[{number}/{total}] {title}", bold=True, fg=typer.colors.BLUE)
    try:
        command(**options)
    except typer.Exit as exc:
        if exc.exit_code not in (0, None):
            return f"HATA (kod {exc.exit_code})"
    return "TAMAM"


@app.command()
def run(
    config: ConfigOption = DEFAULT_CONFIG,
    zap_json: Annotated[
        Optional[Path],
        typer.Option("--zap-json", help="Canlı tarama yerine ZAP'ten dışa aktarılmış uyarı JSON'unu kullan."),
    ] = None,
    no_active: Annotated[bool, typer.Option("--no-active", help="Aktif tarama yapma.")] = False,
    no_pcap: Annotated[bool, typer.Option("--no-pcap", help="Kanıt toplarken ağ kaydı alma.")] = False,
    stage: Annotated[bool, typer.Option(
        "--stage", help="Önerileri geçici bir nginx kopyasında uygulayıp önce/sonra karşılaştırması yap.")] = False,
) -> None:
    """Tüm akışı uçtan uca çalıştırır: tara, doğrula, kural, sertleştirme, kanıt, yeniden test, rapor."""
    cfg = _load(config)
    typer.echo(f"Hedef: {cfg.target}   Operatör: {cfg.operator}")

    # Tarama ve doğrulama zorunludur: başarısızsa sonraki adımlar anlamsızdır.
    # Diğer adımlar başarısız olursa uyarı verilir ve akış sürer. Rapor her durumda üretilir.
    steps = [
        ("Tarama", True, scan, {"zap_json": zap_json, "no_active": no_active}),
        ("Doğrulama", True, verify, {}),
        ("Wazuh tespit kuralları", False, rules, {"no_test": False}),
        ("nginx sertleştirme önerileri", False, harden, {"no_check": False}),
        ("Adli kanıt paketi", False, evidence_collect, {"no_pcap": no_pcap}),
        ("Yeniden test (geçici kopyada)", False, retest, {"stage": True}),
    ]
    total = len(steps) + 1
    results: list[tuple[str, str]] = []
    for number, (title, required, command, options) in enumerate(steps, start=1):
        if command is retest and not stage:
            results.append((title, "ATLANDI (--stage verilmedi)"))
            continue
        status = _run_step(number, total, title, command, config=config, **options)
        results.append((title, status))
        if required and status != "TAMAM":
            typer.secho(f"'{title}' başarısız oldu; akış durduruldu.", fg=typer.colors.RED, err=True)
            break

    results.append(("Rapor", _run_step(total, total, "Rapor", report, config=config, output=None)))

    typer.secho("\nÖzet", bold=True)
    for title, status in results:
        color = typer.colors.GREEN if status == "TAMAM" else (
            typer.colors.YELLOW if status.startswith("ATLANDI") else typer.colors.RED)
        typer.secho(f"  {title:<32} {status}", fg=color)
    failed_required = any(title in ("Tarama", "Doğrulama") and status != "TAMAM" for title, status in results)
    if failed_required:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
