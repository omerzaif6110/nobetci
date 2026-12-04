"""Komut satırı arayüzü.

Akış: scan -> verify -> rules -> harden -> retest -> evidence -> report
`run` komutu bu adımların hepsini sırayla çalıştırır.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Optional

import typer

from nobetci import __version__
from nobetci.config import Config, ConfigError, ScopeError, load_config
from nobetci.models import SEVERITY_LABELS, TYPE_LABELS, Finding, load_findings, save_findings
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


def _not_ready(command: str) -> None:
    typer.secho(f"'{command}' komutu henüz hazır değil.", fg=typer.colors.YELLOW, err=True)
    raise typer.Exit(code=1)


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
def rules(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """Doğrulanan bulgular için Wazuh tespit kuralları üretir."""
    _load(config)
    _not_ready("rules")


@app.command()
def harden(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """nginx sertleştirme parçaları ve uygulama düzeyi öneriler üretir."""
    _load(config)
    _not_ready("harden")


@app.command()
def retest(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """Bulguları yeniden test eder ve önce/sonra karşılaştırması yapar."""
    _load(config)
    _not_ready("retest")


@evidence_app.command("collect")
def evidence_collect(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """Doğrulanan bulgular için kanıt toplar ve paketler."""
    _load(config)
    _not_ready("evidence collect")


@evidence_app.command("verify")
def evidence_verify(
    package: Annotated[Path, typer.Argument(help="Doğrulanacak kanıt paketi (.zip).")],
) -> None:
    """Kanıt paketinin ve gözetim zincirinin bütünlüğünü kontrol eder."""
    _not_ready("evidence verify")


@app.command()
def report(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """Türkçe HTML rapor üretir."""
    _load(config)
    _not_ready("report")


@app.command()
def run(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """Tüm akışı uçtan uca çalıştırır."""
    _load(config)
    _not_ready("run")


if __name__ == "__main__":
    app()
