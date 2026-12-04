"""Komut satırı arayüzü.

Akış: scan -> verify -> rules -> harden -> retest -> evidence -> report
`run` komutu bu adımların hepsini sırayla çalıştırır.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer

from nobetci import __version__
from nobetci.config import Config, ConfigError, ScopeError, load_config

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
    typer.echo(f"ZAP API       : {cfg.zap_api_url}")
    typer.echo(f"Wazuh         : {'açık' if cfg.wazuh_enabled else 'kapalı'}")
    typer.secho("Kapsam kontrolü geçti.", fg=typer.colors.GREEN)


@app.command()
def scan(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """ZAP ile hedefi tarar ve bulguları kaydeder."""
    _load(config)
    _not_ready("scan")


@app.command()
def verify(config: ConfigOption = DEFAULT_CONFIG) -> None:
    """Bulguları tür bazlı doğrular (yanlış pozitifleri eler)."""
    _load(config)
    _not_ready("verify")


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
