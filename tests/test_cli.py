from pathlib import Path

from typer.testing import CliRunner

from nobetci.cli import app

runner = CliRunner()
EXAMPLE_CONFIG = str(Path(__file__).parent.parent / "examples" / "config.yaml")


def test_help_lists_commands():
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for command in ["scan", "verify", "rules", "harden", "retest", "evidence", "report", "run", "check"]:
        assert command in result.output


def test_version():
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "nobetci" in result.output


def test_check_with_example_config():
    result = runner.invoke(app, ["check", "--config", EXAMPLE_CONFIG])
    assert result.exit_code == 0
    assert "Kapsam kontrolü geçti" in result.output


def test_check_rejects_out_of_scope_target(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(
        'operator: "x"\ntarget: "http://example.com"\nscope:\n  allowed_hosts: [localhost]\n',
        encoding="utf-8",
    )
    result = runner.invoke(app, ["check", "--config", str(config)])
    assert result.exit_code == 2
    assert "HATA" in result.output


def test_missing_config_gives_clear_error(tmp_path):
    result = runner.invoke(app, ["scan", "--config", str(tmp_path / "yok.yaml")])
    assert result.exit_code == 2
    assert "bulunamadı" in result.output


def test_unimplemented_command_exits_nonzero():
    result = runner.invoke(app, ["scan", "--config", EXAMPLE_CONFIG])
    assert result.exit_code == 1
    assert "henüz hazır değil" in result.output
