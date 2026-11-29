"""`twsrt migrate --out DIR`: the CLI around the converter (FR-058, FR-064)."""

from pathlib import Path

from typer.testing import CliRunner

from twsrt.bin.cli import app

runner = CliRunner()

CONFIG_4X = """\
schema_version = 1
default_profile = "default"

[sources.srt]
output = "srt-settings.json"
[sources.srt.fragments.base]
path = "srt/base.jsonc"

[profiles.default]
srt = ["base"]
"""


def old_tree(root: Path) -> Path:
    (root / "srt").mkdir(parents=True)
    (root / "srt/base.jsonc").write_text(
        '{"allowPty": true, "filesystem": {"allowWrite": ["."]}}'
    )
    config = root / "config.toml"
    config.write_text(CONFIG_4X)
    return config


def test_migrate_writes_the_tree_and_lists_moved_keys(tmp_path: Path) -> None:
    config = old_tree(tmp_path / "old")
    out = tmp_path / "new"

    result = runner.invoke(app, ["-c", str(config), "migrate", "--out", str(out)])

    assert result.exit_code == 0, result.output
    assert (out / "config.toml").exists()
    assert (out / "policy/srt-base.jsonc").exists()
    assert "srt-base: allowPty -> extensions.srt" in result.stderr
    assert result.stdout.strip() == str(out / "config.toml")


def test_migrate_into_a_non_empty_directory_fails(tmp_path: Path) -> None:
    config = old_tree(tmp_path / "old")
    out = tmp_path / "new"
    out.mkdir()
    (out / "x").write_text("")

    result = runner.invoke(app, ["-c", str(config), "migrate", "--out", str(out)])

    assert result.exit_code == 1
    assert "not empty" in result.stderr
    assert [p.name for p in out.iterdir()] == ["x"]
