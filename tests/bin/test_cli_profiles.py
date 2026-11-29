"""CLI tests for profiles composing schema-2 policy fragments."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from twsrt.bin.cli import app
from twsrt.lib.config import load_config, resolve_profile

runner = CliRunner()


def make_profile_config(tmp_path: Path, conflicting: bool = False) -> tuple[Path, Path]:
    fragments = tmp_path / "fragments"
    fragments.mkdir()
    (fragments / "base.jsonc").write_text(
        '{"filesystem": {"read": {"default": "allow", "deny": ["~/.ssh"]}}}'
    )
    (fragments / "work.jsonc").write_text(
        # A read deny implies a write deny, so allowing the write contradicts base.
        '{"filesystem": {"write": {"allow": ["~/.ssh"]}}}'
        if conflicting
        else '{"filesystem": {"read": {"deny": ["~/.aws"]}}}'
    )
    (fragments / "commands.jsonc").write_text('{"commands": {"deny": ["rm"]}}')
    claude_target = tmp_path / "claude" / "settings.json"
    config = tmp_path / "config.toml"
    config.write_text(
        f"""schema_version = 2
default_profile = "base"
policy_output = "compiled/policy.json"

[fragments.base]
path = "fragments/base.jsonc"
[fragments.work]
path = "fragments/work.jsonc"
[fragments.commands]
path = "fragments/commands.jsonc"

[profiles.base]
fragments = ["base", "commands"]

[profiles.work]
extends = ["base"]
fragments = ["work"]

[targets]
srt_settings = "srt/settings.json"
claude_settings = "{claude_target}"
"""
    )
    return config, claude_target


def test_config_init_creates_starter_files_and_opens_config(
    tmp_path: Path, monkeypatch
) -> None:
    config = tmp_path / "config.toml"
    monkeypatch.setenv("EDITOR", "test-editor")

    with patch("twsrt.bin.cli.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0)
        result = runner.invoke(app, ["-c", str(config), "config", "--init"])

    assert result.exit_code == 0
    assert config.exists()
    assert (tmp_path / "policy/base.jsonc").exists()
    run.assert_called_once_with(["test-editor", str(config)])


def test_config_init_documents_all_supported_configuration_shapes(
    tmp_path: Path, monkeypatch
) -> None:
    config = tmp_path / "config.toml"
    monkeypatch.setenv("EDITOR", "test-editor")

    with patch("twsrt.bin.cli.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0)
        result = runner.invoke(app, ["-c", str(config), "config", "--init"])

    assert result.exit_code == 0
    content = config.read_text()
    expected_documentation = (
        "schema_version = 2",
        "# policy_output =",
        "# [fragments.work]",
        "# [profiles.work]",
        '# extends = ["default"]',
        "# [fidelity.accept]",
        "# [credential_features]",
        "srt_settings =",
        "claude_settings =",
        "copilot_settings =",
        "copilot_output =",
        "copilot_jetbrains_xml =",
        "codex_config =",
        "codex_rules =",
    )
    for expected in expected_documentation:
        assert expected in content

    loaded = load_config(config)
    assert resolve_profile(loaded, None)[0] == "default"


def test_config_missing_without_init_exits_2(tmp_path: Path) -> None:
    config = tmp_path / "missing.toml"

    result = runner.invoke(app, ["-c", str(config), "config"])

    assert result.exit_code == 2
    assert "Use --init" in result.output


def test_generate_write_compiles_the_policy_and_only_the_selected_target(
    tmp_path: Path,
) -> None:
    """The srt target is configured but not selected, so it is not written."""
    config, claude_target = make_profile_config(tmp_path)

    result = runner.invoke(app, ["-c", str(config), "generate", "claude", "--write"])

    assert result.exit_code == 0, result.output
    policy = json.loads((tmp_path / "compiled/policy.json").read_text())
    assert policy["filesystem"]["read"]["deny"] == ["~/.ssh"]
    assert policy["commands"]["deny"] == ["rm"]
    assert claude_target.exists()
    assert not (tmp_path / "srt/settings.json").exists()


def test_generate_write_reports_written_files_on_stderr_not_stdout(
    tmp_path: Path,
) -> None:
    config, claude_target = make_profile_config(tmp_path)

    result = runner.invoke(app, ["-c", str(config), "generate", "claude", "--write"])

    assert result.exit_code == 0, result.output
    assert result.stdout == ""
    assert f"Wrote policy: {tmp_path / 'compiled/policy.json'}" in result.stderr
    assert f"Wrote: {claude_target}" in result.stderr


def test_generate_preview_lists_planned_writes_on_stderr_and_config_on_stdout(
    tmp_path: Path,
) -> None:
    config, claude_target = make_profile_config(tmp_path)

    result = runner.invoke(app, ["-c", str(config), "generate", "claude"])

    assert result.exit_code == 0, result.output
    assert f"Would write target: {claude_target}" in result.stderr
    assert "Would write" not in result.stdout
    assert '"permissions"' in result.stdout
    assert not claude_target.exists()


def test_generate_explicit_profile_changes_compiled_union(tmp_path: Path) -> None:
    config, _ = make_profile_config(tmp_path)

    result = runner.invoke(
        app,
        ["-c", str(config), "generate", "claude", "--profile", "work", "--write"],
    )

    assert result.exit_code == 0, result.output
    compiled = json.loads((tmp_path / "compiled/policy.json").read_text())
    assert compiled["filesystem"]["read"]["deny"] == ["~/.aws", "~/.ssh"]


def test_generate_conflict_fails_before_writing_any_output(tmp_path: Path) -> None:
    config, claude_target = make_profile_config(tmp_path, conflicting=True)

    result = runner.invoke(
        app,
        ["-c", str(config), "generate", "claude", "--profile", "work", "--write"],
    )

    assert result.exit_code == 1
    assert "'~/.ssh' appears in filesystem.read.deny" in result.output
    assert "and filesystem.write.allow" in result.output
    assert not (tmp_path / "compiled/policy.json").exists()
    assert not claude_target.exists()


def test_diff_reports_compiled_policy_drift(tmp_path: Path) -> None:
    config, _ = make_profile_config(tmp_path)
    generated = runner.invoke(app, ["-c", str(config), "generate", "claude", "--write"])
    assert generated.exit_code == 0, generated.output
    (tmp_path / "compiled/policy.json").write_text("{}\n")

    result = runner.invoke(app, ["-c", str(config), "diff", "claude"])

    assert result.exit_code == 1
    assert "policy: drift" in result.output


def test_profiles_prints_a_table_with_the_resolved_fragments(
    tmp_path: Path,
) -> None:
    config, _ = make_profile_config(tmp_path)

    result = runner.invoke(app, ["-c", str(config), "profiles"], env={"COLUMNS": "200"})

    assert result.exit_code == 0, result.output
    header = next(line for line in result.stdout.splitlines() if "┃" in line)
    # Body rows are the lines drawn with the light vertical bar.
    rows = [
        [cell.strip() for cell in line.split("│")[1:-1]]
        for line in result.stdout.splitlines()
        if line.startswith("│")
    ]
    assert [cell.strip() for cell in header.split("┃")[1:-1]] == [
        "Profile",
        "Extends",
        "Fragments",
    ]
    # Parents resolve first, so work lists the inherited fragments before its own.
    assert rows == [
        ["base *", "", "base, commands"],
        ["work", "base", "base, commands, work"],
    ]


def test_profiles_explains_the_default_marker(tmp_path: Path) -> None:
    config, _ = make_profile_config(tmp_path)

    result = runner.invoke(app, ["-c", str(config), "profiles"], env={"COLUMNS": "200"})

    assert result.exit_code == 0, result.output
    assert "* default profile" in result.stdout


def test_profiles_reports_an_unresolvable_profile_without_hiding_the_others(
    tmp_path: Path,
) -> None:
    config, _ = make_profile_config(tmp_path)
    # A profile that selects no fragment, own or inherited, cannot be used.
    config.write_text(
        config.read_text().replace(
            "[targets]", "[profiles.mixin]\nfragments = []\n\n[targets]"
        )
    )

    result = runner.invoke(app, ["-c", str(config), "profiles"], env={"COLUMNS": "200"})

    assert result.exit_code == 0, result.output
    rows = [
        [cell.strip() for cell in line.split("│")[1:-1]]
        for line in result.stdout.splitlines()
        if line.startswith("│")
    ]
    assert rows[0] == ["base *", "", "base, commands"]
    assert rows[1][0] == "mixin"
    assert rows[1][2] == "invalid: Profile 'mixin' selects no fragments"
    assert rows[2] == ["work", "base", "base, commands, work"]


def test_profiles_fails_on_a_broken_config(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text("schema_version = 99\n")

    result = runner.invoke(app, ["-c", str(config), "profiles"])

    assert result.exit_code == 1
    assert "schema_version" in result.stderr


def test_edit_opens_the_fragments_the_profile_inherits(tmp_path: Path) -> None:
    """`work` extends `base`, so editing it opens base's fragments, then its own."""
    config, _ = make_profile_config(tmp_path)
    fragments = tmp_path / "fragments"

    with patch("twsrt.bin.cli.subprocess.run") as run:
        run.return_value = MagicMock(returncode=0)
        result = runner.invoke(app, ["-c", str(config), "edit", "-p", "work", "-n"])

    assert result.exit_code == 0, result.output
    opened = [line for line in result.stdout.splitlines() if line.strip()]
    assert opened == [
        str(fragments / "base.jsonc"),
        str(fragments / "commands.jsonc"),
        str(fragments / "work.jsonc"),
    ]
    run.assert_not_called()


def test_edit_without_profile_opens_every_registered_fragment(tmp_path: Path) -> None:
    """default_profile `base` selects no work fragment, yet it still opens."""
    config, _ = make_profile_config(tmp_path)
    fragments = tmp_path / "fragments"

    result = runner.invoke(app, ["-c", str(config), "edit", "-n"])

    assert result.exit_code == 0, result.output
    opened = [line for line in result.stdout.splitlines() if line.strip()]
    assert opened == [
        str(fragments / "base.jsonc"),
        str(fragments / "work.jsonc"),
        str(fragments / "commands.jsonc"),
    ]


def test_edit_with_profile_opens_only_that_profiles_fragments(tmp_path: Path) -> None:
    """`base` selects no work fragment."""
    config, _ = make_profile_config(tmp_path)

    result = runner.invoke(app, ["-c", str(config), "edit", "-p", "base", "-n"])

    assert result.exit_code == 0, result.output
    assert "work.jsonc" not in result.stdout
    assert "base.jsonc" in result.stdout


def test_show_srt_prints_the_srt_rendering_and_writes_nothing(
    tmp_path: Path,
) -> None:
    config, claude_target = make_profile_config(tmp_path)

    result = runner.invoke(app, ["-c", str(config), "show", "srt"])

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout) == {
        "enabled": True,
        # denyRead implies denyWrite; the policy files are always write-denied
        # (see compile.compile_policy).
        "filesystem": {
            "denyRead": ["~/.ssh"],
            "allowWrite": [],
            "denyWrite": sorted(["~/.ssh", *load_config(config).policy_files]),
        },
        # srt requires both domain lists; absent ones render as [].
        "network": {"allowedDomains": [], "deniedDomains": []},
    }
    assert not (tmp_path / "compiled").exists()
    assert not (tmp_path / "srt").exists()
    assert not claude_target.exists()


def test_show_defaults_to_the_compiled_policy(tmp_path: Path) -> None:
    config, _ = make_profile_config(tmp_path)

    shown = runner.invoke(app, ["-c", str(config), "show"])
    shown_policy = runner.invoke(app, ["-c", str(config), "show", "policy"])

    assert shown.exit_code == 0, shown.output
    assert json.loads(shown.stdout)["filesystem"]["read"]["deny"] == ["~/.ssh"]
    assert shown.stdout == shown_policy.stdout


def test_show_prints_the_compiled_command_rules(tmp_path: Path) -> None:
    config, _ = make_profile_config(tmp_path)

    result = runner.invoke(app, ["-c", str(config), "show"])

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["commands"]["deny"] == ["rm"]


def test_show_explicit_profile_prints_that_profiles_union(tmp_path: Path) -> None:
    config, _ = make_profile_config(tmp_path)

    result = runner.invoke(app, ["-c", str(config), "show", "srt", "-p", "work"])

    assert result.exit_code == 0, result.output
    shown = json.loads(result.stdout)
    assert shown["filesystem"]["denyRead"] == ["~/.aws", "~/.ssh"]


def test_show_prints_exactly_what_generate_write_would_write(tmp_path: Path) -> None:
    """show is the preview of the compiled policy file, byte for byte."""
    config, _ = make_profile_config(tmp_path)
    shown = runner.invoke(app, ["-c", str(config), "show", "-p", "work"])
    generated = runner.invoke(
        app, ["-c", str(config), "generate", "claude", "-p", "work", "--write"]
    )
    assert generated.exit_code == 0, generated.output

    assert shown.stdout == (tmp_path / "compiled/policy.json").read_text()


def test_show_unknown_document_exits_1_and_names_the_available_documents(
    tmp_path: Path,
) -> None:
    config, _ = make_profile_config(tmp_path)

    result = runner.invoke(app, ["-c", str(config), "show", "claude"])

    assert result.exit_code == 1
    assert "Unknown document 'claude'" in result.stderr
    assert "policy, srt" in result.stderr


def test_show_conflicting_fragments_exits_1(tmp_path: Path) -> None:
    config, _ = make_profile_config(tmp_path, conflicting=True)

    result = runner.invoke(app, ["-c", str(config), "show", "srt", "-p", "work"])

    assert result.exit_code == 1
    assert "'~/.ssh' appears in filesystem.read.deny" in result.stderr


@pytest.mark.parametrize(
    ("argv", "exit_code"),
    [
        (["generate", "claude"], 1),
        (["generate", "claude", "--write"], 1),
        (["show", "srt"], 1),
        (["diff", "claude"], 1),
        (["test"], 2),
    ],
)
def test_unreadable_fragment_is_a_clean_error_not_a_traceback(
    tmp_path: Path, argv: list[str], exit_code: int
) -> None:
    """A sandbox deny or chmod 000 on a fragment names the file and exits."""
    config, _ = make_profile_config(tmp_path)
    fragment = tmp_path / "fragments" / "base.jsonc"
    fragment.chmod(0)
    try:
        result = runner.invoke(app, ["-c", str(config), *argv])
    finally:
        fragment.chmod(0o644)

    assert result.exit_code == exit_code, result.output
    assert not isinstance(result.exception, PermissionError)
    assert "Permission denied" in result.stderr
    assert str(fragment) in result.stderr


def test_edit_reports_unreadable_fragment_after_the_editor_closes(
    tmp_path: Path,
) -> None:
    """The post-edit compile must also fail cleanly, e.g. after a chmod."""
    config, _ = make_profile_config(tmp_path)
    fragment = tmp_path / "fragments" / "base.jsonc"
    fragment.chmod(0)
    try:
        with patch("twsrt.bin.cli.subprocess.run") as run:
            run.return_value = MagicMock(returncode=0)
            result = runner.invoke(app, ["-c", str(config), "edit"])
    finally:
        fragment.chmod(0o644)

    assert result.exit_code == 1, result.output
    assert not isinstance(result.exception, PermissionError)
    assert str(fragment) in result.stderr


def test_generate_write_keeps_the_fixed_claude_posture_out_of_the_compiled_policy(
    tmp_path: Path,
) -> None:
    """The compiled policy depends on the profile only; the posture is agent-side."""
    config, claude_target = make_profile_config(tmp_path)

    result = runner.invoke(app, ["-c", str(config), "generate", "claude", "--write"])

    assert result.exit_code == 0, result.output
    claude = json.loads(claude_target.read_text())
    assert claude["sandbox"]["allowUnsandboxedCommands"] is False
    assert json.loads((tmp_path / "compiled/policy.json").read_text()) == {
        "filesystem": {
            "read": {"default": "allow", "deny": ["~/.ssh"]},
            # read.deny implies write.deny; the policy files are always
            # write-denied (see compile.compile_policy).
            "write": {"deny": sorted(["~/.ssh", *load_config(config).policy_files])},
        },
        # No network.allow entry, so the derived mode is off.
        "network": {"mode": "off"},
        "commands": {"deny": ["rm"]},
    }


def test_switching_to_a_profile_without_ask_rules_clears_them_in_the_claude_target(
    tmp_path: Path,
) -> None:
    """ADR 0010: which commands prompt is policy; the profile alone decides."""
    config, claude_target = make_profile_config(tmp_path)
    claude_target.parent.mkdir(parents=True, exist_ok=True)
    claude_target.write_text(
        json.dumps({"permissions": {"ask": ["Bash(git push)", "Bash(git push *)"]}})
    )

    result = runner.invoke(app, ["-c", str(config), "generate", "claude", "-w"])

    assert result.exit_code == 0, result.output
    assert json.loads(claude_target.read_text())["permissions"]["ask"] == []
