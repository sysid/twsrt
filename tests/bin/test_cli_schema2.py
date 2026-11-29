"""The CLI on schema 2: refusal, acceptance, finding output, srt as a target.

FR-012 (unaccepted lossy-unsafe refuses, nothing written), FR-013 (accepted
is a warning), FR-017 (preview, -w and --findings output), FR-071 (4.x config
names `twsrt migrate`), FR-072 (compiled policy on every -w), FR-075 (show),
FR-077 (srt is a normal target).
"""

import json
import re
import tomllib
from pathlib import Path

from typer.testing import CliRunner

from twsrt.bin.cli import app

runner = CliRunner()

POLICY = """{
  "filesystem": {
    "read": {"default": "allow", "deny": ["~/secrets"]},
    "write": {"allow": ["."]}
  },
  "network": {"allow": ["github.com"], "localBinding": true},
  "commands": {"deny": ["sudo"]}
}
"""


def make_config(tmp_path: Path, accept: str = "", targets: str = "") -> Path:
    (tmp_path / "policy").mkdir()
    (tmp_path / "policy/base.jsonc").write_text(POLICY)
    config = tmp_path / "config.toml"
    config.write_text(
        f"""schema_version = 2
default_profile = "default"

[fragments.base]
path = "policy/base.jsonc"

[profiles.default]
fragments = ["base"]

{accept}

[targets]
srt_settings = "out/srt-settings.json"
claude_settings = "claude/settings.json"
{targets}
"""
    )
    return config


def run(config: Path, *args: str):
    return runner.invoke(app, ["-c", str(config), *args])


COPILOT = (
    'copilot_output = "copilot/flags.txt"\ncopilot_settings = "copilot/settings.json"'
)
ACCEPT_LOCAL_BINDING = (
    '[fidelity.accept]\ncopilot = ["local-binding-widened:network.localBinding"]'
)


class TestRefusal:
    def test_unaccepted_lossy_unsafe_fails_and_writes_nothing(
        self, tmp_path: Path
    ) -> None:
        config = make_config(tmp_path, targets=COPILOT)

        result = run(config, "generate", "-w")

        assert result.exit_code == 1
        assert (
            'copilot = ["local-binding-widened:network.localBinding"]' in result.stderr
        )
        assert not (tmp_path / "policy.json").exists()
        assert not (tmp_path / "out/srt-settings.json").exists()
        assert not (tmp_path / "claude/settings.json").exists()

    def test_the_preview_fails_the_same_way(self, tmp_path: Path) -> None:
        result = run(make_config(tmp_path, targets=COPILOT), "generate")

        assert result.exit_code == 1
        assert re.search(r"lossy-unsafe +local-binding-widened", result.stderr)

    def test_an_accepted_finding_is_written_and_reported_as_accepted(
        self, tmp_path: Path
    ) -> None:
        config = make_config(tmp_path, accept=ACCEPT_LOCAL_BINDING, targets=COPILOT)

        preview = run(config, "generate")
        written = run(config, "generate", "-w")

        assert preview.exit_code == 0, preview.output
        assert "lossy-unsafe (accepted)" in preview.stderr
        assert written.exit_code == 0, written.output
        assert "accepted lossy-unsafe" in written.stderr
        assert (tmp_path / "copilot/settings.json").exists()

    def test_a_code_wide_entry_accepts_every_rule(self, tmp_path: Path) -> None:
        accept = '[fidelity.accept]\ncopilot = ["local-binding-widened:*"]'
        result = run(make_config(tmp_path, accept=accept, targets=COPILOT), "generate")

        assert result.exit_code == 0, result.output

    def test_refusal_suggests_one_accept_block_grouped_by_code(
        self, tmp_path: Path
    ) -> None:
        """Many refused rules end in one Error and one pasteable block, not one
        Error per rule: a code with several rules is suggested code-wide."""
        config = make_config(tmp_path, targets=COPILOT)
        (tmp_path / "policy/base.jsonc").write_text(
            POLICY.replace(
                '"commands"',
                '"credentials": {"envVars": {"A_TOKEN": {"mode": "deny"},'
                ' "B_TOKEN": {"mode": "deny"}}},\n  "commands"',
            )
        )
        config.write_text(
            config.read_text() + "\n[credential_features]\nsrt = []\ncopilot = []\n"
        )

        result = run(config, "generate")

        assert result.exit_code == 1
        errors = [line for line in result.stderr.splitlines() if "Error:" in line]
        assert len(errors) == 1
        assert "5 lossy-unsafe findings not accepted" in errors[0]
        block = result.stderr[result.stderr.index("[fidelity.accept]") :]
        assert tomllib.loads(block) == {
            "fidelity": {
                "accept": {
                    "srt": ["credential-visible:*"],
                    "copilot": [
                        "local-binding-widened:network.localBinding",
                        "credential-visible:*",
                    ],
                }
            }
        }
        assert '"credential-visible:*",  # 2 rules' in block
        assert "also accepts future findings" in block

    def test_a_target_refused_for_one_rule_gets_a_one_line_entry(
        self, tmp_path: Path
    ) -> None:
        result = run(make_config(tmp_path, targets=COPILOT), "generate")

        assert result.exit_code == 1
        assert result.stderr.endswith(
            '[fidelity.accept]\ncopilot = ["local-binding-widened:network.localBinding"]\n'
        )

    def test_write_lists_each_refused_rule_under_the_summary(
        self, tmp_path: Path
    ) -> None:
        """-w prints summaries only, but a refusal must still name its rules."""
        result = run(make_config(tmp_path, targets=COPILOT), "generate", "-w")

        assert result.exit_code == 1
        assert "local-binding-widened  network.localBinding:" in result.stderr


class TestFindingOutput:
    def test_preview_lists_every_finding_grouped_by_target(
        self, tmp_path: Path
    ) -> None:
        result = run(make_config(tmp_path), "generate")

        assert result.exit_code == 0, result.output
        assert "claude:" in result.stderr
        assert "local-binding-macos-only" in result.stderr
        assert "srt:" in result.stderr
        assert "command-rules-unsupported" in result.stderr

    def test_write_prints_one_summary_line_per_target(self, tmp_path: Path) -> None:
        result = run(make_config(tmp_path), "generate", "-w")

        assert result.exit_code == 0, result.output
        assert "local-binding-macos-only" not in result.stderr
        summary = [
            line for line in result.stderr.splitlines() if line.startswith("claude: ")
        ]
        assert len(summary) == 1
        assert "approx" in summary[0] and "unsupported" in summary[0]

    def test_finding_columns_align_whatever_the_label_and_code_length(
        self, tmp_path: Path
    ) -> None:
        """The rule column starts at one offset per target, also next to the
        longest label `lossy-unsafe (accepted)`."""
        config = make_config(tmp_path, accept=ACCEPT_LOCAL_BINDING, targets=COPILOT)

        result = run(config, "generate", "copilot")

        assert result.exit_code == 0, result.output
        lines = [line for line in result.stderr.splitlines() if line.startswith("  ")]
        columns = [re.match(r"  (.+?)\s{2,}(\S+)\s{2,}(?=\S)", line) for line in lines]
        assert len(lines) > 1 and all(columns), lines
        assert "lossy-unsafe (accepted)" in result.stderr
        assert len({column.end() for column in columns if column}) == 1, lines

    def test_findings_flag_lists_everything_with_write(self, tmp_path: Path) -> None:
        result = run(make_config(tmp_path), "generate", "-w", "--findings")

        assert result.exit_code == 0, result.output
        assert "local-binding-macos-only" in result.stderr


class TestCompiledPolicyAndSrtTarget:
    def test_every_write_writes_the_key_sorted_compiled_policy(
        self, tmp_path: Path
    ) -> None:
        config = make_config(tmp_path)

        result = run(config, "generate", "claude", "-w")

        assert result.exit_code == 0, result.output
        text = (tmp_path / "policy.json").read_text()
        document = json.loads(text)
        assert text == json.dumps(document, indent=2, sort_keys=True) + "\n"
        assert document["network"]["mode"] == "allowlist"
        assert (
            str(tmp_path.resolve() / "config.toml")
            in document["filesystem"]["write"]["deny"]
        )

    def test_generate_claude_does_not_write_srt(self, tmp_path: Path) -> None:
        run(make_config(tmp_path), "generate", "claude", "-w")

        assert (tmp_path / "claude/settings.json").exists()
        assert not (tmp_path / "out/srt-settings.json").exists()

    def test_generate_srt_writes_only_srt(self, tmp_path: Path) -> None:
        result = run(make_config(tmp_path), "generate", "srt", "-w")

        assert result.exit_code == 0, result.output
        srt = json.loads((tmp_path / "out/srt-settings.json").read_text())
        assert srt["filesystem"]["denyRead"] == ["~/secrets"]
        assert not (tmp_path / "claude/settings.json").exists()

    def test_diff_srt_reports_drift_and_then_none(self, tmp_path: Path) -> None:
        config = make_config(tmp_path)
        (tmp_path / "out").mkdir()
        (tmp_path / "out/srt-settings.json").write_text("{}")

        before = run(config, "diff", "srt")
        run(config, "generate", "srt", "-w")
        after = run(config, "diff", "srt")

        assert before.exit_code == 1
        assert "filesystem.denyRead" in before.stdout
        assert after.exit_code == 0, after.output

    def test_show_prints_the_compiled_policy_and_show_srt_the_rendering(
        self, tmp_path: Path
    ) -> None:
        config = make_config(tmp_path)

        policy = json.loads(run(config, "show").stdout)
        srt = json.loads(run(config, "show", "srt").stdout)

        assert policy["filesystem"]["read"]["deny"] == ["~/secrets"]
        assert srt["filesystem"]["denyRead"] == ["~/secrets"]
        assert srt["enabled"] is True


def test_a_4x_config_names_twsrt_migrate(tmp_path: Path) -> None:
    config = tmp_path / "config.toml"
    config.write_text('schema_version = 1\ndefault_profile = "default"\n')

    result = run(config, "generate")

    assert result.exit_code == 1
    assert "twsrt migrate" in result.stderr


class TestProjectMode:
    """FR-076: per-project files in ./.twsrt/<profile>/."""

    def _project(self, tmp_path: Path, monkeypatch) -> Path:
        config = make_config(tmp_path)
        (tmp_path / "claude").mkdir()
        (tmp_path / "claude/settings.json").write_text("{}")
        work = tmp_path / "work"
        work.mkdir()
        monkeypatch.chdir(work)
        return config

    def test_generate_srt_project_writes_the_project_files(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        config = self._project(tmp_path, monkeypatch)

        result = run(config, "generate", "srt", "-w", "--project")

        assert result.exit_code == 0, result.output
        directory = tmp_path / "work/.twsrt/default"
        assert sorted(p.name for p in directory.iterdir()) == [
            "claude-settings.json",
            "policy.json",
            "srt-settings.json",
        ]

    def test_project_refuses_an_unaccepted_srt_finding_and_writes_nothing(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """--project writes srt-settings.json, so srt's findings refuse too (FR-012)."""
        config = self._project(tmp_path, monkeypatch)
        (tmp_path / "policy/base.jsonc").write_text(
            '{"filesystem": {"read": {"default": "allow"}},'
            ' "credentials": {"envVars": {"JIRA_TOKEN": {"mode": "deny"}}}}'
        )
        config.write_text(config.read_text() + "\n[credential_features]\nsrt = []\n")

        result = run(config, "generate", "-w", "--project")

        assert result.exit_code == 1
        assert 'srt = ["credential-visible:JIRA_TOKEN"]' in result.stderr
        assert not (tmp_path / "work/.twsrt").exists()

    def test_project_findings_list_srt_and_claude(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        config = self._project(tmp_path, monkeypatch)

        result = run(config, "generate", "--project", "--findings")

        assert result.exit_code == 0, result.output
        assert "srt:" in result.stderr
        assert "claude:" in result.stderr

    def test_project_preview_lists_exactly_the_files_write_writes(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        config = self._project(tmp_path, monkeypatch)

        result = run(config, "generate", "--project")

        assert result.exit_code == 0, result.output
        listed = [
            line.split(": ", 1)[1]
            for line in result.stderr.splitlines()
            if line.startswith("Would write")
        ]
        root = tmp_path.resolve() / "work/.twsrt"
        assert sorted(listed) == sorted(
            str(path)
            for path in (
                root / ".gitignore",
                root / "default/claude-settings.json",
                root / "default/policy.json",
                root / "default/srt-settings.json",
            )
        )


def test_generate_help_names_the_accept_table() -> None:
    result = runner.invoke(app, ["generate", "--help"])

    assert "[fidelity.accept]" in " ".join(result.stdout.split())


def test_json_report_names_the_profile_not_a_deleted_file(
    tmp_path: Path, monkeypatch
) -> None:
    import twsrt.lib.probe as probe

    monkeypatch.setattr(probe, "preflight", lambda settings: "0.0.83")
    monkeypatch.setattr(probe, "derive_probes", lambda *args, **kwargs: [])
    result = run(make_config(tmp_path), "test", "--json")

    report = json.loads(result.stdout)
    assert report["profile"] == "default"
    assert "settings" not in report
