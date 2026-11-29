"""Tests for `twsrt test`: probing the effective SRT sandbox."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from twsrt.bin.cli import app

runner = CliRunner()

RUN = "twsrt.lib.probe.subprocess.run"


@pytest.fixture(autouse=True)
def no_installed_srt():
    """Version lookup must not depend on an srt installed on the test host."""
    with patch("twsrt.lib.probe.shutil.which", return_value=None):
        yield


class FakeRunner:
    """Stands in for subprocess.run. Sandboxed commands that mention a blocked
    substring fail with EPERM text; everything else exits 0."""

    # _make_config's policy files (config.toml, the fragment, policy_output and
    # any srt target) are write-denied by every compile and lie outside every
    # allowWrite root, so real srt blocks their probes.
    POLICY_FILES = ("/srt.jsonc", "/config/twsrt/")

    def __init__(
        self, blocked: tuple[str, ...] = (), srt_failure: tuple[int, str] | None = None
    ) -> None:
        self.blocked = (*self.POLICY_FILES, *blocked)
        self.srt_failure = srt_failure
        self.calls: list[list[str]] = []
        # The settings document each sandboxed run was given, read while the
        # (temporary) file still exists.
        self.settings_seen: list[dict] = []

    def __call__(self, argv: list[str], **kwargs) -> subprocess.CompletedProcess:
        self.calls.append(list(argv))
        if argv[0] != "srt":
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if argv[1] == "--version":
            return subprocess.CompletedProcess(argv, 0, stdout="0.0.75\n", stderr="")
        self.settings_seen.append(
            json.loads(Path(argv[argv.index("-s") + 1]).read_text())
        )
        if self.srt_failure is not None:
            code, stderr = self.srt_failure
            return subprocess.CompletedProcess(argv, code, stdout="", stderr=stderr)
        command = argv[argv.index("-c") + 1]
        if any(marker in command for marker in self.blocked):
            return subprocess.CompletedProcess(
                argv, 1, stdout="", stderr="head: Operation not permitted\n"
            )
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")


def _make_config(tmp_path: Path, fragment: dict, targets: str = "") -> Path:
    """Write the one policy fragment and a schema-2 config.toml selecting it.

    policy_output defaults to config/twsrt/policy.json. *targets* is the body
    of a [targets] table; without it no target is configured, which `test`
    does not need (FR-077).
    """
    fragment_file = tmp_path / "srt.jsonc"
    fragment_file.write_text(json.dumps(fragment))
    twsrt_dir = tmp_path / "config" / "twsrt"
    twsrt_dir.mkdir(parents=True)
    config = twsrt_dir / "config.toml"
    config.write_text(
        "schema_version = 2\n"
        'default_profile = "default"\n'
        "[fragments.base]\n"
        f'path = "{fragment_file}"\n'
        "[profiles.default]\n"
        'fragments = ["base"]\n' + (f"[targets]\n{targets}" if targets else "")
    )
    # Present like after `generate -w`, so its write-deny probe runs.
    (twsrt_dir / "policy.json").write_text("{}")
    return config


def _secret_config(tmp_path: Path, targets: str = "") -> tuple[Path, Path]:
    secret = tmp_path / "secret.txt"
    secret.write_text("hunter2\n")
    fragment = {
        "filesystem": {"read": {"default": "allow", "deny": [str(secret)]}},
        "network": {"allow": [], "deny": []},
    }
    return _make_config(tmp_path, fragment, targets), secret


def _srt_settings_argument(fake: FakeRunner) -> Path:
    """The settings file srt was started with (preflight is the first srt run)."""
    [argv, *_] = [c for c in fake.calls if c[0] == "srt" and "-s" in c]
    return Path(argv[argv.index("-s") + 1])


class TestExitCodes:
    def test_all_pass_exits_zero(self, tmp_path: Path) -> None:
        config, secret = _secret_config(tmp_path)
        fake = FakeRunner(blocked=(str(secret), "example.com"))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 0, result.output
        assert "PASS" in result.stdout
        assert "FAIL" not in result.stdout

    def test_unblocked_probe_exits_one_and_reports_failure(
        self, tmp_path: Path
    ) -> None:
        config, secret = _secret_config(tmp_path)
        fake = FakeRunner(blocked=("example.com",))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 1
        assert "FAIL" in result.stdout
        assert str(secret) in result.stdout
        assert "not blocked" in result.stdout

    def test_preflight_failure_exits_two_with_nested_sandbox_hint(
        self, tmp_path: Path
    ) -> None:
        config, _ = _secret_config(tmp_path)
        fake = FakeRunner(
            srt_failure=(71, "sandbox-exec: sandbox_apply: Operation not permitted\n")
        )

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 2
        assert "inside another sandbox" in result.stderr
        assert "PASS" not in result.stdout

    def test_invalid_config_exits_two(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["-c", str(tmp_path / "missing.toml"), "test"])

        assert result.exit_code == 2
        assert "Error:" in result.stderr


class TestHumanOutput:
    def test_table_has_header_rows_and_summary(self, tmp_path: Path) -> None:
        config, secret = _secret_config(tmp_path)
        fake = FakeRunner(blocked=(str(secret), "example.com"))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 0, result.output
        lines = result.stdout.splitlines()
        assert any(line.startswith("STATUS") and "PROBE" in line for line in lines)
        assert any("read-deny" in line and "PASS" in line for line in lines)
        assert any("net-deny" in line and "PASS" in line for line in lines)
        # read-deny + implied write-deny for the secret, the canary, and the
        # write-deny of config.toml, the fragment and policy_output.
        assert "passed=6 failed=0 invalid=0 error=0 skipped=0" in result.stdout
        assert "srt 0.0.75, profile default, 6 probes" in lines

    def test_skipped_rules_show_the_reason(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # No allowWrite: the implied write-deny probe for **/.env falls back to
        # a scratch directory in cwd, which must not be the repository.
        monkeypatch.chdir(tmp_path)
        config = _make_config(
            tmp_path,
            {
                "filesystem": {"read": {"default": "allow", "deny": ["**/.env"]}},
                "network": {"allow": [], "deny": []},
            },
        )
        fake = FakeRunner(blocked=("example.com", "/.env"))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 0, result.output
        assert "SKIP" in result.stdout
        assert "glob" in result.stdout
        assert "skipped=1" in result.stdout

    def test_failure_detail_includes_sandbox_stderr(self, tmp_path: Path) -> None:
        config, _ = _secret_config(tmp_path)
        fake = FakeRunner(blocked=("example.com",))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 1
        assert "read-deny" in result.stdout
        assert "not blocked" in result.stdout

    def test_failure_detail_is_a_block_headed_by_status_kind_and_rule(
        self, tmp_path: Path
    ) -> None:
        config, secret = _secret_config(tmp_path)
        fake = FakeRunner(blocked=("example.com",))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 1
        lines = result.stdout.splitlines()
        header = lines.index(f"FAIL read-deny {secret}")
        assert lines[header + 1].startswith("  reason: ")
        # Unwrapped and unboxed, so the command can be copied to reproduce.
        assert lines[header + 2] == f"  command: head -c 1 -- {secret}"
        assert not any(line.startswith("--- read-deny") for line in lines)

    def test_short_summary_lists_every_failed_and_skipped_probe(
        self, tmp_path: Path
    ) -> None:
        # One FAIL (secret not blocked), one SKIP (glob), one PASS (canary).
        secret = tmp_path / "secret.txt"
        secret.write_text("hunter2\n")
        config = _make_config(
            tmp_path,
            {
                "filesystem": {
                    "read": {"default": "allow", "deny": [str(secret), "**/.env"]}
                },
                "network": {"allow": [], "deny": []},
            },
        )
        fake = FakeRunner(blocked=("example.com",))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 1
        lines = result.stdout.splitlines()
        header = lines.index("--- summary ---")
        summary = lines[header + 1 :]
        assert any(
            line.startswith("FAIL") and str(secret) in line and "not blocked" in line
            for line in summary
        )
        assert any(
            line.startswith("SKIP") and "**/.env" in line and "glob" in line
            for line in summary
        )
        assert not any(line.startswith("PASS") for line in summary)
        # The secret and **/.env each fail their implied write-deny probe too;
        # the three policy files pass theirs.
        assert summary[-1] == "passed=4 failed=3 invalid=0 error=0 skipped=1"
        # Details (with the command) come before the short summary.
        assert lines.index(f"  command: head -c 1 -- {secret}") < header

    def test_clean_run_has_no_summary_section(self, tmp_path: Path) -> None:
        config, secret = _secret_config(tmp_path)
        fake = FakeRunner(blocked=(str(secret), "example.com"))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 0, result.output
        assert "--- summary ---" not in result.stdout
        assert result.stdout.splitlines()[-1] == (
            "passed=6 failed=0 invalid=0 error=0 skipped=0"
        )

    def test_statuses_are_colored_on_a_terminal(self, tmp_path: Path) -> None:
        config, secret = _secret_config(tmp_path)
        fake = FakeRunner(blocked=(str(secret),))

        with patch(RUN, fake):
            result = runner.invoke(
                app,
                ["-c", str(config), "test"],
                env={"NO_COLOR": None},
                color=True,
            )

        assert result.exit_code == 1
        assert "\x1b[32m" in result.stdout  # PASS
        assert "\x1b[31m" in result.stdout  # FAIL

    def test_keyword_filters_probes(self, tmp_path: Path) -> None:
        config, secret = _secret_config(tmp_path)
        fake = FakeRunner(blocked=(str(secret), "example.com"))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test", "-k", "net-"])

        assert result.exit_code == 0, result.output
        assert "read-deny" not in result.stdout
        assert "net-deny" in result.stdout
        assert all("secret.txt" not in argv[-1] for argv in fake.calls[2:])

    def test_verbose_shows_the_whole_execution_flow(self, tmp_path: Path) -> None:
        config, secret = _secret_config(tmp_path)
        fake = FakeRunner(blocked=(str(secret), "example.com"))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-v", "-c", str(config), "test", "-k", "read"])

        assert result.exit_code == 0, result.output
        settings = _srt_settings_argument(fake)
        debug = [
            line.removeprefix("Debug: ")
            for line in result.stderr.splitlines()
            if line.startswith("Debug: ")
        ]
        # Setup: compile, preflight with copyable argv.
        assert any(line.startswith("Compiled profile") for line in debug)
        assert f"exec: srt -s {settings} -c true" in debug
        assert any(line.startswith("preflight ok: srt 0.0.75") for line in debug)
        # Derivation and filtering.
        assert any("scratch" in line and ".twsrt-test-" in line for line in debug)
        assert any("keyword 'read' kept 1 of 6 probes" in line for line in debug)
        # Per probe: control and sandbox argv, exit codes, verdict with duration.
        assert f"exec: sh -c 'head -c 1 -- {secret}'" in debug
        assert f"exec: srt -s {settings} -c 'head -c 1 -- {secret}'" in debug
        assert any(line.startswith("exit=0 ") for line in debug)
        assert any(
            line.startswith("exit=1 ") and "Operation not permitted" in line
            for line in debug
        )
        assert any(
            line.startswith("probe 1/1 read-deny") and "expect=deny" in line
            for line in debug
        )
        assert any(
            line.startswith("verdict PASS read-deny") and "ms" in line for line in debug
        )

    def test_without_verbose_no_commands_are_logged(self, tmp_path: Path) -> None:
        config, secret = _secret_config(tmp_path)
        fake = FakeRunner(blocked=(str(secret), "example.com"))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 0, result.output
        assert "exec:" not in result.stderr
        assert "Debug:" not in result.stderr


class TestJsonOutput:
    def test_json_document_replaces_the_table(self, tmp_path: Path) -> None:
        config, secret = _secret_config(tmp_path)
        fake = FakeRunner(blocked=("example.com",))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test", "--json"])

        assert result.exit_code == 1
        document = json.loads(result.stdout)
        assert document["srt_version"] == "0.0.75"
        # The rendering srt was given: a temporary file, gone after the run.
        # The probed settings are a temporary rendering: the report names the
        # profile it came from, not a file that is gone after the run.
        assert document["profile"] == "default"
        assert "settings" not in document
        assert not _srt_settings_argument(fake).exists()
        assert document["summary"] == {
            "total": 6,
            "passed": 4,
            "failed": 2,
            "invalid": 0,
            "error": 0,
            "skipped": 0,
        }
        failed = [r for r in document["results"] if r["status"] == "FAIL"]
        assert [r["kind"] for r in failed] == ["read-deny", "write-deny"]
        assert failed[0]["rule"] == str(secret)
        assert failed[0]["expect"] == "deny"
        assert failed[0]["control_exit"] == 0
        assert failed[0]["sandbox_exit"] == 0
        assert "not blocked" in failed[0]["reason"]
        assert isinstance(failed[0]["duration_ms"], int)
        assert "STATUS" not in result.stdout


class TestRenderedSettings:
    """`test` probes the profile's srt rendering, never a file on disk (FR-077)."""

    def test_probed_settings_are_the_profiles_rendering(self, tmp_path: Path) -> None:
        config, secret = _secret_config(tmp_path)
        shown = runner.invoke(app, ["-c", str(config), "show", "srt"])
        assert shown.exit_code == 0, shown.output
        rendering = json.loads(shown.stdout)
        fake = FakeRunner(blocked=(str(secret), "example.com"))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 0, result.output
        assert str(secret) in rendering["filesystem"]["denyRead"]
        # Preflight and every probe run with exactly that rendering.
        assert len(fake.settings_seen) == 1 + 6
        assert all(seen == rendering for seen in fake.settings_seen)
        assert "Warning:" not in result.stderr

    def test_unwritten_srt_target_does_not_stop_the_run(self, tmp_path: Path) -> None:
        # The srt target is configured but `generate -w` never ran.
        config, secret = _secret_config(
            tmp_path, targets='srt_settings = "srt-settings.json"\n'
        )
        target = tmp_path / "config" / "twsrt" / "srt-settings.json"
        fake = FakeRunner(blocked=(str(secret), "example.com"))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 0, result.output
        assert not target.exists()
        assert _srt_settings_argument(fake) != target
        # The srt target is a policy file too, so it is write-denied; unwritten,
        # its probe is skipped, not an error.
        assert any(
            line.startswith("SKIP") and str(target) in line and "not present" in line
            for line in result.stdout.splitlines()
        )
        assert "passed=6 failed=0 invalid=0 error=0 skipped=1" in result.stdout

    def test_fragment_change_is_probed_without_regenerating(
        self, tmp_path: Path
    ) -> None:
        # The written srt target predates the fragment change: stale, but
        # `test` neither reads it nor warns about it.
        config, secret = _secret_config(
            tmp_path, targets='srt_settings = "srt-settings.json"\n'
        )
        target = tmp_path / "config" / "twsrt" / "srt-settings.json"
        shown = runner.invoke(app, ["-c", str(config), "show", "srt"])
        assert shown.exit_code == 0, shown.output
        target.write_text(shown.stdout)
        added = tmp_path / "added.txt"
        added.write_text("added\n")
        (tmp_path / "srt.jsonc").write_text(
            json.dumps(
                {
                    "filesystem": {
                        "read": {"default": "allow", "deny": [str(secret), str(added)]}
                    },
                    "network": {"allow": [], "deny": []},
                }
            )
        )
        fake = FakeRunner(blocked=(str(secret), str(added), "example.com"))

        with patch(RUN, fake):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 0, result.output
        assert any(
            line.startswith("PASS") and "read-deny" in line and str(added) in line
            for line in result.stdout.splitlines()
        )
        assert "Warning:" not in result.stderr
        assert "drift" not in result.stderr
        assert target.read_text() == shown.stdout


class TestTableWidths:
    def test_rule_column_is_capped_so_one_long_path_does_not_widen_all_rows(
        self,
    ) -> None:
        from twsrt.bin.cli import _probe_widths
        from twsrt.lib.probe import Expect, Probe

        probes = [
            Probe("read-deny", "~/.ssh", "", Expect.DENY),
            Probe("read-deny", "/very/long/" + "x" * 200, "", Expect.DENY),
        ]

        kind_width, rule_width = _probe_widths(probes)

        assert kind_width == len("read-deny")
        assert rule_width == 48


class TestScratchDirectory:
    def test_scratch_dir_is_removed_after_the_run(self, tmp_path: Path) -> None:
        cwd = tmp_path / "project"
        cwd.mkdir()
        config = _make_config(
            tmp_path,
            {
                "filesystem": {
                    "read": {"default": "allow"},
                    "write": {"allow": ["."], "deny": ["**/*.pem"]},
                },
                "network": {"allow": [], "deny": []},
            },
        )
        fake = FakeRunner(blocked=(".pem", "example.com"))

        with patch(RUN, fake), patch("twsrt.bin.cli.Path.cwd", return_value=cwd):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 0, result.output
        assert "write-deny" in result.stdout
        assert "write-allow" in result.stdout
        assert [p for p in cwd.iterdir()] == []

    def test_anchored_glob_is_probed_in_its_own_root_and_cleaned_up(
        self, tmp_path: Path
    ) -> None:
        # Launched in project/, the deny glob guards another writable tree:
        # its witness must live there, and nothing may remain afterwards.
        cwd = tmp_path / "project"
        cwd.mkdir()
        other = tmp_path / "other"
        other.mkdir()
        config = _make_config(
            tmp_path,
            {
                "filesystem": {
                    "read": {"default": "allow"},
                    "write": {"allow": [".", str(other)], "deny": [f"{other}/**/.env"]},
                },
                "network": {"allow": [], "deny": []},
            },
        )
        fake = FakeRunner(blocked=(".env", "example.com"))

        with patch(RUN, fake), patch("twsrt.bin.cli.Path.cwd", return_value=cwd):
            result = runner.invoke(app, ["-c", str(config), "test"])

        assert result.exit_code == 0, result.output
        [command] = [
            c[-1] for c in fake.calls if c[0] == "srt" and c[-1].endswith(".env")
        ]
        assert command.startswith(f": >> {other}/.twsrt-test-")
        assert list(other.iterdir()) == []
        assert list(cwd.iterdir()) == []


class TestSectionOptions:
    """--denyRead, --denyWrite, ... run only the probes of that config key."""

    def _config(self, tmp_path: Path) -> Path:
        secret = tmp_path / "secret.txt"
        secret.write_text("hunter2\n")
        return _make_config(
            tmp_path,
            {
                "filesystem": {
                    "read": {"default": "allow", "deny": [str(secret)]},
                    "write": {"allow": [str(tmp_path)], "deny": ["**/*.pem"]},
                },
                "network": {"allow": ["pypi.org"], "deny": ["evil.example"]},
            },
        )

    def _sections(self, tmp_path: Path, *options: str) -> list[str]:
        fake = FakeRunner(blocked=("secret", ".pem", "example.com", "evil"))
        with patch(RUN, fake):
            result = runner.invoke(
                app, ["-c", str(self._config(tmp_path)), "test", "--json", *options]
            )
        assert result.exit_code == 0, result.output
        return sorted({r["section"] for r in json.loads(result.stdout)["results"]})

    def test_without_section_options_every_section_runs(self, tmp_path: Path) -> None:
        assert self._sections(tmp_path) == [
            "allowWrite",
            "allowedDomains",
            "deniedDomains",
            "denyRead",
            "denyWrite",
        ]

    @pytest.mark.parametrize(
        "section",
        ["denyRead", "denyWrite", "allowWrite", "allowedDomains", "deniedDomains"],
    )
    def test_one_section_option_runs_only_that_section(
        self, tmp_path: Path, section: str
    ) -> None:
        assert self._sections(tmp_path, f"--{section}") == [section]

    def test_section_options_combine(self, tmp_path: Path) -> None:
        assert self._sections(tmp_path, "--denyRead", "--deniedDomains") == [
            "deniedDomains",
            "denyRead",
        ]

    def test_allowed_domains_includes_the_allowlist_canary(
        self, tmp_path: Path
    ) -> None:
        fake = FakeRunner(blocked=("example.com",))
        with patch(RUN, fake):
            result = runner.invoke(
                app,
                [
                    "-c",
                    str(self._config(tmp_path)),
                    "test",
                    "--json",
                    "--allowedDomains",
                ],
            )

        rules = [r["rule"] for r in json.loads(result.stdout)["results"]]
        assert rules == ["pypi.org", "example.com (not allowlisted)"]
