"""Golden outputs: the files twsrt produces for fixed configurations.

The expected files were captured from twsrt 4.0.1 (design A2, plan S01) and
are the oracle for the vendor-neutral core refactor: every slice that moves a
generator onto the new policy model must leave them unchanged.

JSON, TOML and XML compare as parsed documents: object key order and XML
attribute order are ignored, list and element order are kept. 4.x key order
followed fragment order, which the policy model deliberately does not carry.
Text files (Copilot flags, Codex rules) compare byte for byte. Command stdout
is not compared: it repeats the files (decided by user, 2026-11-29).

Each case runs in a copy of tests/golden/cases/<case>/ with HOME and the
working directory inside that copy, so no host path leaks into an output.
The copy's resolved path is replaced by <ROOT> on capture and on compare;
resolving it first makes a path and its real path one spelling on macOS
(/var -> /private/var) and Linux alike.

Capture (only on purpose, then review the diff):
    TWSRT_GOLDEN_UPDATE=1 uv run pytest tests/golden
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import tomllib
from enum import Enum
from xml.etree.ElementTree import canonicalize
from pathlib import Path

import pytest
from typer.testing import CliRunner

from twsrt.bin.cli import _compile, _srt_rules, app
from twsrt.lib.probe import derive_probes, scratch_root
from twsrt.lib.srt import SrtGenerator

CASES_DIR = Path(__file__).parent / "cases"
EXPECTED = "expected"
# Directories a run writes into; everything else in a case is input.
OUTPUT_DIRS = ("out", "targets", ".twsrt")
UPDATE = os.environ.get("TWSRT_GOLDEN_UPDATE") == "1"

# Commands per case: (output name, argv after `-c config.toml`).
# Previews run before writes, so they see the case's initial targets.
COMMANDS: dict[str, list[tuple[str, list[str]]]] = {
    "example": [
        ("generate-preview", ["generate"]),
        ("show-policy", ["show"]),
        ("show-srt", ["show", "srt"]),
        ("show-srt-work", ["show", "srt", "-p", "work"]),
        ("generate-write", ["generate", "-w"]),
    ],
    "minimal": [
        ("generate-preview", ["generate"]),
        ("generate-write", ["generate", "-w"]),
    ],
    "credentials": [
        ("generate-preview", ["generate"]),
        ("generate-write", ["generate", "-w"]),
    ],
    "copilot-lossy": [
        ("generate-preview", ["generate"]),
        ("generate-write", ["generate", "-w"]),
    ],
    "project": [
        ("generate-project", ["generate", "claude", "-w", "-p", "slim", "--project"]),
    ],
}
# Profiles whose probe list is captured.
PROBE_PROFILES: dict[str, list[str]] = {
    "example": ["default", "work"],
    "minimal": ["default"],
    "credentials": ["default"],
    "copilot-lossy": ["default"],
    "project": ["slim"],
}

runner = CliRunner()


def _normalize(text: str, root: Path) -> str:
    # Write probes name their artifact after the pid (probe.py), which
    # differs per run.
    pid_suffix = f"-probe-{os.getpid()}"
    return text.replace(str(root), "<ROOT>").replace(pid_suffix, "-probe-<PID>")


def _probe_record(probe: object, root: Path) -> dict:
    record = {}
    for field in dataclasses.fields(probe):  # type: ignore[arg-type]
        value = getattr(probe, field.name)
        if isinstance(value, Enum):
            value = value.name
        elif isinstance(value, Path):
            value = str(value)
        record[field.name] = value
    return json.loads(_normalize(json.dumps(record), root))


def _probes(config_file: Path, profile: str, root: Path, home: Path) -> list[dict]:
    config, compiled = _compile(config_file, profile)
    rendering = SrtGenerator().render(compiled.policy, config).document
    srt = _srt_rules(rendering)
    probes = derive_probes(srt, root, home, scratch_root(srt, root, home))
    return [_probe_record(probe, root) for probe in probes]


def _run_case(case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    """Run every command of a case; return {relative path: normalized text}."""
    root = (tmp_path / case).resolve()
    shutil.copytree(CASES_DIR / case, root, ignore=shutil.ignore_patterns(EXPECTED))
    home = root / "home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.chdir(root)
    config_file = root / "config.toml"

    produced: dict[str, str] = {}
    for name, argv in COMMANDS[case]:
        result = runner.invoke(app, ["-c", str(config_file), *argv])
        assert result.exit_code == 0, f"{case} {name}: {result.output}"

    for directory in OUTPUT_DIRS:
        for path in sorted((root / directory).rglob("*")):
            if path.is_file():
                relative = path.relative_to(root).as_posix()
                # The policy denies writing any .twsrt below the repository
                # (ADR 0004), so the expected copy uses a neutral name.
                relative = relative.replace(".twsrt/", "dot-twsrt/")
                # Stored as is, the generated `*` .gitignore would hide its
                # sibling goldens from git.
                relative = relative.replace("/.gitignore", "/dot-gitignore")
                produced[f"files/{relative}"] = _normalize(path.read_text(), root)

    for profile in PROBE_PROFILES[case]:
        records = _probes(config_file, profile, root, home)
        produced[f"probes/{profile}.json"] = json.dumps(records, indent=2) + "\n"
    return produced


def _parsed(relative: str, text: str) -> object:
    """The comparable form of a golden file: parsed where the format allows."""
    suffix = Path(relative).suffix
    if suffix == ".json":
        return json.loads(text)
    if suffix == ".toml":
        return tomllib.loads(text)
    if suffix == ".xml":
        # The <ROOT> token is not well-formed inside an attribute value.
        return canonicalize(text.replace("<ROOT>", "@ROOT@"), strip_text=True)
    return text


def _expected(case: str) -> dict[str, str]:
    base = CASES_DIR / case / EXPECTED
    return {
        path.relative_to(base).as_posix(): path.read_text()
        for path in sorted(base.rglob("*"))
        if path.is_file()
    }


def _write_expected(case: str, produced: dict[str, str]) -> None:
    base = CASES_DIR / case / EXPECTED
    if base.exists():
        shutil.rmtree(base)
    for relative, text in produced.items():
        target = base / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)


@pytest.mark.parametrize("case", sorted(COMMANDS))
def test_outputs_match_the_golden_baseline(
    case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    produced = _run_case(case, tmp_path, monkeypatch)
    if UPDATE:
        _write_expected(case, produced)
        pytest.skip(f"golden outputs for {case!r} rewritten; review the diff")

    expected = _expected(case)
    assert sorted(produced) == sorted(expected), "set of produced files differs"
    for relative, text in expected.items():
        assert _parsed(relative, produced[relative]) == _parsed(relative, text), (
            f"{case}: {relative} differs"
        )
