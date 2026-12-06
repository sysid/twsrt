"""The capability matrix agrees with what each generator reports.

For every case, target and setup, the generator runs on the case's fixture
and the findings the case owns must be exactly the cell's codes and class:
a finding the cell does not name fails, and so does a named code the
generator does not report. `exact`, `n/a` and `gap` cells expect no finding.

Ownership (controls.Case): findings matching the case's `owns` patterns, plus
findings the fixture adds over the base fixture that no case's pattern claims.
Cells that depend on the host OS are checked for both by setting the
platform the generators read; a cell with no OS value is checked on both.
"""

import sys
from pathlib import Path

import pytest

from tests.lib.policies import policy
from twsrt.lib.agent import GENERATORS
from twsrt.lib.controls import CASES, SETUPS, Case, Setup, Value
from twsrt.lib.fidelity import Finding
from twsrt.lib.models import AppConfig

OS_SETUPS = {"macos": "darwin", "linux": "linux"}
ALL_OWNS = tuple(pattern for case in CASES for pattern in case.owns)


def config(target: str, setup: Setup, tmp: Path) -> AppConfig:
    app = {
        "srt": lambda: AppConfig(srt_settings_path=tmp / "srt.json"),
        "claude": lambda: AppConfig(claude_settings_path=tmp / "claude.json"),
        "codex": lambda: AppConfig(
            codex_config_path=tmp / "config.toml",
            codex_rules_path=tmp / "twsrt.rules" if setup.codex_rules else None,
        ),
        "copilot": lambda: AppConfig(
            copilot_settings_path=tmp / "settings.json"
            if setup.copilot_settings
            else None,
            copilot_output_path=tmp / "copilot-flags" if setup.copilot_output else None,
        ),
        "copilot-jetbrains": lambda: AppConfig(
            copilot_jetbrains_xml_paths=[tmp / "github-copilot.xml"]
        ),
    }[target]()
    app.credential_features = {t: frozenset(f) for t, f in setup.credential_features}
    return app


def matches(patterns: tuple[str, ...], finding: Finding) -> bool:
    for pattern in patterns:
        rule, _, code = pattern.partition(":")
        if finding.rule == rule and code in ("", finding.code):
            return True
    return False


def owned(
    case: Case, found: list[Finding], base: list[Finding]
) -> set[tuple[str, str]]:
    added = set(found) - set(base)
    return {
        (f.code, f.fidelity.value)
        for f in found
        if matches(case.owns, f) or (f in added and not matches(ALL_OWNS, f))
    }


def checks() -> list:
    """(case, target, setup, platform, value) for every value, both OSes where unsplit."""
    params = []
    for case in CASES:
        for cell in case.cells:
            split = any(v.setup in OS_SETUPS for v in cell.values)
            for value in cell.values:
                if value.setup in OS_SETUPS:
                    platforms = [OS_SETUPS[value.setup]]
                elif value.setup == "default" and not split:
                    platforms = ["darwin", "linux"]
                else:
                    platforms = ["linux"]
                for platform in platforms:
                    params.append(
                        pytest.param(
                            case,
                            cell.target,
                            value,
                            platform,
                            id=f"{case.id}-{cell.target}-{value.setup}-{platform}",
                        )
                    )
    return params


@pytest.mark.parametrize(("case", "target", "value", "platform"), checks())
def test_the_generator_reports_what_the_cell_states(
    case: Case,
    target: str,
    value: Value,
    platform: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sys, "platform", platform)
    setup = SETUPS[value.setup if value.setup not in OS_SETUPS else "default"]
    app = config(target, setup, tmp_path)
    generator = GENERATORS[target]
    found = generator.findings(policy(case.fixture), app)
    base = generator.findings(policy(), app)

    actual = owned(case, found, base)
    expected = {(code, value.cls) for code in value.codes}

    assert (sorted(actual - expected), sorted(expected - actual)) == ([], []), (
        f"{case.id} on {target} ({value.setup}, {platform}): "
        f"(unexpected, missing) findings; cell says {value.cls} {value.codes}"
    )


@pytest.mark.parametrize("platform", ["darwin", "linux"])
@pytest.mark.parametrize("setup_name", sorted(set(SETUPS) - set(OS_SETUPS)))
@pytest.mark.parametrize("target", sorted(GENERATORS))
def test_every_finding_of_the_base_policy_belongs_to_a_case(
    target: str,
    setup_name: str,
    platform: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A finding no case owns would never be compared with any cell."""
    monkeypatch.setattr(sys, "platform", platform)
    app = config(target, SETUPS[setup_name], tmp_path)
    orphans = [
        (f.code, f.rule)
        for f in GENERATORS[target].findings(policy(), app)
        if not matches(ALL_OWNS, f)
    ]
    assert orphans == []
