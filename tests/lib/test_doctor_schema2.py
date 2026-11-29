"""doctor on schema 2: stale acceptance, translation findings, fragment schema.

FR-014 (an accept entry no finding of any profile matches is reported),
FR-017 (doctor reports translation findings), FR-018 (fragment validation
replaces unknown-srt-key).
"""

from pathlib import Path

import pytest

from twsrt.lib.config import load_config
from twsrt.lib.doctor import Finding, diagnose


@pytest.fixture(autouse=True)
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "isolated-home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    return home


def configure(tmp_path: Path, fragments: dict[str, str], extra: str = "") -> Path:
    (tmp_path / "policy").mkdir()
    registry = []
    for name, body in fragments.items():
        (tmp_path / f"policy/{name}.jsonc").write_text(body)
        registry.append(f'[fragments.{name}]\npath = "policy/{name}.jsonc"\n')
    selected = ", ".join(f'"{name}"' for name in fragments)
    config = tmp_path / "config.toml"
    config.write_text(
        'schema_version = 2\ndefault_profile = "default"\n\n'
        + "\n".join(registry)
        + f"\n[profiles.default]\nfragments = [{selected}]\n\n{extra}"
    )
    return config


def run(config: Path) -> list[Finding]:
    return diagnose(load_config(config), config.parent)


BASE = '{"filesystem": {"read": {"default": "allow"}, "write": {"allow": ["."]}}}'
COPILOT = '[targets]\ncopilot_settings = "copilot.json"\ncopilot_output = "flags.txt"\n'


def test_an_accept_entry_matching_no_finding_is_stale(tmp_path: Path) -> None:
    accept = '[fidelity.accept]\ncopilot = ["host-port-widened:x.example:8443"]\n\n'
    findings = run(configure(tmp_path, {"base": BASE}, accept + COPILOT))

    stale = [f for f in findings if f.code == "stale-accept"]
    assert len(stale) == 1
    assert stale[0].severity == "warning"
    assert "host-port-widened:x.example:8443" in stale[0].message


def test_a_used_accept_entry_is_not_stale(tmp_path: Path) -> None:
    network = '{"network": {"allow": ["x.example:8443"]}}'
    accept = '[fidelity.accept]\ncopilot = ["host-port-widened:x.example:8443"]\n\n'
    findings = run(
        configure(tmp_path, {"base": BASE, "net": network}, accept + COPILOT)
    )

    assert "stale-accept" not in [f.code for f in findings]


def test_an_unaccepted_lossy_unsafe_translation_is_an_error(tmp_path: Path) -> None:
    network = '{"network": {"allow": ["x.example:8443"]}}'
    findings = run(configure(tmp_path, {"base": BASE, "net": network}, COPILOT))

    widened = [f for f in findings if f.code == "host-port-widened"]
    assert [(f.severity, f.location) for f in widened] == [
        ("error", "profile 'default': copilot")
    ]
    assert "x.example:8443" in widened[0].message


def test_other_translation_findings_are_info(tmp_path: Path) -> None:
    findings = run(configure(tmp_path, {"base": BASE}, COPILOT))

    posture = [f for f in findings if f.code == "posture-software-checks"]
    assert posture and all(f.severity == "info" for f in posture)


def test_an_invalid_fragment_is_an_error_even_when_unused(tmp_path: Path) -> None:
    config = configure(tmp_path, {"base": BASE})
    (tmp_path / "policy/draft.jsonc").write_text('{"filesystem": {"denyRead": []}}')
    config.write_text(
        config.read_text() + '\n[fragments.draft]\npath = "policy/draft.jsonc"\n'
    )

    findings = run(config)

    invalid = [f for f in findings if f.code == "fragment-invalid"]
    assert [f.severity for f in invalid] == ["error"]
    assert "/filesystem/denyRead" in invalid[0].message
    assert "unknown-srt-key" not in [f.code for f in findings]


def test_a_mixin_without_read_default_is_incomplete_not_broken(tmp_path: Path) -> None:
    """A profile meant only for `extends` may lack read.default (FR-024 is per
    composed profile); -p MIXIN fails, which is a warning, as in 4.x."""
    config = configure(tmp_path, {"base": BASE})
    (tmp_path / "policy/extra.jsonc").write_text(
        '{"network": {"allow": ["x.example"]}}'
    )
    config.write_text(
        config.read_text()
        + '\n[fragments.extra]\npath = "policy/extra.jsonc"\n'
        + '\n[profiles.mixin]\nfragments = ["extra"]\n'
        + '\n[profiles.full]\nextends = ["default", "mixin"]\n'
    )

    findings = run(config)

    assert [
        (f.severity, f.code, f.location) for f in findings if f.severity != "info"
    ] == [("warning", "profile-incomplete", "profile 'mixin'")]
