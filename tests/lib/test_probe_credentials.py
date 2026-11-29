"""Credential probes: derived from the srt rendering, never exposing a value.

FR-160 (deny probe: set in control, unset in the sandbox; SKIP when unset),
FR-161 (no value in output, verdicts, logs or errors), FR-162 (mask probe:
the sandbox value starts with fake_value_).
"""

import json
import logging
import subprocess
from pathlib import Path

import pytest

from twsrt.lib.probe import Expect, Status, derive_probes, run_probe

SENTINEL = "s3ntinel-real-secret-value"


def rendering(*entries: dict) -> dict:
    return {
        "filesystem": {"denyRead": [], "denyWrite": [], "allowWrite": []},
        "network": {"allowedDomains": [], "deniedDomains": []},
        "credentials": {"envVars": list(entries)},
    }


def credential_probes(srt: dict, environ: dict[str, str], tmp_path: Path) -> list:
    probes = derive_probes(srt, tmp_path, tmp_path, tmp_path, environ=environ)
    return [p for p in probes if p.section == "credentials"]


def test_a_denied_variable_yields_a_deny_probe(tmp_path: Path) -> None:
    srt = rendering({"name": "API_KEY", "mode": "deny"})

    [probe] = credential_probes(srt, {"API_KEY": SENTINEL}, tmp_path)

    assert (probe.kind, probe.rule, probe.expect) == (
        "env-deny",
        "API_KEY",
        Expect.DENY,
    )
    assert probe.control is True
    assert SENTINEL not in probe.command


def test_a_masked_variable_yields_a_prefix_probe(tmp_path: Path) -> None:
    srt = rendering({"name": "TOKEN", "mode": "mask", "injectHosts": ["j.example"]})

    [probe] = credential_probes(srt, {"TOKEN": SENTINEL}, tmp_path)

    assert (probe.kind, probe.expect) == ("env-mask", Expect.ALLOW)
    assert "fake_value_" in probe.command
    assert SENTINEL not in probe.command


def test_an_unset_variable_is_skipped_with_a_reason(tmp_path: Path) -> None:
    srt = rendering({"name": "API_KEY", "mode": "deny"})

    [probe] = credential_probes(srt, {}, tmp_path)

    assert probe.skip_reason == "API_KEY is unset in twsrt's environment"


def test_no_credentials_no_probe(tmp_path: Path) -> None:
    srt = rendering()
    del srt["credentials"]

    assert credential_probes(srt, {"API_KEY": SENTINEL}, tmp_path) == []


def _fake_srt(sandbox_env: dict[str, str]):
    """Run the control for real; run the "sandbox" with *sandbox_env*."""

    def run(argv, **kwargs):
        if argv[0] == "srt":
            command = argv[-1]
            return subprocess.run(["sh", "-c", command], env=sandbox_env, **kwargs)
        return subprocess.run(argv, **kwargs)

    return run


@pytest.mark.parametrize(
    ("sandbox_env", "status"),
    [({}, Status.PASS), ({"API_KEY": SENTINEL}, Status.FAIL)],
    ids=["removed", "still-visible"],
)
def test_deny_probe_verdicts(
    sandbox_env: dict, status: Status, tmp_path: Path, monkeypatch, caplog
) -> None:
    monkeypatch.setenv("API_KEY", SENTINEL)
    caplog.set_level(logging.DEBUG)
    srt = rendering({"name": "API_KEY", "mode": "deny"})
    [probe] = credential_probes(srt, {"API_KEY": SENTINEL}, tmp_path)

    result = run_probe(probe, tmp_path / "srt.json", 10, run=_fake_srt(sandbox_env))

    assert result.status is status
    report = json.dumps(result.__dict__, default=str)
    assert SENTINEL not in report
    assert SENTINEL not in caplog.text


@pytest.mark.parametrize(
    ("sandbox_env", "status"),
    [
        ({"TOKEN": "fake_value_abc"}, Status.PASS),
        ({"TOKEN": SENTINEL}, Status.FAIL),
    ],
    ids=["masked", "real-value"],
)
def test_mask_probe_verdicts(
    sandbox_env: dict, status: Status, tmp_path: Path, caplog
) -> None:
    caplog.set_level(logging.DEBUG)
    srt = rendering({"name": "TOKEN", "mode": "mask", "injectHosts": ["j.example"]})
    [probe] = credential_probes(srt, {"TOKEN": SENTINEL}, tmp_path)

    result = run_probe(probe, tmp_path / "srt.json", 10, run=_fake_srt(sandbox_env))

    assert result.status is status
    report = json.dumps(result.__dict__, default=str)
    assert SENTINEL not in report
    assert SENTINEL not in caplog.text
