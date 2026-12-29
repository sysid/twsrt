"""Copilot CLI and JetBrains on the policy model, plus the cross-target FR-105.

FR-040/FR-041 (Copilot and JetBrains cells), FR-103/FR-104/FR-106,
FR-130–FR-134 (Copilot CLI credentials), FR-140 (JetBrains credentials),
FR-105 (no masked value reaches any target through a fallback).
"""

import itertools
import json
from pathlib import Path

import pytest

from tests.lib.policies import policy
from twsrt.lib.claude import ClaudeGenerator
from twsrt.lib.codex import CodexGenerator
from twsrt.lib.copilot import CopilotGenerator
from twsrt.lib.copilot_jetbrains import CopilotJetbrainsGenerator
from twsrt.lib.fidelity import Fidelity
from twsrt.lib.models import AppConfig
from twsrt.lib.srt import translate as translate_srt


def settings_config(tmp_path: Path, **features: frozenset[str]) -> AppConfig:
    return AppConfig(
        copilot_settings_path=tmp_path / "settings.json",
        copilot_output_path=tmp_path / "flags.txt",
        credential_features=dict(features),
    )


def codes(findings) -> set[tuple[str, str, str]]:
    return {(f.code, f.fidelity.value, f.rule) for f in findings}


def user_policy(generator: CopilotGenerator, pol, config: AppConfig) -> dict:
    return generator.generate_settings(pol, config)["sandbox"]["userPolicy"]


class TestCopilotTable:
    def test_read_default_allow_reads_only_default_grants(self, tmp_path: Path) -> None:
        found = CopilotGenerator().findings(policy(), settings_config(tmp_path))
        assert (
            "read-default-grants-only",
            "lossy-safe",
            "filesystem.read.default",
        ) in codes(found)

    def test_read_default_deny_is_exact(self, tmp_path: Path) -> None:
        pol = policy({"filesystem": {"read": {"default": "deny"}}})
        found = CopilotGenerator().findings(pol, settings_config(tmp_path))
        assert not any(code.startswith("read-default") for code, _, _ in codes(found))

    def test_read_grant_is_read_only_and_a_carve_out_is_dropped(
        self, tmp_path: Path
    ) -> None:
        home = Path("~").expanduser()
        pol = policy(
            {
                "filesystem": {
                    "read": {"deny": ["~/s"], "allow": ["~/s/public", "~/docs"]}
                }
            }
        )
        config = settings_config(tmp_path)
        generator = CopilotGenerator()
        filesystem = user_policy(generator, pol, config)["filesystem"]
        assert str(home / "docs") in filesystem["readonlyPaths"]
        assert str(home / "s/public") not in filesystem["readonlyPaths"]
        assert ("read-carve-out-dropped", "lossy-safe", "~/s/public") in codes(
            generator.findings(pol, config)
        )

    def test_root_wide_deny_glob_is_dropped_unsafely(self, tmp_path: Path) -> None:
        """FR-045."""
        pol = policy({"filesystem": {"read": {"deny": ["/**/secret.pem"]}}})
        found = CopilotGenerator().findings(pol, settings_config(tmp_path))
        assert ("path-glob-dropped", "lossy-unsafe", "/**/secret.pem") in codes(found)

    def test_relative_deny_glob_is_denied_per_launch(self, tmp_path: Path) -> None:
        """FR-043."""
        pol = policy({"filesystem": {"read": {"deny": ["**/secret.pem"]}}})
        config = settings_config(tmp_path)
        generator = CopilotGenerator()
        filesystem = user_policy(generator, pol, config)["filesystem"]
        assert "**/secret.pem" in filesystem["deniedPaths"]
        assert ("path-glob-per-launch", "approx", "**/secret.pem") in codes(
            generator.findings(pol, config)
        )

    def test_relative_deny_is_anchored_at_the_session_cwd(self, tmp_path: Path) -> None:
        """FR-044."""
        pol = policy({"filesystem": {"read": {"deny": ["secret"]}}})
        config = settings_config(tmp_path)
        generator = CopilotGenerator()
        filesystem = user_policy(generator, pol, config)["filesystem"]
        assert "secret" in filesystem["deniedPaths"]
        assert not any(
            rule == "secret" for _, _, rule in codes(generator.findings(pol, config))
        )

    def test_relative_write_grant_is_emitted(self, tmp_path: Path) -> None:
        """FR-044."""
        pol = policy({"filesystem": {"write": {"allow": ["build"]}}})
        config = settings_config(tmp_path)
        generator = CopilotGenerator()
        filesystem = user_policy(generator, pol, config)["filesystem"]
        assert filesystem["readwritePaths"] == ["build"]
        assert not any(
            rule == "build" for _, _, rule in codes(generator.findings(pol, config))
        )

    def test_mode_off_switches_outbound_off(self, tmp_path: Path) -> None:
        pol = policy({"network": {"mode": "off"}})
        network = user_policy(CopilotGenerator(), pol, settings_config(tmp_path))[
            "network"
        ]
        assert network["allowOutbound"] is False
        assert network["allowedHosts"] == []

    def test_hosts(self, tmp_path: Path) -> None:
        pol = policy(
            {
                "network": {
                    "allow": ["**.x.com", "r.example:8443", "10.0.0.0/8"],
                    "deny": ["evil.example", "e.example:22", "192.168.0.0/16"],
                }
            }
        )
        config = settings_config(tmp_path)
        generator = CopilotGenerator()
        network = user_policy(generator, pol, config)["network"]
        assert network["allowedHosts"] == [
            "*.x.com",
            "10.0.0.0/8",
            "r.example",
            "x.com",
        ]
        assert network["blockedHosts"] == [
            "192.168.0.0/16",
            "e.example",
            "evil.example",
        ]
        found = codes(generator.findings(pol, config))
        assert ("host-apex-split", "approx", "**.x.com") in found
        assert ("host-port-widened", "lossy-unsafe", "r.example:8443") in found
        assert ("host-port-all-ports", "lossy-safe", "e.example:22") in found
        assert ("host-deny-subdomains", "lossy-safe", "evil.example") in found
        assert not any(code.startswith("cidr-") for code, _, _ in found)

    def test_ipv6_port_rule_is_emitted_as_the_bare_literal(
        self, tmp_path: Path
    ) -> None:
        pol = policy({"network": {"deny": ["[::1]:8080"]}})
        config = settings_config(tmp_path)
        generator = CopilotGenerator()
        network = user_policy(generator, pol, config)["network"]
        assert network["blockedHosts"] == ["[::1]"]
        found = generator.findings(pol, config)
        [port] = [f for f in found if f.code == "host-port-all-ports"]
        assert port.message.endswith("as [::1]")

    def test_local_binding_widens_and_sockets_are_skipped(self, tmp_path: Path) -> None:
        pol = policy({"network": {"localBinding": True, "unixSockets": ["~/a.sock"]}})
        found = codes(CopilotGenerator().findings(pol, settings_config(tmp_path)))
        assert (
            "local-binding-widened",
            "lossy-unsafe",
            "network.localBinding",
        ) in found
        assert ("unix-socket-skipped", "lossy-safe", "~/a.sock") in found

    def test_commands(self, tmp_path: Path) -> None:
        pol = policy(
            {"commands": {"deny": ["sudo"], "ask": ["git push"], "allow": ["ls"]}}
        )
        found = codes(CopilotGenerator().findings(pol, settings_config(tmp_path)))
        assert ("command-ask-as-deny", "lossy-safe", "git push") in found
        assert ("command-allow-skipped", "lossy-safe", "ls") in found
        assert not any(rule == "sudo" for _, _, rule in found)

    def test_commands_without_flags_file_are_not_enforced(self, tmp_path: Path) -> None:
        config = AppConfig(copilot_settings_path=tmp_path / "settings.json")
        pol = policy({"commands": {"deny": ["sudo"]}})
        assert ("command-rules-missing", "lossy-unsafe", "sudo") in codes(
            CopilotGenerator().findings(pol, config)
        )

    def test_posture(self, tmp_path: Path) -> None:
        found = codes(CopilotGenerator().findings(policy(), settings_config(tmp_path)))
        assert ("posture-software-checks", "unsupported", "posture") in found
        assert ("posture-fail-open", "unsupported", "posture") in found

    def test_fail_open_names_the_managed_key_copilot_has(self, tmp_path: Path) -> None:
        (message,) = [
            f.message
            for f in CopilotGenerator().findings(policy(), settings_config(tmp_path))
            if f.code == "posture-fail-open"
        ]
        assert "failIfUnavailable" in message


class TestJetbrainsTable:
    def test_command_rules_are_missing(self, tmp_path: Path) -> None:
        config = AppConfig(copilot_jetbrains_xml_paths=[tmp_path / "c.xml"])
        pol = policy({"commands": {"deny": ["sudo"], "ask": ["git push"]}})
        found = codes(CopilotJetbrainsGenerator().findings(pol, config))
        assert ("command-rules-missing", "lossy-unsafe", "sudo") in found
        assert ("command-rules-missing", "lossy-unsafe", "git push") in found

    def test_relative_deny_is_dropped_unsafely(self, tmp_path: Path) -> None:
        """FR-006: unverified in JetBrains, so FR-043/FR-044 stay CLI-only."""
        config = AppConfig(copilot_jetbrains_xml_paths=[tmp_path / "c.xml"])
        pol = policy({"filesystem": {"read": {"deny": ["secret", "**/secret.pem"]}}})
        found = codes(CopilotJetbrainsGenerator().findings(pol, config))
        assert ("path-relative-dropped", "lossy-unsafe", "secret") in found
        assert ("path-glob-dropped", "lossy-unsafe", "**/secret.pem") in found

    def test_each_variable_is_visible(self, tmp_path: Path) -> None:
        """FR-140: JetBrains can neither remove nor mask a variable."""
        config = AppConfig(copilot_jetbrains_xml_paths=[tmp_path / "c.xml"])
        pol = policy({"credentials": {"envVars": {"A": {"mode": "deny"}}}})
        generator = CopilotJetbrainsGenerator()
        assert ("credential-visible", "lossy-unsafe", "A") in codes(
            generator.findings(pol, config)
        )
        everything = [f.message for f in generator.findings(policy(), config)]
        everything += generator.compatibility_warnings(policy(), config)
        assert not any("environment-variable masking" in m for m in everything)


CREDENTIALS = {
    "network": {"allow": ["j.example", "pypi.org"]},
    "credentials": {
        "envVars": {
            "B_KEY": {"mode": "deny"},
            "A_KEY": {"mode": "deny"},
            "J_TOKEN": {"mode": "mask", "injectHosts": ["j.example"]},
        }
    },
}


class TestCopilotCredentials:
    def test_denied_variables_are_one_sorted_flag(self, tmp_path: Path) -> None:
        flags = CopilotGenerator().generate_flags(
            policy(CREDENTIALS), settings_config(tmp_path)
        )
        assert flags.splitlines()[-1] == "--secret-env-vars=A_KEY,B_KEY,J_TOKEN \\"
        assert flags.count("--secret-env-vars") == 1

    def test_no_variable_no_flag(self, tmp_path: Path) -> None:
        flags = CopilotGenerator().generate_flags(policy(), settings_config(tmp_path))
        assert "--secret-env-vars" not in flags

    def test_mask_without_mask_feature_is_denied(self, tmp_path: Path) -> None:
        config = settings_config(tmp_path)
        found = codes(CopilotGenerator().findings(policy(CREDENTIALS), config))
        assert ("credential-mask-as-deny", "lossy-safe", "J_TOKEN") in found

    def test_masked_variables_go_to_settings_not_the_flag(self, tmp_path: Path) -> None:
        config = settings_config(tmp_path, copilot=frozenset({"deny", "mask"}))
        generator = CopilotGenerator()
        pol = policy(CREDENTIALS)
        settings = generator.generate_settings(pol, config)
        assert settings["sandbox"]["credentials"] == {
            "envVars": {"J_TOKEN": {"injectHosts": ["j.example"]}}
        }
        flags = generator.generate_flags(pol, config)
        assert "--secret-env-vars=A_KEY,B_KEY \\" in flags
        assert ("credential-injection-unproven", "approx", "mask") in codes(
            generator.findings(pol, config)
        )

    def test_no_masked_variable_no_credentials_key(self, tmp_path: Path) -> None:
        settings = CopilotGenerator().generate_settings(
            policy(), settings_config(tmp_path)
        )
        assert "credentials" not in settings["sandbox"]

    def test_denied_variables_without_flags_file_stay_visible(
        self, tmp_path: Path
    ) -> None:
        config = AppConfig(copilot_settings_path=tmp_path / "settings.json")
        found = codes(CopilotGenerator().findings(policy(CREDENTIALS), config))
        assert ("credential-visible", "lossy-unsafe", "A_KEY") in found

    def test_without_any_feature_variables_stay_visible(self, tmp_path: Path) -> None:
        config = settings_config(tmp_path, copilot=frozenset())
        generator = CopilotGenerator()
        pol = policy(CREDENTIALS)
        assert "--secret-env-vars" not in generator.generate_flags(pol, config)
        assert ("credential-visible", "lossy-unsafe", "J_TOKEN") in codes(
            generator.findings(pol, config)
        )

    def test_diff_reports_a_missing_flag(self, tmp_path: Path) -> None:
        config = settings_config(tmp_path)
        generator = CopilotGenerator()
        config.copilot_output_path.write_text(
            generator.generate_flags(policy(), config) + "\n"
        )
        config.copilot_settings_path.write_text(
            json.dumps(generator.generate_settings(policy(), config))
        )
        pol = policy({"credentials": {"envVars": {"A_KEY": {"mode": "deny"}}}})

        result = generator.diff(pol, config.copilot_output_path, config)

        assert "--secret-env-vars=A_KEY" in result.missing

    def test_dropped_hand_set_masking_is_warned(self, tmp_path: Path) -> None:
        config = settings_config(tmp_path)
        config.copilot_settings_path.write_text(
            json.dumps(
                {
                    "sandbox": {
                        "credentials": {"envVars": {"OLD": {"injectHosts": ["x"]}}}
                    }
                }
            )
        )
        warnings = CopilotGenerator().compatibility_warnings(policy(), config)
        assert any("OLD" in w and "credentials" in w for w in warnings)


# FR-105: a masked secret never reaches a target as its real value through a
# fallback. Every target either masks it, denies it, or reports it visible.
FEATURE_SETS = [
    frozenset(c)
    for n in range(4)
    for c in itertools.combinations(("deny", "mask", "tls-terminate"), n)
]
MASKED_ONLY = {
    "network": {"allow": ["j.example"]},
    "credentials": {
        "envVars": {"J_TOKEN": {"mode": "mask", "injectHosts": ["j.example"]}}
    },
}


def _handled(entries: set[str], findings) -> bool:
    visible = {
        f.rule
        for f in findings
        if f.code == "credential-visible" and f.fidelity is Fidelity.LOSSY_UNSAFE
    }
    return "J_TOKEN" in entries or "J_TOKEN" in visible


@pytest.mark.parametrize("features", FEATURE_SETS, ids=sorted)
def test_no_masked_secret_reaches_any_target_silently(
    features: frozenset[str], tmp_path: Path
) -> None:
    pol = policy(MASKED_ONLY)
    # FR-107: the loader refuses srt mask without tls-terminate; srt never
    # sees that feature set.
    if "mask" not in features or "tls-terminate" in features:
        srt = translate_srt(pol, features)
        srt_entries = {
            e["name"] for e in srt.document.get("credentials", {}).get("envVars", [])
        }
        assert _handled(srt_entries, srt.findings)

    config = AppConfig(
        copilot_settings_path=tmp_path / "settings.json",
        copilot_output_path=tmp_path / "flags.txt",
        copilot_jetbrains_xml_paths=[tmp_path / "c.xml"],
        credential_features={
            "claude": features,
            "codex": features & {"deny"},
            "copilot": features - {"tls-terminate"},
            "copilot-jetbrains": frozenset(),
        },
    )

    claude = ClaudeGenerator()
    claude_doc = json.loads(claude.generate(pol, config))
    claude_entries = {
        e["name"]
        for e in claude_doc["sandbox"].get("credentials", {}).get("envVars", [])
    }
    assert _handled(claude_entries, claude.findings(pol, config))

    codex = CodexGenerator()
    codex_doc = codex.generate_config(pol, config)
    codex_entries = {"J_TOKEN"} if '"J_TOKEN" = "exclude"' in codex_doc else set()
    codex_entries |= {"J_TOKEN"} if "J_TOKEN = " in codex_doc else set()
    assert _handled(codex_entries, codex.findings(pol, config))

    copilot = CopilotGenerator()
    flags = copilot.generate_flags(pol, config)
    settings = copilot.generate_settings(pol, config)
    copilot_entries = set(settings["sandbox"].get("credentials", {}).get("envVars", {}))
    if "J_TOKEN" in flags:
        copilot_entries.add("J_TOKEN")
    assert _handled(copilot_entries, copilot.findings(pol, config))

    jetbrains = CopilotJetbrainsGenerator()
    assert _handled(set(), jetbrains.findings(pol, config))


class TestNestedRepositoriesPosture:
    """Only a granted repository's own .git/config and
    .git/hooks are write-denied (ADR 0013). Repositories below a grant, a
    repository without .git/hooks and core.hooksPath stay open in every
    target. Below the launch directory it depends on the agent: Copilot
    protects the session's repository only, Codex only the .git directly under
    each writable root (verified with codex 0.172.0), and srt, also Claude
    Code's engine, every repository below it (verified for srt 0.0.83 on
    macOS)."""

    GRANT = {"filesystem": {"write": {"allow": ["~/work"]}}}
    POSTURE = ("posture-nested-git-hooks", "unsupported", "posture")

    def test_reported_for_claude_and_both_copilot_targets(self, tmp_path: Path) -> None:
        pol = policy(self.GRANT)
        jetbrains = AppConfig(copilot_jetbrains_xml_paths=[tmp_path / "c.xml"])
        assert self.POSTURE in codes(ClaudeGenerator().findings(pol, AppConfig()))
        assert self.POSTURE in codes(
            CopilotGenerator().findings(pol, settings_config(tmp_path))
        )
        assert self.POSTURE in codes(
            CopilotJetbrainsGenerator().findings(pol, jetbrains)
        )

    def test_reported_for_codex_which_protects_only_the_top_level_git(
        self, tmp_path: Path
    ) -> None:
        # a repository below a writable root, or the session's repository inside
        # another writable root such as $TMPDIR, keeps its hooks writable under
        # Codex too
        config = AppConfig(codex_config_path=tmp_path / "config.toml")
        findings = CodexGenerator().findings(policy(self.GRANT), config)
        assert self.POSTURE in codes(findings)
        message = next(f.message for f in findings if f.code == self.POSTURE[0])
        assert "writable root" in message

    def test_reported_without_a_write_grant_where_the_launch_directory_is_writable(
        self, tmp_path: Path
    ) -> None:
        # Claude Code and Codex always write the launch directory, and a
        # workspace such as ~/dev holds repositories below it
        codex = AppConfig(codex_config_path=tmp_path / "config.toml")
        assert self.POSTURE in codes(ClaudeGenerator().findings(policy(), AppConfig()))
        assert self.POSTURE in codes(CodexGenerator().findings(policy(), codex))

    def test_not_reported_for_copilot_without_a_write_grant(
        self, tmp_path: Path
    ) -> None:
        # Copilot writes the launch directory only with the "." grant
        jetbrains = AppConfig(copilot_jetbrains_xml_paths=[tmp_path / "c.xml"])
        assert self.POSTURE not in codes(
            CopilotGenerator().findings(policy(), settings_config(tmp_path))
        )
        assert self.POSTURE not in codes(
            CopilotJetbrainsGenerator().findings(policy(), jetbrains)
        )

    def test_reported_for_srt_with_a_write_grant(self) -> None:
        # srt writes only what is granted; a repository below ~/work keeps
        # its hooks writable, since srt protects repositories below the
        # launch directory, not below a grant
        assert self.POSTURE in codes(
            translate_srt(policy(self.GRANT), frozenset({"deny"})).findings
        )

    def test_not_reported_for_srt_without_a_write_grant(self) -> None:
        assert self.POSTURE not in codes(
            translate_srt(policy(), frozenset({"deny"})).findings
        )

    def test_claude_and_srt_say_their_engine_protects_repositories_below_the_launch_directory(
        self,
    ) -> None:
        # srt 0.0.83 denies **/.git/hooks/** and **/.git/config below its cwd
        # (verified on macOS); Claude Code 2.1.337 bundles the same
        # code. Copilot's warning would overstate it.
        pol = policy(self.GRANT)
        claude = ClaudeGenerator().findings(pol, AppConfig())
        srt = translate_srt(pol, frozenset({"deny"})).findings
        for findings in (claude, srt):
            message = next(f.message for f in findings if f.code == self.POSTURE[0])
            assert "repositories below it" in message
            assert "below a write grant outside the launch directory" in message

    def test_not_reported_for_copilot_when_only_dot_git_is_granted(
        self, tmp_path: Path
    ) -> None:
        # Copilot grants .git itself, so the entry makes nothing writable
        only_git = policy({"filesystem": {"write": {"allow": [".git"]}}})
        assert self.POSTURE not in codes(
            CopilotGenerator().findings(only_git, settings_config(tmp_path))
        )
