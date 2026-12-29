"""Tests for Codex permission-profile and execution-rule generation."""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

import pytest

from tests.lib.policies import policy
from twsrt.lib.codex import CodexGenerator
from twsrt.lib.models import AppConfig


def _messages(pol, config: AppConfig) -> list[str]:
    """Finding messages and target warnings: everything a user is told."""
    generator = CodexGenerator()
    findings = [finding.message for finding in generator.findings(pol, config)]
    return findings + generator.compatibility_warnings(pol, config)


class TestCodexProfileGeneration:
    def test_generates_local_hardening_and_filesystem_profile(self) -> None:
        rules = policy(
            {
                "filesystem": {
                    "write": {
                        "allow": [
                            ".",
                            "~/.gradle",
                            "/private/tmp",
                            "~/dev/private/**",
                            "~/dev/private",
                        ],
                        "deny": ["**/.env", "~/notes.txt"],
                    },
                    "read": {
                        "deny": ["~/.ssh"],
                    },
                },
            }
        )

        generated = tomllib.loads(CodexGenerator().generate_config(rules, AppConfig()))

        assert generated["default_permissions"] == "twsrt"
        assert generated["approval_policy"] == "on-request"
        assert generated["approvals_reviewer"] == "user"
        assert generated["allow_login_shell"] is False
        profile = generated["permissions"]["twsrt"]
        assert profile["extends"] == ":workspace"
        assert profile["workspace_roots"] == {
            "~/.gradle": True,
            "/private/tmp": True,
            "~/dev/private": True,
        }
        assert profile["filesystem"][":workspace_roots"]["**/.env"] == "deny"
        assert "." not in profile["filesystem"][":workspace_roots"]
        assert profile["filesystem"]["~/notes.txt"] == "read"
        assert profile["filesystem"]["~/.ssh"] == "deny"

    def test_named_relative_allow_write_emits_workspace_filesystem_rule(self) -> None:
        rules = policy(
            {
                "filesystem": {
                    "write": {
                        "allow": [".git", "generated"],
                        "deny": [".git/config", ".git/hooks"],
                    },
                },
            }
        )

        generated = tomllib.loads(CodexGenerator().generate_config(rules, AppConfig()))

        workspace = generated["permissions"]["twsrt"]["filesystem"][":workspace_roots"]
        assert workspace[".git"] == "write"
        assert workspace["generated"] == "write"
        assert workspace[".git/config"] == "read"
        assert workspace[".git/hooks"] == "read"

    def test_relative_deny_read_wins_over_its_implied_write_deny(self) -> None:
        rules = policy({"filesystem": {"read": {"deny": [".git/config"]}}})

        generated = tomllib.loads(CodexGenerator().generate_config(rules, AppConfig()))

        workspace = generated["permissions"]["twsrt"]["filesystem"][":workspace_roots"]
        assert workspace[".git/config"] == "deny"

    def test_equal_path_uses_most_restrictive_access(self) -> None:
        rules = policy(
            {
                "filesystem": {
                    "write": {
                        "deny": ["~/notes.txt"],
                    },
                    "read": {
                        "deny": ["~/notes.txt"],
                    },
                },
            }
        )

        generated = tomllib.loads(CodexGenerator().generate_config(rules, AppConfig()))

        assert generated["permissions"]["twsrt"]["filesystem"]["~/notes.txt"] == "deny"

    def test_supported_allow_write_paths_do_not_warn(self) -> None:
        rules = policy(
            {
                "filesystem": {
                    "write": {
                        "allow": [".", "~/dev"],
                    },
                },
            }
        )

        warnings = _messages(rules, AppConfig())

        assert not any("allowWrite" in warning for warning in warnings)

    @pytest.mark.parametrize("pattern", ["~/dev/*/cache", "~/", "~/**", "/", "/**"])
    def test_skips_unsupported_allow_write_shapes_with_warning(
        self, pattern: str
    ) -> None:
        rules = policy({"filesystem": {"write": {"allow": [pattern]}}})
        generator = CodexGenerator()

        generated = tomllib.loads(generator.generate_config(rules, AppConfig()))
        warnings = _messages(rules, AppConfig())

        assert "workspace_roots" not in generated["permissions"]["twsrt"]
        assert any(
            "concrete directories" in warning and pattern in warning
            for warning in warnings
        )

    def test_normalizes_trailing_slash_and_glob_suffix_to_one_root(self) -> None:
        rules = policy(
            {
                "filesystem": {
                    "write": {
                        "allow": ["~/dev/", "~/dev/**"],
                    },
                },
            }
        )

        generated = tomllib.loads(CodexGenerator().generate_config(rules, AppConfig()))

        assert generated["permissions"]["twsrt"]["workspace_roots"] == {"~/dev": True}

    def test_deny_rule_wins_over_allow_write_workspace_root(self) -> None:
        rules = policy(
            {
                "filesystem": {
                    "write": {"allow": ["~/dev/**"]},
                    "read": {"deny": ["~/dev"]},
                }
            }
        )
        generator = CodexGenerator()

        generated = tomllib.loads(generator.generate_config(rules, AppConfig()))
        warnings = _messages(rules, AppConfig())

        profile = generated["permissions"]["twsrt"]
        assert "workspace_roots" not in profile
        assert profile["filesystem"]["~/dev"] == "deny"
        assert any(
            "kept the deny" in warning and "~/dev" in warning for warning in warnings
        )

    def test_maps_allowed_and_denied_network_domains(self) -> None:
        rules = policy(
            {
                "network": {
                    "allow": ["github.com"],
                    "deny": ["evil.example"],
                },
            }
        )

        generated = tomllib.loads(CodexGenerator().generate_config(rules, AppConfig()))
        network = generated["permissions"]["twsrt"]["network"]

        assert network["enabled"] is True
        assert "mode" not in network
        assert network["domains"] == {
            "github.com": "allow",
            "evil.example": "deny",
        }

    def test_empty_domains_table_always_emitted(self) -> None:
        generated = tomllib.loads(
            CodexGenerator().generate_config(policy(), AppConfig())
        )
        network = generated["permissions"]["twsrt"]["network"]

        assert network["enabled"] is True
        assert network["domains"] == {}

    def test_domain_rules_are_enforced_because_the_network_proxy_runs(self) -> None:
        """Codex enforces [permissions.<p>.network.domains] only through
        its local proxy. With network enabled and the proxy feature off, its
        Seatbelt profile allows all outbound traffic (codex-rs 0.172.0
        sandboxing/src/seatbelt.rs: "retain the existing full-network
        behavior")."""
        rules = policy({"network": {"allow": ["github.com"]}})

        generated = tomllib.loads(CodexGenerator().generate_config(rules, AppConfig()))

        assert generated["features"]["network_proxy"] is True

    def test_an_empty_allowlist_blocks_all_hosts_because_the_proxy_runs(
        self,
    ) -> None:
        """srt intent: no allowedDomains means no network. Codex's proxy
        blocks every host when no domain is allowed; without the proxy the
        empty table would mean unrestricted egress."""
        generated = tomllib.loads(
            CodexGenerator().generate_config(policy(), AppConfig())
        )

        assert generated["features"]["network_proxy"] is True
        assert generated["permissions"]["twsrt"]["network"]["domains"] == {}

    def test_maps_only_exact_unix_socket_paths(self, tmp_path: Path) -> None:
        socket = tmp_path / "docker.sock"
        rules = policy(
            {
                "network": {
                    "unixSockets": [str(socket), str(tmp_path)],
                    "localBinding": True,
                }
            }
        )

        generated = tomllib.loads(CodexGenerator().generate_config(rules, AppConfig()))
        network = generated["permissions"]["twsrt"]["network"]

        assert network["unix_sockets"] == {str(socket): "allow"}
        assert "allow_local_binding" not in network
        assert "proxy_url" not in network
        warnings = _messages(rules, AppConfig())
        assert any(str(tmp_path) in warning for warning in warnings)
        assert any("allowLocalBinding" in warning for warning in warnings)

    def test_rejects_literal_root_tilde_path(self) -> None:
        with pytest.raises(ValueError, match=r"/~/"):
            policy({"filesystem": {"write": {"deny": ["/~/dev/private"]}}})

    def test_warns_when_deny_write_glob_must_also_deny_read(self) -> None:
        rules = policy({"filesystem": {"write": {"deny": ["**/*.pem", "**/*.key"]}}})

        warnings = _messages(rules, AppConfig())

        widened = [w for w in warnings if "deny read and write" in w]
        assert len(widened) == 2


class TestCodexExecutionRules:
    def test_header_points_at_the_policy_fragments(self) -> None:
        """Schema 2 has no bash-rules.json; commands live in the fragments."""
        rules = policy({"commands": {"deny": ["sudo"]}})

        generated = CodexGenerator().generate_rules(rules, AppConfig())

        header = generated.splitlines()[0]
        assert "bash-rules.json" not in header
        assert "policy fragments" in header

    def test_generates_forbidden_rules_only(self) -> None:
        rules = policy(
            {
                "commands": {
                    "deny": ["git reset --hard"],
                    "ask": ["git push"],
                    "allow": ["gh pr view"],
                },
            }
        )

        generated = CodexGenerator().generate_rules(rules, AppConfig())

        assert 'pattern = ["git", "reset", "--hard"]' in generated
        assert 'decision = "forbidden"' in generated
        assert (
            'justification = "Generated from twsrt Bash intent.",\n'
            '    match = ["git reset --hard"],'
        ) in generated
        assert 'decision = "prompt"' not in generated
        assert 'decision = "allow"' not in generated
        assert '"push"' not in generated
        assert '"gh"' not in generated

    def test_warns_about_skipped_allow_and_ask_rules(self) -> None:
        rules = policy(
            {
                "commands": {
                    "allow": ["gh pr view"],
                    "ask": ["git push"],
                    "deny": ["rm"],
                },
            }
        )

        warnings = _messages(rules, AppConfig())

        assert any(
            "unsandboxed" in warning and "gh pr view" in warning for warning in warnings
        )
        assert any(
            "prompts" in warning and "ask rule" in warning for warning in warnings
        )

    def test_always_warns_about_silent_profile_deactivation(self) -> None:
        warnings = _messages(policy(), AppConfig())

        assert any(
            "sandbox_mode" in warning and "config.toml" in warning
            for warning in warnings
        )

    def test_always_warns_that_the_network_proxy_can_be_turned_off_elsewhere(
        self,
    ) -> None:
        """Codex 0.172.0: --disable network_proxy, -c features.network_proxy=false
        or a -p profile layer turn the proxy off, and the domain rules with it."""
        warnings = _messages(policy(), AppConfig())

        assert any(
            "--disable network_proxy" in warning
            and "features.network_proxy" in warning
            and "egress" in warning
            for warning in warnings
        )

    def test_warns_when_a_network_proxy_table_is_replaced(self, tmp_path: Path) -> None:
        target = tmp_path / "config.toml"
        target.write_text('[features.network_proxy]\ndomains = { "*" = "allow" }\n')
        config = AppConfig(codex_config_path=target)

        warnings = _messages(policy(), config)

        assert any(
            "[features.network_proxy]" in warning and "replace" in warning
            for warning in warnings
        )

    def test_a_boolean_network_proxy_is_not_warned_as_replaced(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "config.toml"
        target.write_text("[features]\nnetwork_proxy = false\n")
        config = AppConfig(codex_config_path=target)

        warnings = _messages(policy(), config)

        assert not any("[features.network_proxy]" in warning for warning in warnings)

    def test_rejects_invalid_shell_syntax(self) -> None:
        rules = policy({"commands": {"deny": ["bash 'unterminated"]}})

        with pytest.raises(ValueError, match="Invalid Bash rule"):
            CodexGenerator().generate_rules(rules, AppConfig())


class TestCodexOptionalRules:
    def test_generate_without_rules_path_omits_rules_section(
        self, tmp_path: Path
    ) -> None:
        config = AppConfig(
            codex_config_path=tmp_path / "config.toml", codex_rules_path=None
        )
        rules = policy({"commands": {"deny": ["rm"]}})

        preview = CodexGenerator().generate(rules, config)

        assert 'default_permissions = "twsrt"' in preview
        assert "prefix_rule" not in preview
        assert "--- rules:" not in preview

    def test_write_without_rules_path_writes_config_only(self, tmp_path: Path) -> None:
        config = AppConfig(
            codex_config_path=tmp_path / "config.toml",
            codex_rules_path=None,
        )
        rules = policy({"commands": {"deny": ["rm"]}})

        CodexGenerator().write(rules, config)

        assert config.require_target("codex").exists()
        assert not (tmp_path / "rules").exists()

    def test_diff_without_rules_path_ignores_rules(self, tmp_path: Path) -> None:
        config = AppConfig(
            codex_config_path=tmp_path / "config.toml",
            codex_rules_path=None,
        )
        rules = policy({"commands": {"deny": ["rm"]}})
        generator = CodexGenerator()
        generator.write(rules, config)

        result = generator.diff(rules, config.require_target("codex"), config)

        assert result.matched is True


class TestCodexMergeAndDrift:
    def test_write_preserves_foreign_config_comments_and_secrets(
        self, tmp_path: Path
    ) -> None:
        config_path = tmp_path / "config.toml"
        rules_path = tmp_path / "rules" / "twsrt.rules"
        config_path.write_text(
            '# keep this comment\nmodel = "gpt-test"\n\n'
            '[mcp_servers.example]\nurl = "https://example.test"\n\n'
            "[mcp_servers.example.http_headers]\n"
            'Authorization = "sentinel-secret"\n'
        )
        config = AppConfig(
            codex_config_path=config_path,
            codex_rules_path=rules_path,
        )
        rules = policy({"commands": {"deny": ["rm"]}})

        preview = CodexGenerator().generate(rules, config)
        CodexGenerator().write(rules, config)

        written = config_path.read_text()
        assert "# keep this comment" in written
        assert 'model = "gpt-test"' in written
        assert 'Authorization = "sentinel-secret"' in written
        assert "sentinel-secret" not in preview
        assert rules_path.exists()
        assert 'decision = "forbidden"' in rules_path.read_text()

    def test_write_preserves_default_rules(self, tmp_path: Path) -> None:
        codex_dir = tmp_path / ".codex"
        default_rules = codex_dir / "rules" / "default.rules"
        default_rules.parent.mkdir(parents=True)
        default_rules.write_text("existing default\n")
        config = AppConfig(
            codex_config_path=codex_dir / "config.toml",
            codex_rules_path=codex_dir / "rules" / "twsrt.rules",
        )

        CodexGenerator().write(policy(), config)

        assert default_rules.read_text() == "existing default\n"

    def test_write_rejects_legacy_sandbox_configuration(self, tmp_path: Path) -> None:
        target = tmp_path / "config.toml"
        target.write_text('sandbox_mode = "workspace-write"\n')
        config = AppConfig(
            codex_config_path=target,
            codex_rules_path=tmp_path / "twsrt.rules",
        )

        with pytest.raises(ValueError, match="sandbox_mode"):
            CodexGenerator().write(policy(), config)

    def test_diff_compares_only_owned_config_and_rules(self, tmp_path: Path) -> None:
        rules_path = tmp_path / "rules" / "twsrt.rules"
        config = AppConfig(
            codex_config_path=tmp_path / "config.toml",
            codex_rules_path=rules_path,
        )
        rules = policy({"commands": {"deny": ["rm"]}})
        generator = CodexGenerator()
        generator.write(rules, config)

        with config.require_target("codex").open("a") as stream:
            stream.write('\n[foreign]\nmodel = "foreign"\n')
        assert (
            generator.diff(rules, config.require_target("codex"), config).matched
            is True
        )

        rules_path.write_text("")
        drift = generator.diff(rules, config.require_target("codex"), config)
        assert drift.matched is False
        assert any("twsrt.rules" in entry for entry in drift.missing)

    def test_write_turns_the_network_proxy_on_and_keeps_other_features(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "config.toml"
        target.write_text("[features]\nnetwork_proxy = false\nweb_search = true\n")
        config = AppConfig(codex_config_path=target)

        CodexGenerator().write(policy(), config)

        features = tomllib.loads(target.read_text())["features"]
        assert features["network_proxy"] is True
        assert features["web_search"] is True

    def test_write_replaces_a_network_proxy_table_that_could_widen_the_domains(
        self, tmp_path: Path
    ) -> None:
        """A [features.network_proxy] table carries its own domains, which
        Codex applies over the profile's; twsrt owns the key outright."""
        target = tmp_path / "config.toml"
        target.write_text(
            '[features.network_proxy]\nenabled = true\ndomains = { "*" = "allow" }\n'
        )
        config = AppConfig(codex_config_path=target)

        CodexGenerator().write(policy(), config)

        assert tomllib.loads(target.read_text())["features"]["network_proxy"] is True

    def test_diff_reports_a_network_proxy_that_is_not_on(self, tmp_path: Path) -> None:
        target = tmp_path / "config.toml"
        config = AppConfig(codex_config_path=target)
        generator = CodexGenerator()
        generator.write(policy(), config)
        assert generator.diff(policy(), target, config).matched is True

        target.write_text(
            target.read_text().replace("network_proxy = true", "network_proxy = false")
        )
        drift = generator.diff(policy(), target, config)

        assert drift.matched is False
        assert "config:features.network_proxy" in drift.missing
        assert "config:features.network_proxy" in drift.extra

    @pytest.mark.parametrize("features", ["true", '["network_proxy"]', '"on"'])
    def test_write_and_diff_reject_features_that_are_not_a_table(
        self, tmp_path: Path, features: str
    ) -> None:
        """One error line naming the file, not a traceback."""
        target = tmp_path / "config.toml"
        target.write_text(f"features = {features}\n")
        config = AppConfig(codex_config_path=target)
        generator = CodexGenerator()

        with pytest.raises(ValueError, match=r"config\.toml: features must be a table"):
            generator.write(policy(), config)
        with pytest.raises(ValueError, match=r"config\.toml: features must be a table"):
            generator.diff(policy(), target, config)

    def test_diff_reports_a_missing_network_proxy_feature(self, tmp_path: Path) -> None:
        target = tmp_path / "config.toml"
        config = AppConfig(codex_config_path=target)
        generator = CodexGenerator()
        generator.write(policy(), config)
        document = tomllib.loads(target.read_text())
        assert document["features"] == {"network_proxy": True}
        target.write_text(
            target.read_text().replace("[features]\nnetwork_proxy = true\n", "")
        )

        drift = generator.diff(policy(), target, config)

        assert drift.missing == ["config:features.network_proxy"]
        assert drift.extra == []


def _profile(pol, config: AppConfig | None = None) -> dict:
    generated = CodexGenerator().generate_config(pol, config or AppConfig())
    return tomllib.loads(generated)


def _codes(pol, config: AppConfig | None = None) -> set[tuple[str, str, str]]:
    findings = CodexGenerator().findings(pol, config or AppConfig())
    return {(f.code, f.fidelity.value, f.rule) for f in findings}


class TestCodexTranslationTable:
    """FR-040/FR-041: the Codex column of the translation table."""

    def test_read_default_deny_denies_root_and_reopens_the_platform_paths(self) -> None:
        """Codex accepts only :read-only, :workspace or a named profile as a
        parent and refuses to load a profile that extends :minimal (verified
        with codex 0.172.0 and 0.180.0)."""
        pol = policy({"filesystem": {"read": {"default": "deny", "allow": ["~/docs"]}}})
        profile = _profile(pol)["permissions"]["twsrt"]
        assert profile["extends"] == ":workspace"
        assert profile["filesystem"][":root"] == "deny"
        assert profile["filesystem"][":minimal"] == "read"
        assert profile["filesystem"]["~/docs"] == "read"

    def test_read_grant_is_read_access(self) -> None:
        pol = policy(
            {"filesystem": {"read": {"deny": ["~/s"], "allow": ["~/s/public"]}}}
        )
        filesystem = _profile(pol)["permissions"]["twsrt"]["filesystem"]
        assert filesystem["~/s"] == "deny"
        assert filesystem["~/s/public"] == "read"

    def test_read_deny_glob_is_approx(self) -> None:
        pol = policy({"filesystem": {"read": {"deny": ["~/vault/*.key"]}}})
        assert ("path-glob-snapshot", "approx", "~/vault/*.key") in _codes(pol)

    def test_write_deny_glob_also_denies_reading(self) -> None:
        pol = policy({"filesystem": {"write": {"deny": ["**/*.pem"]}}})
        workspace = _profile(pol)["permissions"]["twsrt"]["filesystem"][
            ":workspace_roots"
        ]
        assert workspace["**/*.pem"] == "deny"
        assert ("write-deny-glob-widened", "lossy-safe", "**/*.pem") in _codes(pol)

    def test_mode_off_keeps_the_proxy_on_with_no_domain(self) -> None:
        generated = _profile(policy({"network": {"mode": "off"}}))
        assert generated["features"]["network_proxy"] is True
        assert generated["permissions"]["twsrt"]["network"]["domains"] == {}

    def test_apex_and_subdomains_is_exact(self) -> None:
        pol = policy({"network": {"allow": ["**.x.com"]}})
        domains = _profile(pol)["permissions"]["twsrt"]["network"]["domains"]
        assert domains == {"**.x.com": "allow"}
        assert not any(code == "host-apex-split" for code, _, _ in _codes(pol))

    def test_ports_widen_allows_and_deny_every_port(self) -> None:
        pol = policy(
            {"network": {"allow": ["r.example:8443"], "deny": ["e.example:22"]}}
        )
        codes = _codes(pol)
        assert ("host-port-widened", "lossy-unsafe", "r.example:8443") in codes
        assert ("host-port-all-ports", "lossy-safe", "e.example:22") in codes

    def test_port_rules_are_emitted_as_the_bare_domain(self) -> None:
        """Codex domain keys name hosts; a host:port key would match nothing."""
        pol = policy(
            {
                "network": {
                    "allow": ["r.example:8443", "**.w.example:443"],
                    "deny": ["e.example:22"],
                }
            }
        )
        domains = _profile(pol)["permissions"]["twsrt"]["network"]["domains"]
        assert domains == {
            "r.example": "allow",
            "**.w.example": "allow",
            "e.example": "deny",
        }

    def test_cidr_entries_are_dropped(self) -> None:
        pol = policy(
            {"network": {"allow": ["x.com", "10.0.0.0/8"], "deny": ["192.168.0.0/16"]}}
        )
        domains = _profile(pol)["permissions"]["twsrt"]["network"]["domains"]
        assert domains == {"x.com": "allow"}
        codes = _codes(pol)
        assert ("cidr-allow-dropped", "lossy-safe", "10.0.0.0/8") in codes
        assert ("cidr-deny-dropped", "lossy-unsafe", "192.168.0.0/16") in codes

    def test_local_binding_is_skipped(self) -> None:
        pol = policy({"network": {"localBinding": True}})
        network = _profile(pol)["permissions"]["twsrt"]["network"]
        assert "allow_local_binding" not in network
        assert (
            "local-binding-skipped",
            "lossy-safe",
            "network.localBinding",
        ) in _codes(pol)

    def test_command_ask_relies_on_default_prompting_and_allow_is_skipped(
        self,
    ) -> None:
        pol = policy({"commands": {"ask": ["git push"], "allow": ["gh pr view"]}})
        codes = _codes(pol)
        assert ("command-ask-default", "approx", "git push") in codes
        assert ("command-allow-skipped", "lossy-safe", "gh pr view") in codes

    def test_command_deny_without_rules_file_is_a_dropped_restriction(
        self, tmp_path: Path
    ) -> None:
        config = AppConfig(codex_config_path=tmp_path / "config.toml")
        pol = policy({"commands": {"deny": ["rm"]}})
        assert ("command-rules-missing", "lossy-unsafe", "rm") in _codes(pol, config)

    def test_command_deny_with_rules_file_is_exact(self, tmp_path: Path) -> None:
        config = AppConfig(
            codex_config_path=tmp_path / "config.toml",
            codex_rules_path=tmp_path / "twsrt.rules",
        )
        pol = policy({"commands": {"deny": ["rm"]}})
        codes = {code for code, _, _ in _codes(pol, config)}
        assert "command-rules-missing" not in codes

    def test_unconfined_tools_and_silent_deactivation_are_unsupported(self) -> None:
        codes = {(code, fidelity) for code, fidelity, _ in _codes(policy())}
        assert ("posture-unconfined-tools", "unsupported") in codes
        assert ("posture-silent-deactivation", "unsupported") in codes

    def test_silent_deactivation_names_what_a_trusted_project_overrides(self) -> None:
        messages = [
            f.message
            for f in CodexGenerator().findings(policy(), AppConfig())
            if f.code == "posture-silent-deactivation"
        ]
        assert any(
            "trusted project" in m
            and "default_permissions" in m
            and "approvals_reviewer" in m
            for m in messages
        )

    def test_nested_root_git_hooks_are_limited_to_codex_before_0_178(self) -> None:
        """Codex 0.178.0 protects the .git of a root inside another root
        (verified: writable with 0.172.0, blocked with 0.180.0)."""
        (message,) = [
            f.message
            for f in CodexGenerator().findings(policy(), AppConfig())
            if f.code == "posture-nested-git-hooks"
        ]
        assert "before 0.178.0" in message

    @pytest.mark.parametrize(
        "fragment",
        [{}, {"network": {"allow": ["github.com"]}}],
        ids=["network-off", "network-allowlist"],
    )
    def test_readable_keychain_is_reported_for_every_policy(
        self, fragment: dict, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Codex lets commands reach the keychain service on macOS whenever the
        profile enables network, and twsrt enables it for every policy (the
        domains table does the filtering), network off included."""
        monkeypatch.setattr(sys, "platform", "darwin")

        [finding] = [
            f
            for f in CodexGenerator().findings(policy(fragment), AppConfig())
            if f.code == "posture-keychain-readable"
        ]

        assert (finding.fidelity.value, finding.rule) == ("unsupported", "posture")
        assert "macOS" in finding.message
        assert "keychain" in finding.message

    def test_keychain_is_not_reported_off_macos(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The finding describes the macOS Seatbelt policy's keychain-service
        lookup; Codex on Linux uses a different sandbox with no such rule."""
        monkeypatch.setattr(sys, "platform", "linux")

        codes = {f.code for f in CodexGenerator().findings(policy(), AppConfig())}

        assert "posture-keychain-readable" not in codes


CREDENTIALS = {
    "credentials": {
        "envVars": {
            "OPENAI_API_KEY": {"mode": "deny"},
            "openai_api_key": {"mode": "deny"},
            "NIST_API_KEY": {"mode": "deny"},
        }
    }
}


class TestCodexCredentials:
    """FR-154–FR-157, FR-103, FR-104."""

    def test_denied_variables_become_exclude_filters(self) -> None:
        generated = _profile(policy(CREDENTIALS))
        assert generated["shell_environment_policy"]["filters"] == {
            "NIST_API_KEY": "exclude",
            "OPENAI_API_KEY": "exclude",
        }

    def test_no_credentials_no_filters(self) -> None:
        assert "shell_environment_policy" not in _profile(policy())

    def test_mask_is_excluded_with_a_lossy_safe_finding(self) -> None:
        pol = policy(
            {
                "network": {"allow": ["j.example"]},
                "credentials": {
                    "envVars": {"J": {"mode": "mask", "injectHosts": ["j.example"]}}
                },
            }
        )
        assert _profile(pol)["shell_environment_policy"]["filters"] == {"J": "exclude"}
        assert ("credential-mask-as-deny", "lossy-safe", "J") in _codes(pol)

    def test_without_deny_feature_variables_stay_visible(self) -> None:
        config = AppConfig(credential_features={"codex": frozenset()})
        pol = policy(CREDENTIALS)
        assert "shell_environment_policy" not in _profile(pol, config)
        assert ("credential-visible", "lossy-unsafe", "NIST_API_KEY") in _codes(
            pol, config
        )

    def test_write_replaces_exclude_filters_and_keeps_the_rest(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "config.toml"
        target.write_text(
            "[shell_environment_policy]\n"
            'inherit = "core"\n\n'
            "[shell_environment_policy.filters]\n"
            '"STALE_TOKEN" = "exclude"\n'
            '"PATH" = "include"\n'
        )
        config = AppConfig(codex_config_path=target)
        generator = CodexGenerator()
        pol = policy(CREDENTIALS)

        warnings = generator.compatibility_warnings(pol, config)
        generator.write(pol, config)

        written = tomllib.loads(target.read_text())["shell_environment_policy"]
        assert written["inherit"] == "core"
        assert written["filters"] == {
            "PATH": "include",
            "NIST_API_KEY": "exclude",
            "OPENAI_API_KEY": "exclude",
        }
        assert any("STALE_TOKEN" in warning for warning in warnings)

    def test_write_removes_every_exclude_filter_when_none_is_generated(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "config.toml"
        target.write_text(
            '[shell_environment_policy.filters]\n"STALE_TOKEN" = "exclude"\n'
        )
        config = AppConfig(codex_config_path=target)

        CodexGenerator().write(policy(), config)

        written = tomllib.loads(target.read_text())
        assert "filters" not in written.get("shell_environment_policy", {})

    def test_a_case_variant_in_the_target_is_the_same_filter(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "config.toml"
        config = AppConfig(codex_config_path=target)
        generator = CodexGenerator()
        pol = policy({"credentials": {"envVars": {"NIST_API_KEY": {"mode": "deny"}}}})
        generator.write(pol, config)
        target.write_text(
            target.read_text().replace('"NIST_API_KEY"', '"nist_api_key"')
        )

        assert generator.diff(pol, target, config).matched

    def test_diff_reports_both_directions(self, tmp_path: Path) -> None:
        target = tmp_path / "config.toml"
        config = AppConfig(codex_config_path=target)
        generator = CodexGenerator()
        generator.write(policy(), config)
        with target.open("a") as stream:
            stream.write('\n[shell_environment_policy.filters]\n"OLD" = "exclude"\n')
        pol = policy({"credentials": {"envVars": {"NEW": {"mode": "deny"}}}})

        result = generator.diff(pol, target, config)

        assert "filters:NEW" in result.missing
        assert "filters:OLD" in result.extra

    @pytest.mark.parametrize("legacy", ["exclude", "include_only"])
    def test_legacy_lists_with_filters_to_write_fail(
        self, tmp_path: Path, legacy: str
    ) -> None:
        target = tmp_path / "config.toml"
        original = f'[shell_environment_policy]\n{legacy} = ["AWS_*"]\n'
        target.write_text(original)
        config = AppConfig(codex_config_path=target)

        with pytest.raises(ValueError, match=rf"{legacy}.*filters"):
            CodexGenerator().render_write_files(policy(CREDENTIALS), config)
        assert target.read_text() == original

    def test_legacy_lists_without_filters_to_write_are_left_alone(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "config.toml"
        target.write_text('[shell_environment_policy]\nexclude = ["AWS_*"]\n')
        config = AppConfig(codex_config_path=target)

        files = CodexGenerator().render_write_files(policy(), config)

        assert tomllib.loads(files[target])["shell_environment_policy"] == {
            "exclude": ["AWS_*"]
        }
