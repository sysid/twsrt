"""Tests for Claude Code generation — rule mapping and selective merge."""

import json
from pathlib import Path

import pytest

from twsrt.lib.claude import ClaudeGenerator, selective_merge
from twsrt.lib.models import Action, AppConfig, Scope, SecurityRule, Source


@pytest.fixture
def gen() -> ClaudeGenerator:
    return ClaudeGenerator()


@pytest.fixture
def config() -> AppConfig:
    return AppConfig()


class TestClaudeGeneration:
    """Test rule mapping: SecurityRule → Claude permission entries."""

    def test_deny_read_directory_generates_bare_and_recursive(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        """FR-006: denyRead on a directory generates bare + recursive deny."""
        aws_dir = tmp_path / ".aws"
        aws_dir.mkdir()
        rules = [
            SecurityRule(Scope.READ, Action.DENY, str(aws_dir), Source.SRT_FILESYSTEM),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        # Absolute paths need the '//' filesystem-root anchor — a single '/'
        # anchors at the settings source in Claude's rule syntax.
        assert f"Read(/{aws_dir})" in deny
        assert f"Read(/{aws_dir}/**)" in deny
        assert f"Edit(/{aws_dir})" in deny
        assert f"Edit(/{aws_dir}/**)" in deny
        # Only Edit(path) is matched by Claude Code's file permission checks —
        # Write and MultiEdit rules are dead config.
        assert f"Write(/{aws_dir})" not in deny
        assert f"Write(/{aws_dir}/**)" not in deny
        assert f"MultiEdit(/{aws_dir})" not in deny
        assert f"MultiEdit(/{aws_dir}/**)" not in deny

    def test_deny_read_file_generates_bare_only(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        """denyRead on a file generates bare deny only (no /**)."""
        netrc = tmp_path / ".netrc"
        netrc.write_text("")
        rules = [
            SecurityRule(Scope.READ, Action.DENY, str(netrc), Source.SRT_FILESYSTEM),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        assert f"Read(/{netrc})" in deny
        assert f"Edit(/{netrc})" in deny
        assert f"Write(/{netrc})" not in deny
        assert f"MultiEdit(/{netrc})" not in deny
        # No recursive patterns for files
        assert f"Read(/{netrc}/**)" not in deny
        assert f"Edit(/{netrc}/**)" not in deny

    def test_deny_read_glob_pattern_generates_bare_only(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """denyRead with glob patterns (e.g. **/.aws) generates bare deny only."""
        rules = [
            SecurityRule(Scope.READ, Action.DENY, "**/.aws", Source.SRT_FILESYSTEM),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        assert "Read(**/.aws)" in deny
        assert "Edit(**/.aws)" in deny
        # Glob patterns should not get /** appended
        assert "Read(**/.aws/**)" not in deny
        assert "Edit(**/.aws/**)" not in deny

    def test_deny_read_nonexistent_path_assumes_directory(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        """Unknown paths default to directory treatment (safer)."""
        nonexistent = tmp_path / "doesnotexist"
        rules = [
            SecurityRule(
                Scope.READ, Action.DENY, str(nonexistent), Source.SRT_FILESYSTEM
            ),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        # Should generate both bare and recursive (assume directory)
        assert f"Read(/{nonexistent})" in deny
        assert f"Read(/{nonexistent}/**)" in deny

    def test_absolute_deny_write_pattern_emitted_with_double_slash(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """Absolute denyWrite paths get the '//' filesystem-root anchor.

        Claude's rule syntax treats a single leading '/' as relative to the
        settings source — 'Edit(/System/...)' silently protects nothing.
        """
        rules = [
            SecurityRule(
                Scope.WRITE,
                Action.DENY,
                "/System/Library/Keychains",
                Source.SRT_FILESYSTEM,
            ),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        assert "Edit(//System/Library/Keychains)" in deny
        assert "Edit(/System/Library/Keychains)" not in deny

    def test_double_slash_pattern_not_doubled(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """A pattern already anchored with '//' is emitted verbatim."""
        rules = [
            SecurityRule(
                Scope.WRITE, Action.DENY, "//etc/hosts", Source.SRT_FILESYSTEM
            ),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        assert "Edit(//etc/hosts)" in deny
        assert "Edit(///etc/hosts)" not in deny

    def test_trailing_slash_absolute_pattern(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        """Trailing slash is preserved on the bare rule but stripped before /**."""
        certs = tmp_path / "certs"
        certs.mkdir()
        rules = [
            SecurityRule(
                Scope.WRITE, Action.DENY, "/etc/ssl/certs/", Source.SRT_FILESYSTEM
            ),
            SecurityRule(Scope.READ, Action.DENY, f"{certs}/", Source.SRT_FILESYSTEM),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        assert "Edit(//etc/ssl/certs/)" in deny
        assert f"Read(/{certs}/)" in deny
        assert f"Read(/{certs}/**)" in deny
        assert f"Read(/{certs}//**)" not in deny

    def test_tilde_glob_and_relative_patterns_unchanged(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """Only absolute patterns are re-anchored; ~, globs, and relative stay verbatim."""
        rules = [
            SecurityRule(Scope.READ, Action.DENY, "~/.ssh", Source.SRT_FILESYSTEM),
            SecurityRule(Scope.WRITE, Action.DENY, "**/.env", Source.SRT_FILESYSTEM),
            SecurityRule(
                Scope.WRITE, Action.DENY, ".git/config", Source.SRT_FILESYSTEM
            ),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        assert "Read(~/.ssh)" in deny
        assert "Edit(**/.env)" in deny
        assert "Edit(.git/config)" in deny
        assert "Edit(/**/.env)" not in deny

    def test_deny_write_generates_write_tools(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """FR-007: denyWrite generates Edit deny only (Edit covers all file-editing tools)."""
        rules = [
            SecurityRule(Scope.WRITE, Action.DENY, "**/.env", Source.SRT_FILESYSTEM),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        assert "Edit(**/.env)" in deny
        assert "Write(**/.env)" not in deny
        assert "MultiEdit(**/.env)" not in deny
        # Should NOT include Read for write-only deny
        assert "Read(**/.env)" not in deny

    def test_no_write_tool_rules_emitted(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """Claude Code matches file permissions on Edit(path) only — Write(path) is dead config."""
        rules = [
            SecurityRule(Scope.READ, Action.DENY, "**/.aws", Source.SRT_FILESYSTEM),
            SecurityRule(Scope.WRITE, Action.DENY, "**/.env", Source.SRT_FILESYSTEM),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        assert [entry for entry in deny if entry.startswith("Write(")] == []

    def test_allow_write_no_output(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """FR-008: allowWrite produces no Claude output (SRT enforces OS-level)."""
        rules = [
            SecurityRule(Scope.WRITE, Action.ALLOW, ".", Source.SRT_FILESYSTEM),
            SecurityRule(Scope.WRITE, Action.ALLOW, "/tmp", Source.SRT_FILESYSTEM),
        ]
        output = json.loads(gen.generate(rules, config))
        # allow should not contain any allowWrite-derived entries
        allow = output["permissions"].get("allow", [])
        assert "Write(.)" not in allow
        assert "Write(/tmp)" not in allow

    def test_allowed_domains_generate_webfetch_and_network(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """FR-009: allowedDomains → WebFetch in allow + sandbox.network."""
        rules = [
            SecurityRule(Scope.NETWORK, Action.ALLOW, "github.com", Source.SRT_NETWORK),
            SecurityRule(Scope.NETWORK, Action.ALLOW, "pypi.org", Source.SRT_NETWORK),
        ]
        output = json.loads(gen.generate(rules, config))
        allow = output["permissions"]["allow"]
        assert "WebFetch(domain:github.com)" in allow
        assert "WebFetch(domain:pypi.org)" in allow
        network = output["sandbox"]["network"]["allowedDomains"]
        assert "github.com" in network
        assert "pypi.org" in network

    def test_bash_deny_generates_bash_deny(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """FR-010: Bash deny → Bash(cmd) + Bash(cmd *) in deny."""
        rules = [
            SecurityRule(Scope.EXECUTE, Action.DENY, "rm", Source.BASH_RULES),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        assert "Bash(rm)" in deny
        assert "Bash(rm *)" in deny

    def test_bash_ask_generates_bash_ask(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """FR-011: Bash ask → Bash(cmd) + Bash(cmd *) in ask."""
        rules = [
            SecurityRule(Scope.EXECUTE, Action.ASK, "git push", Source.BASH_RULES),
        ]
        output = json.loads(gen.generate(rules, config))
        ask = output["permissions"]["ask"]
        assert "Bash(git push)" in ask
        assert "Bash(git push *)" in ask

    def test_deny_read_and_deny_write_overlap(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """denyRead+denyWrite on same path: all applicable tools denied."""
        rules = [
            SecurityRule(Scope.READ, Action.DENY, "**/.env", Source.SRT_FILESYSTEM),
            SecurityRule(Scope.WRITE, Action.DENY, "**/.env", Source.SRT_FILESYSTEM),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        # **/.env is a glob pattern → bare only, no /** expansion
        assert "Read(**/.env)" in deny
        assert "Edit(**/.env)" in deny
        assert "Write(**/.env)" not in deny
        assert "MultiEdit(**/.env)" not in deny

    def test_denied_domains_generate_webfetch_deny(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """FR-006: NETWORK/DENY → WebFetch(domain:...) in permissions.deny."""
        rules = [
            SecurityRule(Scope.NETWORK, Action.DENY, "evil.com", Source.SRT_NETWORK),
            SecurityRule(
                Scope.NETWORK, Action.DENY, "*.tracker.net", Source.SRT_NETWORK
            ),
        ]
        output = json.loads(gen.generate(rules, config))
        deny = output["permissions"]["deny"]
        assert "WebFetch(domain:evil.com)" in deny
        assert "WebFetch(domain:*.tracker.net)" in deny

    def test_denied_domains_not_in_allow(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """NETWORK/DENY must NOT appear in permissions.allow."""
        rules = [
            SecurityRule(Scope.NETWORK, Action.DENY, "evil.com", Source.SRT_NETWORK),
        ]
        output = json.loads(gen.generate(rules, config))
        allow = output["permissions"]["allow"]
        assert "WebFetch(domain:evil.com)" not in allow

    def test_denied_domains_reach_the_sandbox_proxy(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """FR-006: WebFetch deny rules cover only the WebFetch tool; sandboxed
        commands are checked against sandbox.network.deniedDomains, which
        beats a wildcard allow such as *.tracker.net."""
        rules = [
            SecurityRule(
                Scope.NETWORK, Action.ALLOW, "*.tracker.net", Source.SRT_NETWORK
            ),
            SecurityRule(
                Scope.NETWORK, Action.DENY, "bad.tracker.net", Source.SRT_NETWORK
            ),
        ]
        output = json.loads(gen.generate(rules, config))
        assert output["sandbox"]["network"]["deniedDomains"] == ["bad.tracker.net"]

    def test_unlisted_hosts_are_denied_instead_of_prompted(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """ADR 0010 decision 5: without strictAllowlist Claude hands a host outside
        allowedDomains to the permission mode, and bypass mode allows it. srt
        intent is that an unlisted host is denied."""
        output = json.loads(gen.generate([], config))
        assert output["sandbox"]["network"]["strictAllowlist"] is True

    def test_denied_domains_not_in_allowed_domains(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """NETWORK/DENY must NOT add to sandbox.network.allowedDomains."""
        rules = [
            SecurityRule(Scope.NETWORK, Action.DENY, "evil.com", Source.SRT_NETWORK),
        ]
        output = json.loads(gen.generate(rules, config))
        domains = output["sandbox"]["network"]["allowedDomains"]
        assert "evil.com" not in domains

    def test_empty_rules_generate_empty_sections(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        output = json.loads(gen.generate([], config))
        assert output["permissions"]["deny"] == []
        assert output["permissions"]["ask"] == []
        assert output["permissions"]["allow"] == []
        assert output["sandbox"]["network"]["allowedDomains"] == []
        assert output["sandbox"]["network"]["deniedDomains"] == []

    def test_network_config_all_keys_in_sandbox_output(
        self, gen: ClaudeGenerator
    ) -> None:
        """US1: All 5 pass-through network keys appear in sandbox.network output."""
        config = AppConfig(
            network_config={
                "allowUnixSockets": ["/var/run/docker.sock"],
                "allowAllUnixSockets": True,
                "allowLocalBinding": True,
                "httpProxyPort": 8080,
                "socksProxyPort": 1080,
            }
        )
        output = json.loads(gen.generate([], config))
        network = output["sandbox"]["network"]
        assert network["allowUnixSockets"] == ["/var/run/docker.sock"]
        assert network["allowAllUnixSockets"] is True
        assert network["allowLocalBinding"] is True
        assert network["httpProxyPort"] == 8080
        assert network["socksProxyPort"] == 1080

    def test_network_config_partial_keys(self, gen: ClaudeGenerator) -> None:
        """US1: Only present pass-through keys appear in output."""
        config = AppConfig(network_config={"allowLocalBinding": True})
        output = json.loads(gen.generate([], config))
        network = output["sandbox"]["network"]
        assert network["allowLocalBinding"] is True
        assert "allowUnixSockets" not in network
        assert "httpProxyPort" not in network

    def test_network_config_empty_omits_keys(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """US2: When no network_config keys present, sandbox.network has only
        the owned host lists and the fixed strictAllowlist."""
        output = json.loads(gen.generate([], config))
        network = output["sandbox"]["network"]
        assert sorted(network.keys()) == [
            "allowedDomains",
            "deniedDomains",
            "strictAllowlist",
        ]

    def test_network_config_coexists_with_domains(self, gen: ClaudeGenerator) -> None:
        """Pass-through keys and allowedDomains coexist in sandbox.network."""
        config = AppConfig(
            network_config={"allowLocalBinding": True, "httpProxyPort": 8080}
        )
        rules = [
            SecurityRule(Scope.NETWORK, Action.ALLOW, "github.com", Source.SRT_NETWORK),
        ]
        output = json.loads(gen.generate(rules, config))
        network = output["sandbox"]["network"]
        assert network["allowedDomains"] == ["github.com"]
        assert network["allowLocalBinding"] is True
        assert network["httpProxyPort"] == 8080


class TestFilesystemConfig:
    """US1: Filesystem sandbox config in generated output.

    denyRead/denyWrite are emitted as managed-empty lists: every canonical
    deny path is already carried by the Read/Edit permission deny rules,
    which Claude Code merges into the OS sandbox profile with identical
    anchoring (documented, and probe-verified on 2.1.220 for tilde literals,
    //-absolutes, relative globs, and move-protection). Emitting the paths
    here too duplicated the Seatbelt clause expansion past ARG_MAX (E2BIG).
    """

    def test_all_path_lists_are_managed_empty(self, gen: ClaudeGenerator) -> None:
        """ADR 0002: allowWrite travels as Edit allow rules, not as a raw path.

        A relative sandbox.filesystem entry anchors at the settings-file root,
        so "." in ~/.claude/settings.json granted ~/.claude, not the project.
        """
        config = AppConfig(
            filesystem_config={
                "allowWrite": [".", "/tmp"],
                "denyWrite": ["**/.env", "**/*.pem", "/etc/ssl/certs", "~/.netrc"],
                "denyRead": ["~/.ssh", "~/.aws", "~/.rsenv/vaults/*/envs"],
            }
        )
        output = json.loads(gen.generate([], config))
        fs = output["sandbox"]["filesystem"]
        assert fs["allowWrite"] == []
        assert fs["denyWrite"] == []
        assert fs["denyRead"] == []

    def test_partial_filesystem_config(self, gen: ClaudeGenerator) -> None:
        """denyRead-only config still yields all three managed empty lists."""
        config = AppConfig(filesystem_config={"denyRead": ["~/.ssh"]})
        output = json.loads(gen.generate([], config))
        fs = output["sandbox"]["filesystem"]
        assert fs["denyRead"] == []
        assert fs["denyWrite"] == []
        assert fs["allowWrite"] == []

    def test_empty_filesystem_config_still_emits_managed_section(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """Section is always present so stale path lists in targets get cleared."""
        output = json.loads(gen.generate([], config))
        fs = output["sandbox"]["filesystem"]
        assert fs == {"denyRead": [], "denyWrite": [], "allowWrite": []}

    def test_filesystem_coexists_with_network(self, gen: ClaudeGenerator) -> None:
        """Filesystem and network sections coexist in sandbox."""
        config = AppConfig(
            network_config={"allowLocalBinding": True},
            filesystem_config={"denyRead": ["~/.ssh"]},
        )
        rules = [
            SecurityRule(Scope.NETWORK, Action.ALLOW, "github.com", Source.SRT_NETWORK),
        ]
        output = json.loads(gen.generate(rules, config))
        assert output["sandbox"]["network"]["allowLocalBinding"] is True
        assert output["sandbox"]["filesystem"]["denyRead"] == []

    def test_unknown_filesystem_keys_pass_through(self, gen: ClaudeGenerator) -> None:
        """Future filesystem keys (e.g. allowRead) are preserved verbatim."""
        config = AppConfig(filesystem_config={"allowRead": ["~/x"]})
        output = json.loads(gen.generate([], config))
        fs = output["sandbox"]["filesystem"]
        assert fs["allowRead"] == ["~/x"]
        assert fs["denyRead"] == []
        assert fs["denyWrite"] == []


class TestSandboxConfig:
    """US2: Top-level sandbox keys in generated output."""

    def test_all_four_keys_in_output(self, gen: ClaudeGenerator) -> None:
        """All 4 top-level sandbox keys appear in output."""
        config = AppConfig(
            sandbox_config={
                "enabled": True,
                "enableWeakerNetworkIsolation": True,
                "enableWeakerNestedSandbox": False,
                "ignoreViolations": {"*": ["/usr/bin"]},
            }
        )
        output = json.loads(gen.generate([], config))
        sandbox = output["sandbox"]
        assert sandbox["enabled"] is True
        assert sandbox["enableWeakerNetworkIsolation"] is True
        assert sandbox["enableWeakerNestedSandbox"] is False
        assert sandbox["ignoreViolations"] == {"*": ["/usr/bin"]}

    def test_partial_sandbox_config(self, gen: ClaudeGenerator) -> None:
        """Only present sandbox keys appear in output."""
        config = AppConfig(sandbox_config={"enabled": True})
        output = json.loads(gen.generate([], config))
        sandbox = output["sandbox"]
        assert sandbox["enabled"] is True
        assert "enableWeakerNetworkIsolation" not in sandbox
        assert "ignoreViolations" not in sandbox

    def test_sandbox_is_enabled_even_if_the_policy_does_not_say_so(
        self, gen: ClaudeGenerator
    ) -> None:
        """ADR 0010: Claude treats an absent key as off, so a canonical srt
        document without `enabled` must not leave the sandbox off."""
        output = json.loads(gen.generate([], AppConfig(sandbox_config={})))
        assert output["sandbox"]["enabled"] is True

    def test_commands_may_not_be_retried_outside_the_sandbox(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        output = json.loads(gen.generate([], config))
        assert output["sandbox"]["allowUnsandboxedCommands"] is False

    def test_a_sandbox_that_cannot_start_fails_closed(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """ADR 0010 decision 5: Claude's default is fail-open: commands run
        unsandboxed when the sandbox cannot start."""
        output = json.loads(gen.generate([], config))
        assert output["sandbox"]["failIfUnavailable"] is True

    def test_a_disabled_canonical_sandbox_is_refused(
        self, gen: ClaudeGenerator
    ) -> None:
        """ADR 0010: like Codex and Copilot, never generate without a sandbox."""
        config = AppConfig(sandbox_config={"enabled": False})
        with pytest.raises(ValueError, match="sandbox is disabled.*Claude"):
            gen.generate([], config)

    def test_a_write_restores_the_posture_and_keeps_claude_only_keys(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        target = tmp_path / "settings.json"
        target.write_text(
            json.dumps(
                {
                    "sandbox": {
                        "enabled": False,
                        "allowUnsandboxedCommands": True,
                        "failIfUnavailable": False,
                        "autoAllowBashIfSandboxed": True,
                        "excludedCommands": ["docker"],
                        "network": {
                            "strictAllowlist": False,
                            "deniedDomains": ["stale.example"],
                        },
                    }
                }
            )
        )

        merged = selective_merge(target, json.loads(gen.generate([], config)))

        assert merged["sandbox"]["enabled"] is True
        assert merged["sandbox"]["allowUnsandboxedCommands"] is False
        assert merged["sandbox"]["failIfUnavailable"] is True
        assert merged["sandbox"]["network"]["strictAllowlist"] is True
        assert merged["sandbox"]["network"]["deniedDomains"] == []
        assert merged["sandbox"]["autoAllowBashIfSandboxed"] is True
        assert merged["sandbox"]["excludedCommands"] == ["docker"]

    def test_empty_ignore_violations_preserved(self, gen: ClaudeGenerator) -> None:
        """ignoreViolations: {} is preserved in output."""
        config = AppConfig(sandbox_config={"ignoreViolations": {}})
        output = json.loads(gen.generate([], config))
        assert output["sandbox"]["ignoreViolations"] == {}


class TestSelectiveMerge:
    """FR-018: Selective merge for Claude settings.json."""

    def test_unmanaged_top_level_keys_are_kept(self, tmp_path: Path) -> None:
        target = tmp_path / "settings.json"
        target.write_text(json.dumps({"permissions": {"deny": []}, "theme": "light"}))
        generated = {
            "permissions": {"deny": ["Bash(rm)"], "allow": [], "ask": []},
            "sandbox": {},
        }
        result = selective_merge(target, generated)
        assert result["theme"] == "light"
        assert result["permissions"]["deny"] == ["Bash(rm)"]

    def test_sandbox_toplevel_keys_merged(self, tmp_path: Path) -> None:
        """US4: Top-level sandbox keys merged via update, Claude-only keys preserved."""
        existing = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {
                "enabled": False,
                "autoAllowBashIfSandboxed": True,
                "excludedCommands": ["docker"],
                "network": {"allowedDomains": []},
            },
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {
                "network": {"allowedDomains": []},
                "enabled": True,
                "enableWeakerNetworkIsolation": True,
            },
        }
        result = selective_merge(target, generated)
        sandbox = result["sandbox"]
        # Generated keys updated
        assert sandbox["enabled"] is True
        assert sandbox["enableWeakerNetworkIsolation"] is True
        # Claude-only keys preserved
        assert sandbox["autoAllowBashIfSandboxed"] is True
        assert sandbox["excludedCommands"] == ["docker"]

    def test_stale_deny_lists_cleared_by_merge(self, tmp_path: Path) -> None:
        """Populated deny lists in an existing target are cleared to [].

        Without this, a target written by an older twsrt would keep its
        denyRead/denyWrite forever and the E2BIG profile duplication would
        silently return. Unmanaged filesystem keys must survive.
        """
        existing = {
            "permissions": {"deny": [], "allow": []},
            "sandbox": {
                "filesystem": {
                    "denyRead": ["~/.ssh", "~/.aws"],
                    "denyWrite": ["**/.env"],
                    "allowWrite": ["."],
                    "customKey": ["kept"],
                }
            },
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {"deny": ["Read(~/.ssh)"], "allow": [], "ask": []},
            "sandbox": {
                "network": {"allowedDomains": []},
                "filesystem": {"allowWrite": ["."], "denyRead": [], "denyWrite": []},
            },
        }
        result = selective_merge(target, generated)
        fs = result["sandbox"]["filesystem"]
        assert fs["denyRead"] == []
        assert fs["denyWrite"] == []
        assert fs["allowWrite"] == ["."]
        assert fs["customKey"] == ["kept"]

    def test_deny_fully_replaced(self, tmp_path: Path) -> None:
        existing = {
            "permissions": {
                "deny": ["Bash(old:*)", "Read(**/.old/**)"],
                "ask": [],
                "allow": [],
            }
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {
                "deny": ["Bash(rm)", "Bash(rm *)"],
                "ask": [],
                "allow": [],
            },
            "sandbox": {"network": {"allowedDomains": []}},
        }
        result = selective_merge(target, generated)
        assert result["permissions"]["deny"] == ["Bash(rm)", "Bash(rm *)"]

    def test_ask_fully_replaced(self, tmp_path: Path) -> None:
        existing = {
            "permissions": {
                "deny": [],
                "ask": ["Bash(old)", "Bash(old:*)"],
                "allow": [],
            }
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {
                "deny": [],
                "ask": ["Bash(git push)", "Bash(git push *)"],
                "allow": [],
            },
            "sandbox": {"network": {"allowedDomains": []}},
        }
        result = selective_merge(target, generated)
        assert result["permissions"]["ask"] == ["Bash(git push)", "Bash(git push *)"]

    def test_allow_preserves_blanket_allows(self, tmp_path: Path) -> None:
        """Blanket tool allows (Read, Glob, etc.) must be preserved."""
        existing = {
            "permissions": {
                "deny": [],
                "ask": [],
                "allow": [
                    "Read",
                    "Glob",
                    "Grep",
                    "LS",
                    "Task",
                    "WebSearch",
                    "WebFetch(domain:old.com)",
                ],
            }
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {
                "deny": [],
                "ask": [],
                "allow": ["WebFetch(domain:github.com)"],
            },
            "sandbox": {"network": {"allowedDomains": ["github.com"]}},
        }
        result = selective_merge(target, generated)
        allow = result["permissions"]["allow"]
        # Blanket allows preserved
        assert "Read" in allow
        assert "Glob" in allow
        assert "Grep" in allow
        assert "LS" in allow
        assert "Task" in allow
        assert "WebSearch" in allow
        # Old WebFetch replaced, new one present
        assert "WebFetch(domain:old.com)" not in allow
        assert "WebFetch(domain:github.com)" in allow

    def test_allow_preserves_mcp_allows(self, tmp_path: Path) -> None:
        """mcp__ prefixed allows must be preserved."""
        existing = {
            "permissions": {
                "deny": [],
                "ask": [],
                "allow": [
                    "mcp__memory__store",
                    "mcp__github__search",
                    "WebFetch(domain:old.com)",
                ],
            }
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {
                "deny": [],
                "ask": [],
                "allow": ["WebFetch(domain:github.com)"],
            },
            "sandbox": {"network": {"allowedDomains": []}},
        }
        result = selective_merge(target, generated)
        allow = result["permissions"]["allow"]
        assert "mcp__memory__store" in allow
        assert "mcp__github__search" in allow

    def test_allow_preserves_project_specific(self, tmp_path: Path) -> None:
        """Project-specific allows like Bash(./gradlew:*) must be preserved."""
        existing = {
            "permissions": {
                "deny": [],
                "ask": [],
                "allow": [
                    "Bash(./gradlew:*)",
                    "WebFetch(domain:old.com)",
                ],
            }
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {
                "deny": [],
                "ask": [],
                "allow": ["WebFetch(domain:github.com)"],
            },
            "sandbox": {"network": {"allowedDomains": []}},
        }
        result = selective_merge(target, generated)
        allow = result["permissions"]["allow"]
        assert "Bash(./gradlew:*)" in allow

    def test_sandbox_network_domains_replaced(self, tmp_path: Path) -> None:
        """Generated allowedDomains replace existing ones."""
        existing = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {"network": {"allowedDomains": ["old.com"]}},
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {"network": {"allowedDomains": ["github.com", "pypi.org"]}},
        }
        result = selective_merge(target, generated)
        assert result["sandbox"]["network"]["allowedDomains"] == [
            "github.com",
            "pypi.org",
        ]

    def test_sandbox_network_preserves_unmanaged_keys(self, tmp_path: Path) -> None:
        """US1/T009: dict.update() merge preserves unmanaged keys like allowManagedDomainsOnly."""
        existing = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {
                "network": {
                    "allowedDomains": ["old.com"],
                    "allowManagedDomainsOnly": True,
                }
            },
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {"network": {"allowedDomains": ["github.com"]}},
        }
        result = selective_merge(target, generated)
        # Generated keys updated
        assert result["sandbox"]["network"]["allowedDomains"] == ["github.com"]
        # Unmanaged key preserved (not wiped by full replacement)
        assert result["sandbox"]["network"]["allowManagedDomainsOnly"] is True

    def test_sandbox_network_config_keys_merged(self, tmp_path: Path) -> None:
        """Pass-through network config keys are merged into sandbox.network."""
        existing = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {
                "network": {
                    "allowedDomains": ["old.com"],
                    "allowManagedDomainsOnly": True,
                }
            },
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {
                "network": {
                    "allowedDomains": ["github.com"],
                    "allowLocalBinding": True,
                    "httpProxyPort": 8080,
                }
            },
        }
        result = selective_merge(target, generated)
        network = result["sandbox"]["network"]
        assert network["allowedDomains"] == ["github.com"]
        assert network["allowLocalBinding"] is True
        assert network["httpProxyPort"] == 8080
        assert network["allowManagedDomainsOnly"] is True

    def test_hooks_preserved(self, tmp_path: Path) -> None:
        existing = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "hooks": {"PreToolUse": [{"matcher": "Bash"}]},
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {"deny": ["Bash(rm:*)"], "ask": [], "allow": []},
            "sandbox": {"network": {"allowedDomains": []}},
        }
        result = selective_merge(target, generated)
        assert result["hooks"] == {"PreToolUse": [{"matcher": "Bash"}]}

    def test_additional_directories_preserved(self, tmp_path: Path) -> None:
        existing = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "additionalDirectories": ["/tmp/extra"],
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {"network": {"allowedDomains": []}},
        }
        result = selective_merge(target, generated)
        assert result["additionalDirectories"] == ["/tmp/extra"]

    def test_sandbox_excludedcommands_preserved(self, tmp_path: Path) -> None:
        """US4: Claude-only sandbox.excludedCommands preserved during merge."""
        existing = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {
                "excludedCommands": ["docker"],
                "network": {"allowedDomains": ["old.com"]},
            },
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {"network": {"allowedDomains": ["github.com"]}},
        }
        result = selective_merge(target, generated)
        assert result["sandbox"]["excludedCommands"] == ["docker"]

    def test_sandbox_autoallowbash_preserved(self, tmp_path: Path) -> None:
        """US4: Claude-only sandbox.autoAllowBashIfSandboxed preserved during merge."""
        existing = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {
                "autoAllowBashIfSandboxed": True,
                "network": {"allowedDomains": []},
            },
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {"network": {"allowedDomains": ["github.com"]}},
        }
        result = selective_merge(target, generated)
        assert result["sandbox"]["autoAllowBashIfSandboxed"] is True

    def test_sandbox_allowunsandboxed_preserved(self, tmp_path: Path) -> None:
        """US4: Claude-only sandbox.allowUnsandboxedCommands preserved during merge."""
        existing = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {
                "allowUnsandboxedCommands": False,
                "network": {"allowedDomains": []},
            },
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {"network": {"allowedDomains": []}},
        }
        result = selective_merge(target, generated)
        assert result["sandbox"]["allowUnsandboxedCommands"] is False

    def test_sandbox_filesystem_key_by_key_merge(self, tmp_path: Path) -> None:
        """US4: sandbox.filesystem merged key-by-key, preserving unmanaged keys."""
        existing = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {
                "network": {"allowedDomains": []},
                "filesystem": {
                    "allowWrite": ["/old"],
                    "customKey": "preserved",
                },
            },
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {
                "network": {"allowedDomains": []},
                "filesystem": {
                    "allowWrite": ["/new"],
                    "denyRead": ["~/.ssh"],
                },
            },
        }
        result = selective_merge(target, generated)
        fs = result["sandbox"]["filesystem"]
        assert fs["allowWrite"] == ["/new"]
        assert fs["denyRead"] == ["~/.ssh"]
        assert fs["customKey"] == "preserved"


def test_read_and_write_deny_on_one_path_emit_each_rule_once(
    gen: ClaudeGenerator, config: AppConfig
) -> None:
    # The compiler implies denyWrite for every denyRead, so both rules arrive
    # for the same path; the Edit deny must not be duplicated.
    rules = [
        SecurityRule(Scope.READ, Action.DENY, "**/.env", Source.SRT_FILESYSTEM),
        SecurityRule(Scope.WRITE, Action.DENY, "**/.env", Source.SRT_FILESYSTEM),
    ]

    deny = json.loads(gen.generate(rules, config))["permissions"]["deny"]

    assert deny.count("Edit(**/.env)") == 1
    assert deny.count("Read(**/.env)") == 1


class TestAllowWriteAsEditAllowRules:
    """ADR 0002: allowWrite → Edit(...) allow rules (route A, anchors at cwd)."""

    def test_absolute_directory_gets_double_slash_bare_and_recursive(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        cache = tmp_path / "cache"
        cache.mkdir()
        rules = [
            SecurityRule(Scope.WRITE, Action.ALLOW, str(cache), Source.SRT_FILESYSTEM)
        ]

        allow = json.loads(gen.generate(rules, config))["permissions"]["allow"]

        assert f"Edit(/{cache})" in allow
        assert f"Edit(/{cache}/**)" in allow

    def test_home_directory_keeps_tilde(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        rules = [
            SecurityRule(Scope.WRITE, Action.ALLOW, "~/.gradle", Source.SRT_FILESYSTEM)
        ]

        allow = json.loads(gen.generate(rules, config))["permissions"]["allow"]

        assert "Edit(~/.gradle)" in allow
        assert "Edit(~/.gradle/**)" in allow

    def test_relative_entry_stays_relative_so_it_anchors_at_the_launch_cwd(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        rules = [
            SecurityRule(Scope.WRITE, Action.ALLOW, ".", Source.SRT_FILESYSTEM),
            SecurityRule(Scope.WRITE, Action.ALLOW, ".git", Source.SRT_FILESYSTEM),
        ]

        allow = json.loads(gen.generate(rules, config))["permissions"]["allow"]

        assert "Edit(.)" in allow
        assert "Edit(./**)" in allow
        assert "Edit(.git)" in allow
        assert "Edit(.git/**)" in allow

    def test_glob_entry_is_emitted_bare_only(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        rules = [
            SecurityRule(
                Scope.WRITE, Action.ALLOW, "~/.cache/*/x", Source.SRT_FILESYSTEM
            )
        ]

        allow = json.loads(gen.generate(rules, config))["permissions"]["allow"]

        assert allow == ["Edit(~/.cache/*/x)"]

    def test_overlapping_deny_is_still_emitted_so_deny_wins_at_runtime(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        rules = [
            SecurityRule(Scope.WRITE, Action.ALLOW, ".", Source.SRT_FILESYSTEM),
            SecurityRule(Scope.WRITE, Action.DENY, "./xxx/x.md", Source.SRT_FILESYSTEM),
        ]

        output = json.loads(gen.generate(rules, config))

        assert "Edit(.)" in output["permissions"]["allow"]
        assert "Edit(./xxx/x.md)" in output["permissions"]["deny"]


class TestEditAllowOwnership:
    """ADR 0002: twsrt owns every Edit(...) allow entry in its Claude target."""

    def test_regenerate_replaces_stale_edit_allows_and_keeps_other_allows(
        self, tmp_path: Path
    ) -> None:
        target = tmp_path / "settings.json"
        target.write_text(
            json.dumps(
                {
                    "permissions": {
                        "allow": [
                            "Edit(~/old-grant)",
                            "Bash(git status)",
                            "mcp__server__tool",
                            "WebFetch(domain:old.example)",
                        ]
                    }
                }
            )
        )
        generated = {
            "permissions": {
                "deny": [],
                "allow": ["Edit(.)", "Edit(./**)"],
                "ask": [],
            },
            "sandbox": {},
        }

        result = selective_merge(target, generated)

        assert result["permissions"]["allow"] == [
            "Bash(git status)",
            "mcp__server__tool",
            "Edit(.)",
            "Edit(./**)",
        ]

    def test_regenerate_clears_a_stale_raw_allow_write_list(
        self, gen: ClaudeGenerator, tmp_path: Path
    ) -> None:
        # The live bug: "." and ".git" in sandbox.filesystem.allowWrite of the
        # user settings granted ~/.claude and ~/.claude/.git.
        target = tmp_path / "settings.json"
        target.write_text(
            json.dumps({"sandbox": {"filesystem": {"allowWrite": [".", ".git"]}}})
        )
        generated = json.loads(
            gen.generate([], AppConfig(filesystem_config={"allowWrite": [".", ".git"]}))
        )

        result = selective_merge(target, generated)

        assert result["sandbox"]["filesystem"]["allowWrite"] == []


class TestEditAllowDiff:
    def test_missing_and_stale_edit_allows_are_drift(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        rules = [SecurityRule(Scope.WRITE, Action.ALLOW, ".", Source.SRT_FILESYSTEM)]
        target = tmp_path / "settings.json"
        generated = json.loads(gen.generate(rules, config))
        generated["permissions"]["allow"] = [
            "Edit(./**)",
            "Edit(~/stale)",
            "Bash(ls)",
        ]
        target.write_text(json.dumps(generated))

        result = gen.diff(rules, target, config)

        assert "Edit(.)" in result.missing
        assert "Edit(~/stale)" in result.extra
        assert "Bash(ls)" not in result.extra


class TestOwnedSandboxKeysFollowThePolicy:
    """ADR 0010: the profile alone decides the output, also when it drops a key."""

    def test_a_loosening_the_policy_no_longer_has_is_removed(
        self, gen: ClaudeGenerator, tmp_path: Path
    ) -> None:
        loose = AppConfig(
            network_config={
                "allowUnixSockets": ["/var/run/docker.sock"],
                "allowAllUnixSockets": True,
                "allowLocalBinding": True,
                "allowMachLookup": ["com.apple.x"],
                "httpProxyPort": 8080,
                "socksProxyPort": 1080,
            },
            sandbox_config={
                "enableWeakerNetworkIsolation": True,
                "enableWeakerNestedSandbox": True,
                "ignoreViolations": {"*": ["/usr/bin"]},
            },
        )
        strict = AppConfig()
        target = tmp_path / "settings.json"
        target.write_text(gen.generate([], loose))

        merged = selective_merge(target, json.loads(gen.generate([], strict)))

        assert merged["sandbox"] == json.loads(gen.generate([], strict))["sandbox"]

    def test_diff_is_clean_after_writing_a_stricter_profile(
        self, gen: ClaudeGenerator, tmp_path: Path
    ) -> None:
        loose = AppConfig(
            network_config={"allowAllUnixSockets": True},
            sandbox_config={"enableWeakerNestedSandbox": True},
        )
        strict = AppConfig()
        target = tmp_path / "settings.json"
        target.write_text(gen.generate([], loose))

        merged = selective_merge(target, json.loads(gen.generate([], strict)))
        target.write_text(json.dumps(merged))

        result = gen.diff([], target, strict)
        assert result.matched, (result.missing, result.extra)


class TestFixedNetworkPostureDiff:
    """ADR 0010 decision 5, FR-006: fixed posture and denied hosts are owned,
    so changes are drift."""

    def test_a_relaxed_posture_is_drift(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        settings = json.loads(gen.generate([], config))
        settings["sandbox"]["failIfUnavailable"] = False
        settings["sandbox"]["network"]["strictAllowlist"] = False
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(settings))

        result = gen.diff([], target, config)

        assert "sandbox.config:failIfUnavailable" in result.missing
        assert "network.config:strictAllowlist" in result.missing
        assert not result.matched

    def test_missing_and_stale_denied_hosts_are_drift(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        rules = [
            SecurityRule(Scope.NETWORK, Action.DENY, "evil.com", Source.SRT_NETWORK),
        ]
        settings = json.loads(gen.generate(rules, config))
        settings["sandbox"]["network"]["deniedDomains"] = ["stale.example"]
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(settings))

        result = gen.diff(rules, target, config)

        assert "network.denied:evil.com" in result.missing
        assert "network.denied:stale.example" in result.extra


class TestDroppedDeniedHostsAreWarned:
    """Lossy goes fail-safe and is warned: hosts denied only by hand in
    settings.json lose their deny on the next merge, which widens egress."""

    def test_a_hand_denied_host_outside_the_policy_is_named(
        self, gen: ClaudeGenerator, tmp_path: Path
    ) -> None:
        target = tmp_path / "settings.json"
        target.write_text(
            json.dumps(
                {
                    "sandbox": {
                        "network": {"deniedDomains": ["tracker.example", "evil.com"]}
                    }
                }
            )
        )
        config = AppConfig(claude_settings_path=target)
        rules = [
            SecurityRule(Scope.NETWORK, Action.DENY, "evil.com", Source.SRT_NETWORK),
        ]

        warnings = gen.compatibility_warnings(rules, config)

        assert len(warnings) == 1
        assert "tracker.example" in warnings[0]
        assert "evil.com" not in warnings[0]
        assert "deniedDomains" in warnings[0]

    def test_denied_hosts_the_policy_keeps_are_not_warned(
        self, gen: ClaudeGenerator, tmp_path: Path
    ) -> None:
        target = tmp_path / "settings.json"
        target.write_text(
            json.dumps({"sandbox": {"network": {"deniedDomains": ["evil.com"]}}})
        )
        config = AppConfig(claude_settings_path=target)
        rules = [
            SecurityRule(Scope.NETWORK, Action.DENY, "evil.com", Source.SRT_NETWORK),
        ]

        assert gen.compatibility_warnings(rules, config) == []

    def test_a_missing_settings_file_is_not_warned(
        self, gen: ClaudeGenerator, tmp_path: Path
    ) -> None:
        config = AppConfig(claude_settings_path=tmp_path / "settings.json")

        assert gen.compatibility_warnings([], config) == []


class TestMalformedSettingsSections:
    """A settings file twsrt cannot merge is one error line, not a traceback."""

    @pytest.mark.parametrize(
        ("document", "key"),
        [
            ({"permissions": None}, "permissions"),
            ({"permissions": {"allow": None}}, "permissions.allow"),
            ({"permissions": {"deny": "Bash(rm)"}}, "permissions.deny"),
            ({"permissions": {"ask": [{}]}}, "permissions.ask"),
            ({"sandbox": None}, "sandbox"),
            ({"sandbox": []}, "sandbox"),
            ({"sandbox": {"network": None}}, "sandbox.network"),
            (
                {"sandbox": {"network": {"allowedDomains": None}}},
                "sandbox.network.allowedDomains",
            ),
            (
                {"sandbox": {"network": {"deniedDomains": "evil.com"}}},
                "sandbox.network.deniedDomains",
            ),
            (
                {"sandbox": {"network": {"deniedDomains": [["evil.com"]]}}},
                "sandbox.network.deniedDomains",
            ),
            ({"sandbox": {"filesystem": True}}, "sandbox.filesystem"),
        ],
    )
    def test_merge_and_diff_name_the_file_and_the_key(
        self,
        gen: ClaudeGenerator,
        config: AppConfig,
        tmp_path: Path,
        document: dict,
        key: str,
    ) -> None:
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(document))
        generated = json.loads(gen.generate([], config))

        with pytest.raises(ValueError, match=rf"settings\.json: {key} must be"):
            selective_merge(target, generated)
        with pytest.raises(ValueError, match=rf"settings\.json: {key} must be"):
            gen.diff([], target, config)
