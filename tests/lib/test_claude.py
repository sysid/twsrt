"""Tests for Claude Code generation — rule mapping and selective merge."""

import json
import sys
from pathlib import Path

import pytest

from twsrt.lib.claude import ClaudeGenerator, selective_merge
from tests.lib.policies import policy
from twsrt.lib.models import AppConfig


@pytest.fixture
def gen() -> ClaudeGenerator:
    return ClaudeGenerator()


@pytest.fixture
def config() -> AppConfig:
    return AppConfig()


class TestClaudeGeneration:
    """Translation: policy concepts → Claude permission entries."""

    def test_deny_read_directory_generates_bare_and_recursive(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        """FR-006: denyRead on a directory generates bare + recursive deny."""
        aws_dir = tmp_path / ".aws"
        aws_dir.mkdir()
        pol = policy(
            {
                "filesystem": {
                    "read": {
                        "deny": [str(aws_dir)],
                    },
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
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
        pol = policy(
            {
                "filesystem": {
                    "read": {
                        "deny": [str(netrc)],
                    },
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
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
        pol = policy(
            {
                "filesystem": {
                    "read": {
                        "deny": ["**/.aws"],
                    },
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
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
        pol = policy(
            {
                "filesystem": {
                    "read": {
                        "deny": [str(nonexistent)],
                    },
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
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
        pol = policy(
            {
                "filesystem": {
                    "write": {
                        "deny": ["/System/Library/Keychains"],
                    },
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
        deny = output["permissions"]["deny"]
        assert "Edit(//System/Library/Keychains)" in deny
        assert "Edit(/System/Library/Keychains)" not in deny

    def test_double_slash_pattern_is_rejected_by_the_policy(self) -> None:
        """FR-029: '//' is Claude rule syntax, not a policy path; the policy
        rejects it, so the generator never sees a pre-anchored pattern."""
        with pytest.raises(ValueError, match="one /"):
            policy({"filesystem": {"write": {"deny": ["//etc/hosts"]}}})

    def test_trailing_slash_absolute_pattern(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        """Trailing slash is preserved on the bare rule but stripped before /**."""
        certs = tmp_path / "certs"
        certs.mkdir()
        pol = policy(
            {
                "filesystem": {
                    "write": {
                        "deny": ["/etc/ssl/certs/"],
                    },
                    "read": {
                        "deny": [f"{certs}/"],
                    },
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
        deny = output["permissions"]["deny"]
        assert "Edit(//etc/ssl/certs/)" in deny
        assert f"Read(/{certs}/)" in deny
        assert f"Read(/{certs}/**)" in deny
        assert f"Read(/{certs}//**)" not in deny

    def test_tilde_glob_and_relative_patterns_unchanged(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """Only absolute patterns are re-anchored; ~, globs, and relative stay verbatim."""
        pol = policy(
            {
                "filesystem": {
                    "read": {
                        "deny": ["~/.ssh"],
                    },
                    "write": {
                        "deny": ["**/.env", ".git/config"],
                    },
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
        deny = output["permissions"]["deny"]
        assert "Read(~/.ssh)" in deny
        assert "Edit(**/.env)" in deny
        assert "Edit(.git/config)" in deny
        assert "Edit(/**/.env)" not in deny

    def test_deny_write_generates_write_tools(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """FR-007: denyWrite generates Edit deny only (Edit covers all file-editing tools)."""
        pol = policy(
            {
                "filesystem": {
                    "write": {
                        "deny": ["**/.env"],
                    },
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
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
        pol = policy(
            {
                "filesystem": {
                    "read": {
                        "deny": ["**/.aws"],
                    },
                    "write": {
                        "deny": ["**/.env"],
                    },
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
        deny = output["permissions"]["deny"]
        assert [entry for entry in deny if entry.startswith("Write(")] == []

    def test_allow_write_no_output(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """FR-008: allowWrite produces no Claude output (SRT enforces OS-level)."""
        pol = policy(
            {
                "filesystem": {
                    "write": {
                        "allow": [".", "/tmp"],
                    },
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
        # allow should not contain any allowWrite-derived entries
        allow = output["permissions"].get("allow", [])
        assert "Write(.)" not in allow
        assert "Write(/tmp)" not in allow

    def test_allowed_domains_generate_webfetch_and_network(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """FR-009: allowedDomains → WebFetch in allow + sandbox.network."""
        pol = policy(
            {
                "network": {
                    "allow": ["github.com", "pypi.org"],
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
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
        pol = policy(
            {
                "commands": {
                    "deny": ["rm"],
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
        deny = output["permissions"]["deny"]
        assert "Bash(rm)" in deny
        assert "Bash(rm *)" in deny

    def test_bash_ask_generates_bash_ask(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """FR-011: Bash ask → Bash(cmd) + Bash(cmd *) in ask."""
        pol = policy(
            {
                "commands": {
                    "ask": ["git push"],
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
        ask = output["permissions"]["ask"]
        assert "Bash(git push)" in ask
        assert "Bash(git push *)" in ask

    def test_deny_read_and_deny_write_overlap(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """denyRead+denyWrite on same path: all applicable tools denied."""
        pol = policy(
            {
                "filesystem": {
                    "read": {
                        "deny": ["**/.env"],
                    },
                    "write": {
                        "deny": ["**/.env"],
                    },
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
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
        pol = policy(
            {
                "network": {
                    "deny": ["evil.com", "*.tracker.net"],
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
        deny = output["permissions"]["deny"]
        assert "WebFetch(domain:evil.com)" in deny
        assert "WebFetch(domain:*.tracker.net)" in deny

    def test_denied_domains_not_in_allow(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """NETWORK/DENY must NOT appear in permissions.allow."""
        pol = policy(
            {
                "network": {
                    "deny": ["evil.com"],
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
        allow = output["permissions"]["allow"]
        assert "WebFetch(domain:evil.com)" not in allow

    def test_denied_domains_reach_the_sandbox_proxy(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """FR-006: WebFetch deny rules cover only the WebFetch tool; sandboxed
        commands are checked against sandbox.network.deniedDomains, which
        beats a wildcard allow such as *.tracker.net."""
        pol = policy(
            {
                "network": {
                    "allow": ["*.tracker.net"],
                    "deny": ["bad.tracker.net"],
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
        assert output["sandbox"]["network"]["deniedDomains"] == ["bad.tracker.net"]

    def test_unlisted_hosts_are_denied_instead_of_prompted(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """ADR 0010 decision 5: without strictAllowlist Claude hands a host outside
        allowedDomains to the permission mode, and bypass mode allows it. srt
        intent is that an unlisted host is denied."""
        output = json.loads(gen.generate(policy(), config))
        assert output["sandbox"]["network"]["strictAllowlist"] is True

    def test_denied_domains_not_in_allowed_domains(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """NETWORK/DENY must NOT add to sandbox.network.allowedDomains."""
        pol = policy(
            {
                "network": {
                    "deny": ["evil.com"],
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
        domains = output["sandbox"]["network"]["allowedDomains"]
        assert "evil.com" not in domains

    def test_empty_rules_generate_empty_sections(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        output = json.loads(gen.generate(policy(), config))
        assert output["permissions"]["deny"] == []
        assert output["permissions"]["ask"] == []
        assert output["permissions"]["allow"] == []
        assert output["sandbox"]["network"]["allowedDomains"] == []
        assert output["sandbox"]["network"]["deniedDomains"] == []

    def test_network_switches_and_extension_keys_in_sandbox_output(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """Core network switches and allowlisted extension keys reach sandbox.network."""
        pol = policy(
            {
                "network": {
                    "unixSockets": ["/var/run/docker.sock"],
                    "allUnixSockets": True,
                    "localBinding": True,
                },
                "extensions": {
                    "claude": {
                        "sandbox": {
                            "network": {"httpProxyPort": 8080, "socksProxyPort": 1080}
                        }
                    }
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
        network = output["sandbox"]["network"]
        assert network["allowUnixSockets"] == ["/var/run/docker.sock"]
        assert network["allowAllUnixSockets"] is True
        assert network["allowLocalBinding"] is True
        assert network["httpProxyPort"] == 8080
        assert network["socksProxyPort"] == 1080

    def test_network_config_partial_keys(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """Only keys the policy sets appear in output."""
        pol = policy({"network": {"localBinding": True}})
        output = json.loads(gen.generate(pol, config))
        network = output["sandbox"]["network"]
        assert network["allowLocalBinding"] is True
        assert "allowUnixSockets" not in network
        assert "httpProxyPort" not in network

    def test_network_config_empty_omits_keys(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """US2: When no network_config keys present, sandbox.network has only
        the owned host lists and the fixed strictAllowlist."""
        output = json.loads(gen.generate(policy(), config))
        network = output["sandbox"]["network"]
        assert sorted(network.keys()) == [
            "allowedDomains",
            "deniedDomains",
            "strictAllowlist",
        ]

    def test_network_config_coexists_with_domains(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """Network switches and allowedDomains coexist in sandbox.network."""
        pol = policy(
            {
                "network": {"allow": ["github.com"], "localBinding": True},
                "extensions": {
                    "claude": {"sandbox": {"network": {"httpProxyPort": 8080}}}
                },
            }
        )
        output = json.loads(gen.generate(pol, config))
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

    def test_all_path_lists_are_managed_empty(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """ADR 0002: allowWrite travels as Edit allow rules, not as a raw path.

        A relative sandbox.filesystem entry anchors at the settings-file root,
        so "." in ~/.claude/settings.json granted ~/.claude, not the project.
        """
        pol = policy(
            {
                "filesystem": {
                    "write": {
                        "allow": [".", "/tmp"],
                        "deny": ["**/.env", "**/*.pem", "/etc/ssl/certs", "~/.netrc"],
                    },
                    "read": {"deny": ["~/.ssh", "~/.aws", "~/.rsenv/vaults/*/envs"]},
                }
            }
        )
        output = json.loads(gen.generate(pol, config))
        fs = output["sandbox"]["filesystem"]
        assert fs["allowWrite"] == []
        assert fs["denyWrite"] == []
        assert fs["denyRead"] == []

    def test_empty_filesystem_config_still_emits_managed_section(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """Section is always present so stale path lists in targets get cleared."""
        output = json.loads(gen.generate(policy(), config))
        fs = output["sandbox"]["filesystem"]
        assert fs == {"denyRead": [], "denyWrite": [], "allowWrite": []}

    def test_filesystem_coexists_with_network(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """Filesystem and network sections coexist in sandbox."""
        pol = policy(
            {
                "network": {"allow": ["github.com"], "localBinding": True},
                "filesystem": {"read": {"deny": ["~/.ssh"]}},
            }
        )
        output = json.loads(gen.generate(pol, config))
        assert output["sandbox"]["network"]["allowLocalBinding"] is True
        assert output["sandbox"]["filesystem"]["denyRead"] == []

    def test_read_grants_become_allow_read(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """Table row read.allow: absolute and ~ grants reach sandbox.filesystem."""
        pol = policy({"filesystem": {"read": {"allow": ["~/x", "/opt/data"]}}})
        output = json.loads(gen.generate(pol, config))
        fs = output["sandbox"]["filesystem"]
        assert fs["allowRead"] == ["//opt/data", "~/x"]
        assert fs["denyRead"] == []
        assert fs["denyWrite"] == []


class TestSandboxConfig:
    """US2: Top-level sandbox keys in generated output."""

    def test_extension_sandbox_keys_in_output(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """Allowlisted top-level sandbox extension keys appear in output."""
        pol = policy(
            {
                "extensions": {
                    "claude": {
                        "sandbox": {
                            "enableWeakerNetworkIsolation": True,
                            "enableWeakerNestedSandbox": False,
                            "ignoreViolations": {"*": ["/usr/bin"]},
                        }
                    }
                }
            }
        )
        output = json.loads(gen.generate(pol, config))
        sandbox = output["sandbox"]
        assert sandbox["enabled"] is True
        assert sandbox["enableWeakerNetworkIsolation"] is True
        assert sandbox["enableWeakerNestedSandbox"] is False
        assert sandbox["ignoreViolations"] == {"*": ["/usr/bin"]}

    def test_unset_extension_keys_are_absent(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        output = json.loads(gen.generate(policy(), config))
        sandbox = output["sandbox"]
        assert "enableWeakerNetworkIsolation" not in sandbox
        assert "ignoreViolations" not in sandbox

    def test_sandbox_is_enabled_even_if_the_policy_does_not_say_so(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """ADR 0010: Claude treats an absent key as off; the policy has no
        switch for it, so the generator always enables the sandbox."""
        output = json.loads(gen.generate(policy(), config))
        assert output["sandbox"]["enabled"] is True

    def test_commands_may_not_be_retried_outside_the_sandbox(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        output = json.loads(gen.generate(policy(), config))
        assert output["sandbox"]["allowUnsandboxedCommands"] is False

    def test_a_sandbox_that_cannot_start_fails_closed(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """ADR 0010 decision 5: Claude's default is fail-open: commands run
        unsandboxed when the sandbox cannot start."""
        output = json.loads(gen.generate(policy(), config))
        assert output["sandbox"]["failIfUnavailable"] is True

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

        merged = selective_merge(target, json.loads(gen.generate(policy(), config)))

        assert merged["sandbox"]["enabled"] is True
        assert merged["sandbox"]["allowUnsandboxedCommands"] is False
        assert merged["sandbox"]["failIfUnavailable"] is True
        assert merged["sandbox"]["network"]["strictAllowlist"] is True
        assert merged["sandbox"]["network"]["deniedDomains"] == []
        assert merged["sandbox"]["autoAllowBashIfSandboxed"] is True
        assert merged["sandbox"]["excludedCommands"] == ["docker"]

    def test_empty_ignore_violations_preserved(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        """ignoreViolations: {} is preserved in output."""
        pol = policy({"extensions": {"claude": {"sandbox": {"ignoreViolations": {}}}}})
        output = json.loads(gen.generate(pol, config))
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

    def test_sandbox_allowunsandboxed_is_owned_posture(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        """ADR 0010: a hand-set allowUnsandboxedCommands is restored to false."""
        existing = {
            "permissions": {"deny": [], "ask": [], "allow": []},
            "sandbox": {
                "allowUnsandboxedCommands": True,
                "network": {"allowedDomains": []},
            },
        }
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(existing))

        generated = json.loads(gen.generate(policy(), config))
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
    pol = policy(
        {
            "filesystem": {
                "read": {
                    "deny": ["**/.env"],
                },
                "write": {
                    "deny": ["**/.env"],
                },
            },
        }
    )

    deny = json.loads(gen.generate(pol, config))["permissions"]["deny"]

    assert deny.count("Edit(**/.env)") == 1
    assert deny.count("Read(**/.env)") == 1


class TestAllowWriteAsEditAllowRules:
    """ADR 0002: allowWrite → Edit(...) allow rules (route A, anchors at cwd)."""

    def test_absolute_directory_gets_double_slash_bare_and_recursive(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        cache = tmp_path / "cache"
        cache.mkdir()
        pol = policy(
            {
                "filesystem": {
                    "write": {
                        "allow": [str(cache)],
                    },
                },
            }
        )

        allow = json.loads(gen.generate(pol, config))["permissions"]["allow"]

        assert f"Edit(/{cache})" in allow
        assert f"Edit(/{cache}/**)" in allow

    def test_home_directory_keeps_tilde(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        pol = policy(
            {
                "filesystem": {
                    "write": {
                        "allow": ["~/.gradle"],
                    },
                },
            }
        )

        allow = json.loads(gen.generate(pol, config))["permissions"]["allow"]

        assert "Edit(~/.gradle)" in allow
        assert "Edit(~/.gradle/**)" in allow

    def test_relative_entry_stays_relative_so_it_anchors_at_the_launch_cwd(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        pol = policy(
            {
                "filesystem": {
                    "write": {
                        "allow": [".", ".git"],
                    },
                },
            }
        )

        allow = json.loads(gen.generate(pol, config))["permissions"]["allow"]

        assert "Edit(.)" in allow
        assert "Edit(./**)" in allow
        assert "Edit(.git)" in allow
        assert "Edit(.git/**)" in allow

    def test_glob_entry_is_emitted_bare_only(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        pol = policy(
            {
                "filesystem": {
                    "write": {
                        "allow": ["~/.cache/*/x"],
                    },
                },
            }
        )

        allow = json.loads(gen.generate(pol, config))["permissions"]["allow"]

        assert allow == ["Edit(~/.cache/*/x)"]

    def test_overlapping_deny_is_still_emitted_so_deny_wins_at_runtime(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        pol = policy(
            {
                "filesystem": {
                    "write": {
                        "allow": ["."],
                        "deny": ["./xxx/x.md"],
                    },
                },
            }
        )

        output = json.loads(gen.generate(pol, config))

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
        pol = policy({"filesystem": {"write": {"allow": [".", ".git"]}}})
        generated = json.loads(gen.generate(pol, AppConfig()))

        result = selective_merge(target, generated)

        assert result["sandbox"]["filesystem"]["allowWrite"] == []


class TestEditAllowDiff:
    def test_missing_and_stale_edit_allows_are_drift(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        pol = policy({"filesystem": {"write": {"allow": ["."]}}})
        target = tmp_path / "settings.json"
        generated = json.loads(gen.generate(pol, config))
        generated["permissions"]["allow"] = [
            "Edit(./**)",
            "Edit(~/stale)",
            "Bash(ls)",
        ]
        target.write_text(json.dumps(generated))

        result = gen.diff(pol, target, config)

        assert "Edit(.)" in result.missing
        assert "Edit(~/stale)" in result.extra
        assert "Bash(ls)" not in result.extra


class TestOwnedSandboxKeysFollowThePolicy:
    """ADR 0010: the profile alone decides the output, also when it drops a key."""

    def test_a_loosening_the_policy_no_longer_has_is_removed(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        loose = policy(
            {
                "network": {
                    "unixSockets": ["/var/run/docker.sock"],
                    "allUnixSockets": True,
                    "localBinding": True,
                },
                "filesystem": {"read": {"allow": ["~/pub"]}},
                "extensions": {
                    "claude": {
                        "sandbox": {
                            "network": {
                                "allowMachLookup": ["com.apple.x"],
                                "httpProxyPort": 8080,
                                "socksProxyPort": 1080,
                            },
                            "enableWeakerNetworkIsolation": True,
                            "enableWeakerNestedSandbox": True,
                            "ignoreViolations": {"*": ["/usr/bin"]},
                        }
                    }
                },
            }
        )
        strict = policy()
        target = tmp_path / "settings.json"
        target.write_text(gen.generate(loose, config))

        merged = selective_merge(target, json.loads(gen.generate(strict, config)))

        assert merged["sandbox"] == json.loads(gen.generate(strict, config))["sandbox"]

    def test_diff_is_clean_after_writing_a_stricter_profile(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        loose = policy(
            {
                "network": {"allUnixSockets": True},
                "extensions": {
                    "claude": {"sandbox": {"enableWeakerNestedSandbox": True}}
                },
            }
        )
        strict = policy()
        target = tmp_path / "settings.json"
        target.write_text(gen.generate(loose, config))

        merged = selective_merge(target, json.loads(gen.generate(strict, config)))
        target.write_text(json.dumps(merged))

        result = gen.diff(strict, target, config)
        assert result.matched, (result.missing, result.extra)


class TestFixedNetworkPostureDiff:
    """ADR 0010 decision 5, FR-006: fixed posture and denied hosts are owned,
    so changes are drift."""

    def test_a_relaxed_posture_is_drift(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        settings = json.loads(gen.generate(policy(), config))
        settings["sandbox"]["failIfUnavailable"] = False
        settings["sandbox"]["network"]["strictAllowlist"] = False
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(settings))

        result = gen.diff(policy(), target, config)

        assert "sandbox.config:failIfUnavailable" in result.missing
        assert "network.config:strictAllowlist" in result.missing
        assert not result.matched

    def test_missing_and_stale_denied_hosts_are_drift(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        pol = policy(
            {
                "network": {
                    "deny": ["evil.com"],
                },
            }
        )
        settings = json.loads(gen.generate(pol, config))
        settings["sandbox"]["network"]["deniedDomains"] = ["stale.example"]
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(settings))

        result = gen.diff(pol, target, config)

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
        pol = policy(
            {
                "network": {
                    "deny": ["evil.com"],
                },
            }
        )

        warnings = gen.compatibility_warnings(pol, config)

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
        pol = policy(
            {
                "network": {
                    "deny": ["evil.com"],
                },
            }
        )

        assert gen.compatibility_warnings(pol, config) == []

    def test_a_missing_settings_file_is_not_warned(
        self, gen: ClaudeGenerator, tmp_path: Path
    ) -> None:
        config = AppConfig(claude_settings_path=tmp_path / "settings.json")

        assert gen.compatibility_warnings(policy(), config) == []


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
        generated = json.loads(gen.generate(policy(), config))

        with pytest.raises(ValueError, match=rf"settings\.json: {key} must be"):
            selective_merge(target, generated)
        with pytest.raises(ValueError, match=rf"settings\.json: {key} must be"):
            gen.diff(policy(), target, config)


def _codes(findings) -> set[tuple[str, str, str]]:
    return {(f.code, f.fidelity.value, f.rule) for f in findings}


class TestTranslationTable:
    """FR-040/FR-041: the Claude column of the translation table."""

    def test_mode_off_is_strict_with_an_empty_list(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        output = json.loads(gen.generate(policy({"network": {"mode": "off"}}), config))
        assert output["sandbox"]["network"]["allowedDomains"] == []
        assert output["sandbox"]["network"]["strictAllowlist"] is True

    def test_apex_and_subdomains_is_split(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        pol = policy({"network": {"allow": ["**.x.com"]}})
        output = json.loads(gen.generate(pol, config))
        assert output["sandbox"]["network"]["allowedDomains"] == ["*.x.com", "x.com"]
        assert "WebFetch(domain:x.com)" in output["permissions"]["allow"]
        assert ("host-apex-split", "approx", "**.x.com") in _codes(
            gen.findings(pol, config)
        )

    def test_cidr_allow_dropped_safely_and_deny_unsafely(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        pol = policy(
            {"network": {"allow": ["x.com", "10.0.0.0/8"], "deny": ["192.168.0.0/16"]}}
        )
        output = json.loads(gen.generate(pol, config))
        assert output["sandbox"]["network"]["allowedDomains"] == ["x.com"]
        assert output["sandbox"]["network"]["deniedDomains"] == []
        codes = _codes(gen.findings(pol, config))
        assert ("cidr-allow-dropped", "lossy-safe", "10.0.0.0/8") in codes
        assert ("cidr-deny-dropped", "lossy-unsafe", "192.168.0.0/16") in codes

    def test_relative_read_grant_is_dropped(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        pol = policy({"filesystem": {"read": {"allow": ["docs"]}}})
        output = json.loads(gen.generate(pol, config))
        assert "allowRead" not in output["sandbox"]["filesystem"]
        assert ("path-relative-dropped", "lossy-safe", "docs") in _codes(
            gen.findings(pol, config)
        )

    def test_read_default_deny_blocks_reads_outside_working_directories(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        pol = policy({"filesystem": {"read": {"default": "deny", "allow": ["~/dev"]}}})
        output = json.loads(gen.generate(pol, config))
        assert output["permissions"]["blockReadsOutsideWorkingDirectories"] is True
        assert output["sandbox"]["filesystem"]["allowRead"] == ["~/dev"]
        assert ("read-default-workdir", "approx", "filesystem.read.default") in _codes(
            gen.findings(pol, config)
        )

    def test_read_default_deny_names_each_setup_that_lifts_the_block_for_commands(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        # Claude Code 2.1.337 does not apply blockReadsOutsideWorkingDirectories to sandboxed
        # commands when the start directory's path holds `*`, `?` or `[` (verified: a file
        # outside stayed readable), under allowManagedReadPathsOnly, or with the filesystem
        # sandbox disabled. Only the first has a user-side remedy, so it alone carries one.
        pol = policy({"filesystem": {"read": {"default": "deny"}}})
        (finding,) = [
            f for f in gen.findings(pol, config) if f.code == "read-default-workdir"
        ]
        assert (
            "Sandboxed commands escape the block when the start directory's path holds "
            "`*`, `?` or `[`: start Claude in a directory without these characters."
        ) in finding.message
        assert (
            "allowManagedReadPathsOnly in managed settings, or a disabled filesystem "
            "sandbox, also lifts the block for commands."
        ) in finding.message

    def test_local_binding_and_sockets_are_approx(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        pol = policy({"network": {"localBinding": True, "unixSockets": ["~/a.sock"]}})
        codes = {code for code, _, _ in _codes(gen.findings(pol, config))}
        assert {"local-binding-macos-only", "unix-socket-platform"} <= codes

    def test_command_allow_is_not_emitted(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        pol = policy({"commands": {"allow": ["make test"]}})
        output = json.loads(gen.generate(pol, config))
        assert not any("make test" in e for e in output["permissions"]["allow"])
        assert ("command-allow-skipped", "lossy-safe", "make test") in _codes(
            gen.findings(pol, config)
        )

    def test_unconfined_tools_are_reported_and_never_refuse(
        self, gen: ClaudeGenerator, config: AppConfig
    ) -> None:
        assert ("posture-unconfined-tools", "unsupported", "posture") in _codes(
            gen.findings(policy(), config)
        )

    @pytest.mark.parametrize(
        "fragment",
        [{}, {"network": {"allow": ["github.com"]}}],
        ids=["network-off", "network-allowlist"],
    )
    def test_readable_keychain_is_reported_for_every_policy(
        self,
        gen: ClaudeGenerator,
        config: AppConfig,
        fragment: dict,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Claude Code's sandbox always lets commands reach the keychain service
        on macOS, and no setting turns it off."""
        monkeypatch.setattr(sys, "platform", "darwin")

        [finding] = [
            f
            for f in gen.findings(policy(fragment), config)
            if f.code == "posture-keychain-readable"
        ]

        assert (finding.fidelity.value, finding.rule) == ("unsupported", "posture")
        assert "macOS" in finding.message
        assert "keychain" in finding.message

    def test_keychain_is_not_reported_off_macos(
        self, gen: ClaudeGenerator, config: AppConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The finding describes the macOS profile's keychain-service lookup;
        Claude Code on Linux sandboxes with bubblewrap and has no such rule."""
        monkeypatch.setattr(sys, "platform", "linux")

        codes = {f.code for f in gen.findings(policy(), config)}

        assert "posture-keychain-readable" not in codes


class TestFilesystemSandboxCannotStayDisabled:
    """sandbox.filesystem.disabled drops every filesystem rule Claude enforces,
    so a hand-set one must not survive a merge or pass diff unnoticed."""

    @pytest.fixture
    def disabled(self, gen: ClaudeGenerator, tmp_path: Path) -> Path:
        settings = json.loads(gen.generate(policy(), AppConfig()))
        settings["sandbox"].setdefault("filesystem", {})["disabled"] = True
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(settings))
        return target

    def test_merge_removes_it(self, gen: ClaudeGenerator, disabled: Path) -> None:
        generated = json.loads(gen.generate(policy(), AppConfig()))
        merged = selective_merge(disabled, generated)
        assert "disabled" not in merged["sandbox"]["filesystem"]

    def test_diff_reports_it(self, gen: ClaudeGenerator, disabled: Path) -> None:
        result = gen.diff(policy(), disabled, AppConfig())
        assert not result.matched
        assert result.extra == ["filesystem.config:disabled"]


class TestOwnedReadKeys:
    """FR-125: blockReadsOutsideWorkingDirectories and allowRead are owned."""

    def test_removed_when_the_policy_no_longer_needs_them(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        strict = policy(
            {"filesystem": {"read": {"default": "deny", "allow": ["~/dev"]}}}
        )
        target = tmp_path / "settings.json"
        target.write_text(gen.generate(strict, config))

        merged = selective_merge(target, json.loads(gen.generate(policy(), config)))

        assert "blockReadsOutsideWorkingDirectories" not in merged["permissions"]
        assert "allowRead" not in merged["sandbox"]["filesystem"]

    def test_diff_reports_them(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        target = tmp_path / "settings.json"
        target.write_text(gen.generate(policy(), config))
        strict = policy(
            {"filesystem": {"read": {"default": "deny", "allow": ["~/dev"]}}}
        )

        result = gen.diff(strict, target, config)

        assert (
            "permissions.config:blockReadsOutsideWorkingDirectories" in result.missing
        )
        assert "filesystem.config:allowRead" in result.missing


DENY = frozenset({"deny"})
MASKED = {
    "network": {"allow": ["jira.example.com", "pypi.org"]},
    "credentials": {
        "envVars": {
            "OPENAI_API_KEY": {"mode": "deny"},
            "JIRA_TOKEN": {"mode": "mask", "injectHosts": ["jira.example.com"]},
        }
    },
}


def _with_features(features: frozenset[str]) -> AppConfig:
    return AppConfig(credential_features={"claude": features})


class TestCredentials:
    """FR-120–FR-124, FR-103, FR-104."""

    def test_deny_is_the_default_feature(self, gen: ClaudeGenerator) -> None:
        pol = policy({"credentials": {"envVars": {"A": {"mode": "deny"}}}})
        output = json.loads(gen.generate(pol, AppConfig()))
        assert output["sandbox"]["credentials"] == {
            "envVars": [{"name": "A", "mode": "deny"}]
        }

    def test_no_entry_no_key(self, gen: ClaudeGenerator, config: AppConfig) -> None:
        output = json.loads(gen.generate(policy(), config))
        assert "credentials" not in output["sandbox"]

    def test_mask_without_mask_feature_is_denied(self, gen: ClaudeGenerator) -> None:
        config = _with_features(DENY)
        pol = policy(MASKED)
        output = json.loads(gen.generate(pol, config))
        assert output["sandbox"]["credentials"]["envVars"] == [
            {"name": "JIRA_TOKEN", "mode": "deny"},
            {"name": "OPENAI_API_KEY", "mode": "deny"},
        ]
        assert "tlsTerminate" not in output["sandbox"]["network"]
        assert ("credential-mask-as-deny", "lossy-safe", "JIRA_TOKEN") in _codes(
            gen.findings(pol, config)
        )

    def test_without_any_feature_variables_stay_visible(
        self, gen: ClaudeGenerator
    ) -> None:
        config = _with_features(frozenset())
        pol = policy(MASKED)
        output = json.loads(gen.generate(pol, config))
        assert "credentials" not in output["sandbox"]
        codes = _codes(gen.findings(pol, config))
        assert ("credential-visible", "lossy-unsafe", "JIRA_TOKEN") in codes
        assert ("credential-visible", "lossy-unsafe", "OPENAI_API_KEY") in codes

    def test_mask_without_tls_terminate_terminates_every_host(
        self, gen: ClaudeGenerator
    ) -> None:
        config = _with_features(frozenset({"deny", "mask"}))
        pol = policy(MASKED)
        output = json.loads(gen.generate(pol, config))
        assert output["sandbox"]["credentials"]["envVars"][0] == {
            "name": "JIRA_TOKEN",
            "mode": "mask",
            "injectHosts": ["jira.example.com"],
        }
        assert "tlsTerminate" not in output["sandbox"]["network"]
        assert ("credential-terminates-all", "approx", "mask") in _codes(
            gen.findings(pol, config)
        )

    def test_tls_terminate_emits_the_derived_scope(self, gen: ClaudeGenerator) -> None:
        config = _with_features(frozenset({"deny", "mask", "tls-terminate"}))
        pol = policy(MASKED)
        output = json.loads(gen.generate(pol, config))
        assert output["sandbox"]["network"]["tlsTerminate"] == {
            "excludeDomains": ["pypi.org"]
        }
        assert ("credential-tls-scope-dropped", "approx", "tlsTerminate") in _codes(
            gen.findings(pol, config)
        )
        (message,) = [
            f.message
            for f in gen.findings(pol, config)
            if f.code == "credential-tls-scope-dropped"
        ]
        assert "2.1.358 honors" in message

    def test_merge_replaces_entries_and_keeps_other_credential_keys(
        self, gen: ClaudeGenerator, tmp_path: Path
    ) -> None:
        target = tmp_path / "settings.json"
        target.write_text(
            json.dumps(
                {
                    "sandbox": {
                        "credentials": {
                            "envVars": [{"name": "STALE", "mode": "deny"}],
                            "files": ["kept"],
                        },
                        "network": {"tlsTerminate": {"excludeDomains": ["x"]}},
                    }
                }
            )
        )
        pol = policy({"credentials": {"envVars": {"A": {"mode": "deny"}}}})

        merged = selective_merge(target, json.loads(gen.generate(pol, AppConfig())))

        assert merged["sandbox"]["credentials"] == {
            "envVars": [{"name": "A", "mode": "deny"}],
            "files": ["kept"],
        }
        assert "tlsTerminate" not in merged["sandbox"]["network"]

    def test_merge_removes_the_key_when_no_entry_remains(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        target = tmp_path / "settings.json"
        target.write_text(
            json.dumps(
                {
                    "sandbox": {
                        "credentials": {"envVars": [{"name": "A", "mode": "deny"}]}
                    }
                }
            )
        )
        merged = selective_merge(target, json.loads(gen.generate(policy(), config)))
        assert "credentials" not in merged["sandbox"]

    def test_diff_names_missing_and_stale_variables(
        self, gen: ClaudeGenerator, tmp_path: Path
    ) -> None:
        target = tmp_path / "settings.json"
        target.write_text(
            json.dumps(
                {
                    "sandbox": {
                        "credentials": {"envVars": [{"name": "OLD", "mode": "deny"}]}
                    }
                }
            )
        )
        pol = policy({"credentials": {"envVars": {"NEW": {"mode": "deny"}}}})

        result = gen.diff(pol, target, AppConfig())

        assert "credentials:NEW" in result.missing
        assert "credentials:OLD" in result.extra

    def test_diff_treats_absent_and_empty_as_equal(
        self, gen: ClaudeGenerator, config: AppConfig, tmp_path: Path
    ) -> None:
        settings = json.loads(gen.generate(policy(), config))
        settings["sandbox"]["credentials"] = {"envVars": []}
        target = tmp_path / "settings.json"
        target.write_text(json.dumps(settings))

        assert gen.diff(policy(), target, config).matched
