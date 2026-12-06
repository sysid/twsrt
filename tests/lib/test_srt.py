"""srt rendering from the policy model: the srt column of the translation table.

FR-040/FR-041 (srt cells), FR-016 (command rules outside srt's scope),
FR-086/FR-110/FR-111 (credential list form), FR-103/FR-104 (inactive
features), FR-106 (experimental mask), FR-112–FR-114 (TLS termination).
"""

import sys
from pathlib import Path
from typing import Any

import pytest

from twsrt.lib.compile import compile_policy
from twsrt.lib.fidelity import Fidelity
from twsrt.lib.models import SourceFragment
from twsrt.lib.policy import Policy
from twsrt.lib.srt import translate

DENY = frozenset({"deny"})
TERMINATE = frozenset({"deny", "mask", "tls-terminate"})


def compiled(fragment: dict[str, Any]) -> Policy:
    """A one-fragment policy that reads everything by default unless it says so."""
    document = {"filesystem": {"read": {"default": "allow"}}}
    for section, value in fragment.items():
        if section == "filesystem":
            for kind, lists in value.items():
                document["filesystem"].setdefault(kind, {}).update(lists)
        else:
            document[section] = value
    fragments = [(SourceFragment("f", Path("f.jsonc")), document)]
    return compile_policy("default", fragments, existing=lambda _: False).policy


# Every srt translation on macOS carries it: the macOS profile always allows
# the keychain service, whatever the policy says.
KEYCHAIN = ("posture-keychain-readable", Fidelity.UNSUPPORTED, "posture")


@pytest.fixture(autouse=True)
def macos_host(monkeypatch: pytest.MonkeyPatch) -> None:
    """The expectations in this module describe a macOS host, where KEYCHAIN is
    part of every translation; CI runs on Linux. TestPosture covers Linux."""
    monkeypatch.setattr(sys, "platform", "darwin")


def codes(translation) -> set[tuple[str, Fidelity, str]]:
    return {(f.code, f.fidelity, f.rule) for f in translation.findings}


class TestFilesystem:
    def test_lists_map_one_to_one_and_read_denies_are_write_denied(self) -> None:
        policy = compiled(
            {
                "filesystem": {
                    "read": {
                        "deny": ["~/secrets", "~/vault/*.key"],
                        "allow": ["~/pub"],
                    },
                    "write": {"allow": [".", "~/dev"], "deny": ["**/.env"]},
                }
            }
        )
        document = translate(policy, DENY).document
        assert document["filesystem"] == {
            "denyRead": ["~/secrets", "~/vault/*.key"],
            "allowRead": ["~/pub"],
            "allowWrite": [".", "~/dev"],
            "denyWrite": ["**/.env", "~/secrets", "~/vault/*.key"],
        }
        # every rule maps exactly; only the git-hooks posture of the write
        # grants (ADR 0013) and the fixed keychain posture are reported
        assert codes(translate(policy, DENY)) == {
            KEYCHAIN,
            ("posture-nested-git-hooks", Fidelity.UNSUPPORTED, "posture"),
        }

    def test_required_lists_are_present_when_empty(self) -> None:
        document = translate(compiled({}), DENY).document
        assert document["filesystem"] == {
            "denyRead": [],
            "denyWrite": [],
            "allowWrite": [],
        }
        assert document["network"] == {"allowedDomains": [], "deniedDomains": []}

    def test_sandbox_is_always_enabled(self) -> None:
        assert translate(compiled({}), DENY).document["enabled"] is True

    def test_read_default_deny_denies_home_and_reopens_cwd_and_grants(self) -> None:
        policy = compiled(
            {"filesystem": {"read": {"default": "deny", "allow": ["~/dev"]}}}
        )
        translation = translate(policy, DENY)
        assert translation.document["filesystem"]["denyRead"] == ["~"]
        assert translation.document["filesystem"]["allowRead"] == [".", "~/dev"]
        assert codes(translation) == {
            KEYCHAIN,
            ("read-default-roots", Fidelity.APPROX, "filesystem.read.default"),
        }

    def test_extension_allow_read_adds_to_core_grants(self) -> None:
        policy = compiled(
            {
                "filesystem": {"read": {"allow": ["~/b"]}},
                "extensions": {"srt": {"filesystem": {"allowRead": ["~/a"]}}},
            }
        )
        assert translate(policy, DENY).document["filesystem"]["allowRead"] == [
            "~/a",
            "~/b",
        ]


class TestNetwork:
    def test_mode_off_is_an_empty_allowlist(self) -> None:
        document = translate(compiled({"network": {"mode": "off"}}), DENY).document
        assert document["network"]["allowedDomains"] == []

    def test_exact_wildcard_ip_and_port_hosts_pass_unchanged(self) -> None:
        policy = compiled(
            {
                "network": {
                    "allow": [
                        "github.com",
                        "*.github.com",
                        "10.0.0.1",
                        "r.example:8443",
                    ],
                    "deny": ["evil.example", "bad.example:22"],
                }
            }
        )
        translation = translate(policy, DENY)
        assert translation.document["network"]["allowedDomains"] == [
            "*.github.com",
            "10.0.0.1",
            "github.com",
            "r.example:8443",
        ]
        assert translation.document["network"]["deniedDomains"] == [
            "bad.example:22",
            "evil.example",
        ]
        assert codes(translation) == {KEYCHAIN}

    def test_apex_and_subdomains_splits_in_two(self) -> None:
        policy = compiled({"network": {"allow": ["**.x.com"], "deny": ["**.y.com"]}})
        translation = translate(policy, DENY)
        assert translation.document["network"]["allowedDomains"] == ["*.x.com", "x.com"]
        assert translation.document["network"]["deniedDomains"] == ["*.y.com", "y.com"]
        assert codes(translation) == {
            KEYCHAIN,
            ("host-apex-split", Fidelity.APPROX, "**.x.com"),
            ("host-apex-split", Fidelity.APPROX, "**.y.com"),
        }

    def test_cidr_allow_is_dropped_safely_and_cidr_deny_unsafely(self) -> None:
        policy = compiled(
            {"network": {"allow": ["x.com", "10.0.0.0/8"], "deny": ["192.168.0.0/16"]}}
        )
        translation = translate(policy, DENY)
        assert translation.document["network"]["allowedDomains"] == ["x.com"]
        assert translation.document["network"]["deniedDomains"] == []
        assert codes(translation) == {
            KEYCHAIN,
            ("cidr-allow-dropped", Fidelity.LOSSY_SAFE, "10.0.0.0/8"),
            ("cidr-deny-dropped", Fidelity.LOSSY_UNSAFE, "192.168.0.0/16"),
        }

    def test_local_binding_and_unix_sockets(self) -> None:
        policy = compiled(
            {
                "network": {
                    "localBinding": True,
                    "unixSockets": ["~/run/b.sock", "~/run/a.sock"],
                    "allUnixSockets": True,
                }
            }
        )
        network = translate(policy, DENY).document["network"]
        assert network["allowLocalBinding"] is True
        assert network["allowUnixSockets"] == ["~/run/a.sock", "~/run/b.sock"]
        assert network["allowAllUnixSockets"] is True

    def test_unset_switches_are_omitted(self) -> None:
        network = translate(compiled({}), DENY).document["network"]
        assert "allowLocalBinding" not in network
        assert "allowUnixSockets" not in network
        assert "allowAllUnixSockets" not in network


class TestPosture:
    """FR-016: srt reports each fixed posture property it cannot provide."""

    @pytest.mark.parametrize(
        "fragment",
        [{}, {"network": {"allow": ["github.com"]}}],
        ids=["network-off", "network-allowlist"],
    )
    def test_readable_keychain_is_reported_for_every_policy(
        self, fragment: dict[str, Any]
    ) -> None:
        """srt's macOS profile always allows the keychain service lookup, and
        no srt setting removes it."""
        [finding] = [
            f
            for f in translate(compiled(fragment), DENY).findings
            if f.code == "posture-keychain-readable"
        ]

        assert (finding.fidelity, finding.rule) == (Fidelity.UNSUPPORTED, "posture")
        assert "macOS" in finding.message
        assert "keychain" in finding.message

    def test_keychain_is_not_reported_off_macos(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The finding describes the macOS profile's keychain-service lookup;
        srt on Linux sandboxes with bubblewrap and has no such rule."""
        monkeypatch.setattr(sys, "platform", "linux")

        translation = translate(compiled({}), DENY)

        assert "posture-keychain-readable" not in {f.code for f in translation.findings}


class TestCommands:
    def test_deny_and_ask_are_outside_srt_scope_and_never_refuse(self) -> None:
        policy = compiled({"commands": {"deny": ["sudo"], "ask": ["git push"]}})
        translation = translate(policy, DENY)
        assert codes(translation) == {
            KEYCHAIN,
            ("command-rules-unsupported", Fidelity.UNSUPPORTED, "commands.deny"),
            ("command-rules-unsupported", Fidelity.UNSUPPORTED, "commands.ask"),
        }

    def test_allow_needs_no_layer(self) -> None:
        translation = translate(compiled({"commands": {"allow": ["ls"]}}), DENY)
        assert codes(translation) == {KEYCHAIN}


class TestExtensions:
    def test_extension_keys_land_at_their_paths(self) -> None:
        policy = compiled(
            {
                "extensions": {
                    "srt": {
                        "allowPty": True,
                        "ignoreViolations": {"*": ["/usr/bin"]},
                        "network": {
                            "allowMachLookup": ["com.x"],
                            "httpProxyPort": 3128,
                        },
                    },
                    "claude": {"sandbox": {"enableWeakerNestedSandbox": True}},
                }
            }
        )
        document = translate(policy, DENY).document
        assert document["allowPty"] is True
        assert document["ignoreViolations"] == {"*": ["/usr/bin"]}
        assert document["network"]["allowMachLookup"] == ["com.x"]
        assert document["network"]["httpProxyPort"] == 3128
        assert "enableWeakerNestedSandbox" not in document


MASKED = {
    "network": {"allow": ["jira.example.com", "pypi.org", "*.example.com"]},
    "credentials": {
        "envVars": {
            "OPENAI_API_KEY": {"mode": "deny"},
            "JIRA_TOKEN": {"mode": "mask", "injectHosts": ["jira.example.com"]},
        }
    },
}


class TestCredentials:
    def test_deny_entries_in_list_form_sorted_by_name(self) -> None:
        policy = compiled(
            {"credentials": {"envVars": {"B": {"mode": "deny"}, "A": {"mode": "deny"}}}}
        )
        translation = translate(policy, DENY)
        assert translation.document["credentials"] == {
            "envVars": [{"name": "A", "mode": "deny"}, {"name": "B", "mode": "deny"}]
        }
        assert codes(translation) == {KEYCHAIN}

    def test_no_credentials_no_key(self) -> None:
        assert "credentials" not in translate(compiled({}), DENY).document

    def test_deny_without_deny_feature_stays_visible(self) -> None:
        policy = compiled({"credentials": {"envVars": {"A": {"mode": "deny"}}}})
        translation = translate(policy, frozenset())
        assert "credentials" not in translation.document
        assert codes(translation) == {
            KEYCHAIN,
            ("credential-visible", Fidelity.LOSSY_UNSAFE, "A"),
        }

    def test_mask_without_mask_feature_becomes_deny(self) -> None:
        translation = translate(compiled(MASKED), DENY)
        assert translation.document["credentials"]["envVars"] == [
            {"name": "JIRA_TOKEN", "mode": "deny"},
            {"name": "OPENAI_API_KEY", "mode": "deny"},
        ]
        assert codes(translation) == {
            KEYCHAIN,
            ("credential-mask-as-deny", Fidelity.LOSSY_SAFE, "JIRA_TOKEN"),
        }
        assert "tlsTerminate" not in translation.document["network"]

    def test_mask_without_any_feature_stays_visible(self) -> None:
        translation = translate(compiled(MASKED), frozenset())
        assert "credentials" not in translation.document
        assert codes(translation) == {
            KEYCHAIN,
            ("credential-visible", Fidelity.LOSSY_UNSAFE, "JIRA_TOKEN"),
            ("credential-visible", Fidelity.LOSSY_UNSAFE, "OPENAI_API_KEY"),
        }

    def test_tls_terminate_excludes_hosts_overlapping_no_inject_host(self) -> None:
        translation = translate(compiled(MASKED), TERMINATE)
        assert translation.document["network"]["tlsTerminate"] == {
            "excludeDomains": ["pypi.org"]
        }
        found = {f.code: f for f in translation.findings}
        assert set(found) == {
            "posture-keychain-readable",
            "credential-injection-unproven",
            "credential-overlapping-wildcard",
            "credential-direct-dial",
        }
        wildcard = found["credential-overlapping-wildcard"]
        assert wildcard.rule == "*.example.com"
        assert "jira.example.com" in wildcard.message
        # FR-115: every allowed host not excluded is terminated, the overlapping
        # wildcard included.
        direct = found["credential-direct-dial"].message
        assert "*.example.com, jira.example.com" in direct
        assert "pypi.org" not in direct

    def test_inject_wildcard_overlaps_allowed_subdomain(self) -> None:
        policy = compiled(
            {
                "network": {"allow": ["*.atc.example", "a.atc.example", "pypi.org"]},
                "credentials": {
                    "envVars": {"T": {"mode": "mask", "injectHosts": ["*.atc.example"]}}
                },
            }
        )
        translation = translate(policy, TERMINATE)
        assert translation.document["network"]["tlsTerminate"] == {
            "excludeDomains": ["pypi.org"]
        }
        assert "credential-overlapping-wildcard" not in {
            f.code for f in translation.findings
        }

    def test_exclude_domains_carry_no_port_and_split_apex(self) -> None:
        policy = compiled(
            {
                "network": {"allow": ["j.example", "r.example:8443", "**.pypi.org"]},
                "credentials": {
                    "envVars": {"T": {"mode": "mask", "injectHosts": ["j.example"]}}
                },
            }
        )
        translation = translate(policy, TERMINATE)
        assert translation.document["network"]["tlsTerminate"] == {
            "excludeDomains": ["*.pypi.org", "pypi.org", "r.example"]
        }

    def test_tls_terminate_without_masked_variables_emits_nothing(self) -> None:
        policy = compiled({"credentials": {"envVars": {"A": {"mode": "deny"}}}})
        translation = translate(policy, TERMINATE)
        assert "tlsTerminate" not in translation.document["network"]
        assert codes(translation) == {KEYCHAIN}


@pytest.mark.parametrize("features", [DENY, TERMINATE, frozenset()])
def test_masked_value_never_reaches_srt_unremoved_silently(features) -> None:
    """FR-105 for srt: a masked variable is masked, denied, or refused."""
    translation = translate(compiled(MASKED), features)
    entries = {
        e["name"]: e["mode"]
        for e in translation.document.get("credentials", {}).get("envVars", [])
    }
    visible = {
        f.rule
        for f in translation.findings
        if f.code == "credential-visible" and f.fidelity is Fidelity.LOSSY_UNSAFE
    }
    assert "JIRA_TOKEN" in entries or "JIRA_TOKEN" in visible


CA = {
    "caCertPath": "/etc/ca.pem",
    "caKeyPath": "/etc/ca.key",
    "extraCaCertPaths": ["/etc/corp.pem"],
}


class TestTerminationCaKeys:
    """FR-038: CA settings for termination come from extensions.srt."""

    def test_merged_into_the_rendered_termination(self) -> None:
        policy = compiled(
            {**MASKED, "extensions": {"srt": {"network": {"tlsTerminate": CA}}}}
        )
        translation = translate(policy, TERMINATE)
        assert translation.document["network"]["tlsTerminate"] == {
            **CA,
            "excludeDomains": ["pypi.org"],
        }
        assert "extension-skipped" not in {f.code for f in translation.findings}

    def test_not_emitted_without_termination(self) -> None:
        policy = compiled(
            {
                "network": {"allow": ["pypi.org"]},
                "extensions": {"srt": {"network": {"tlsTerminate": CA}}},
            }
        )
        translation = translate(policy, TERMINATE)
        assert "tlsTerminate" not in translation.document["network"]
        skipped = {
            (f.rule, f.fidelity)
            for f in translation.findings
            if f.code == "extension-skipped"
        }
        assert skipped == {
            (f"network.tlsTerminate.{key}", Fidelity.LOSSY_SAFE) for key in CA
        }
