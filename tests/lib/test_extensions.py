"""Extension blocks: vendor-native keys, allowlisted, never a key twsrt owns.

FR-032 (vendors and allowlists), FR-033 (owned or fixed keys fail naming the
owner), FR-036 (hand-managed keys are on no allowlist).
"""

import pytest

from twsrt.lib.extensions import ALLOWLISTS, validate_extension
from twsrt.lib.schema import validate_fragment


class TestAllowlisted:
    @pytest.mark.parametrize(
        ("vendor", "block"),
        [
            ("srt", {"allowPty": True, "ignoreViolations": {"*": ["/usr/bin"]}}),
            ("srt", {"network": {"allowMachLookup": ["com.x"], "httpProxyPort": 3128}}),
            ("srt", {"filesystem": {"allowRead": ["~/public"]}}),
            (
                "srt",
                {
                    "network": {
                        "tlsTerminate": {
                            "caCertPath": "/c.pem",
                            "caKeyPath": "/c.key",
                            "extraCaCertPaths": ["/x.pem"],
                        }
                    }
                },
            ),
            ("claude", {"sandbox": {"network": {"allowMachLookup": ["com.x"]}}}),
            ("claude", {"sandbox": {"enableWeakerNestedSandbox": True}}),
            ("codex", {}),
            ("copilot", {}),
        ],
    )
    def test_allowlisted_keys_pass(self, vendor: str, block: dict) -> None:
        validate_extension(vendor, block)


class TestRejected:
    @pytest.mark.parametrize(
        ("vendor", "block", "owner"),
        [
            ("claude", {"sandbox": {"allowUnsandboxedCommands": True}}, "posture"),
            ("claude", {"sandbox": {"enabled": False}}, "posture"),
            ("claude", {"sandbox": {"failIfUnavailable": False}}, "posture"),
            ("claude", {"sandbox": {"network": {"strictAllowlist": False}}}, "network"),
            ("claude", {"sandbox": {"network": {"allowedDomains": ["x"]}}}, "network"),
            ("claude", {"sandbox": {"network": {"tlsTerminate": {}}}}, "credentials"),
            ("claude", {"sandbox": {"credentials": {}}}, "credentials"),
            ("claude", {"permissions": {"allow": ["Bash(*)"]}}, "commands"),
            ("srt", {"network": {"allowedDomains": ["x"]}}, "network"),
            (
                "srt",
                {"network": {"tlsTerminate": {"excludeDomains": ["x"]}}},
                "credentials",
            ),
            ("srt", {"filesystem": {"denyRead": ["~/x"]}}, "filesystem"),
            ("srt", {"credentials": {}}, "credentials"),
            ("srt", {"enabled": False}, "posture"),
            # srt then drops every filesystem rule, policy-file denies included.
            ("srt", {"filesystem": {"disabled": True}}, "posture"),
            ("copilot", {"sandbox": {"allowBypass": True}}, "posture"),
            ("codex", {"default_permissions": "x"}, "posture"),
        ],
    )
    def test_owned_or_fixed_keys_fail_naming_the_owner(
        self, vendor: str, block: dict, owner: str
    ) -> None:
        with pytest.raises(ValueError, match=f"owned by {owner}"):
            validate_extension(vendor, block)

    @pytest.mark.parametrize(
        ("vendor", "block"),
        [
            ("claude", {"model": "opus"}),
            ("claude", {"sandbox": {"bogus": 1}}),
            ("srt", {"bogus": 1}),
            ("codex", {"model": "x"}),
            ("copilot", {"sandbox": {"bogus": 1}}),
            # Copilot reads the keychain switch only below userPolicy.seatbelt;
            # a top-level sandbox.keychainAccess is no key twsrt writes.
            ("copilot", {"sandbox": {"keychainAccess": True}}),
        ],
    )
    def test_keys_not_on_the_allowlist_fail(self, vendor: str, block: dict) -> None:
        with pytest.raises(ValueError, match="not on the .* allowlist"):
            validate_extension(vendor, block)


def test_hand_managed_claude_keys_are_on_no_allowlist() -> None:
    every_entry = {entry for entries in ALLOWLISTS.values() for entry in entries}
    assert "sandbox.excludedCommands" not in every_entry
    assert "sandbox.autoAllowBashIfSandboxed" not in every_entry


def test_fragment_validation_checks_extension_keys_with_pointer() -> None:
    with pytest.raises(ValueError) as error:
        validate_fragment(
            {"extensions": {"claude": {"sandbox": {"enabled": False}}}}, "f.jsonc"
        )
    assert "f.jsonc" in str(error.value)
    assert "/extensions/claude/sandbox/enabled" in str(error.value)
