"""Fragment validation: one schema for fragments and the compiled policy.

FR-023 (unknown keys), FR-024 (read default values), FR-080–FR-083
(credentials), FR-090 (network mode values), FR-032 (extension vendors).
"""

import pytest

from twsrt.lib.schema import validate_fragment

SOURCE = "policy/base.jsonc"


def test_a_complete_fragment_is_valid() -> None:
    validate_fragment(
        {
            "filesystem": {
                "read": {"default": "allow", "deny": ["~/secrets"], "allow": []},
                "write": {"allow": ["."], "deny": ["**/.env"]},
            },
            "network": {
                "mode": "allowlist",
                "allow": ["**.github.com"],
                "deny": ["evil.example"],
                "localBinding": False,
                "unixSockets": ["~/run/agent.sock"],
                "allUnixSockets": False,
            },
            "commands": {"deny": ["sudo"], "ask": ["git push"], "allow": ["ls"]},
            "credentials": {
                "envVars": {
                    "OPENAI_API_KEY": {"mode": "deny"},
                    "JIRA_TOKEN": {"mode": "mask", "injectHosts": ["jira.example"]},
                }
            },
            "extensions": {"srt": {}, "claude": {}, "codex": {}, "copilot": {}},
        },
        SOURCE,
    )


def test_an_empty_fragment_is_valid() -> None:
    validate_fragment({}, SOURCE)


@pytest.mark.parametrize(
    ("document", "pointer"),
    [
        ({"bogus": 1}, "/bogus"),
        ({"filesystem": {"execute": {}}}, "/filesystem/execute"),
        ({"filesystem": {"read": {"denyRead": []}}}, "/filesystem/read/denyRead"),
        ({"network": {"allowedDomains": []}}, "/network/allowedDomains"),
        ({"commands": {"prompt": []}}, "/commands/prompt"),
        ({"credentials": {"files": {}}}, "/credentials/files"),
        (
            {"credentials": {"envVars": {"A": {"mode": "deny", "extract": "x"}}}},
            "/credentials/envVars/A/extract",
        ),
    ],
)
def test_unknown_keys_fail_with_path_and_pointer(document: dict, pointer: str) -> None:
    with pytest.raises(ValueError) as error:
        validate_fragment(document, SOURCE)
    assert SOURCE in str(error.value)
    assert pointer in str(error.value)


@pytest.mark.parametrize(
    "document",
    [
        {"filesystem": {"read": {"default": "maybe"}}},
        {"network": {"mode": "open"}},
        {"network": {"mode": "ask"}},
        {"network": {"localBinding": "yes"}},
        {"network": {"allow": "github.com"}},
        {"network": {"allow": ["https://github.com"]}},
        {"filesystem": {"write": {"allow": ["$HOME/x"]}}},
        {"commands": {"deny": [1]}},
        {"commands": {"deny": [""]}},
        {"commands": {"ask": ["   "]}},
        {"credentials": {"envVars": {"1BAD": {"mode": "deny"}}}},
        {"credentials": {"envVars": {"A": {"mode": "inject"}}}},
        {"credentials": {"envVars": {"A": {"mode": "mask"}}}},
        {"credentials": {"envVars": {"A": {"mode": "mask", "injectHosts": []}}}},
        {"credentials": {"envVars": {"A": {"mode": "mask", "injectHosts": ["*"]}}}},
        {"credentials": {"envVars": {"A": {"mode": "deny", "injectHosts": ["x.y"]}}}},
        {"credentials": {"envVars": ["A"]}},
        {"extensions": {"gemini": {}}},
        {"extensions": {"claude": []}},
    ],
)
def test_invalid_values_fail_naming_the_fragment(document: dict) -> None:
    with pytest.raises(ValueError, match=SOURCE):
        validate_fragment(document, SOURCE)
