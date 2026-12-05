"""4.x -> common schema: the converter behind `twsrt migrate`.

FR-063 (srt keys without a core concept go to the extensions of every vendor
that applied them in 4.x), FR-058 (inexpressible 4.x input fails naming the
fragment).
"""

from pathlib import Path

import pytest

from twsrt.lib.compile import compile_policy
from twsrt.lib.legacy.convert import (
    READ_DEFAULT_FRAGMENT,
    convert_bash_fragment,
    convert_srt_fragment,
)
from twsrt.lib.models import SourceFragment
from twsrt.lib.policy import EnvVarCredential

SOURCE = "srt/base.jsonc"


class TestSrtFragment:
    def test_core_concepts(self) -> None:
        converted = convert_srt_fragment(
            {
                "filesystem": {
                    "denyRead": ["~/secrets"],
                    "denyWrite": ["**/.env"],
                    "allowWrite": ["."],
                },
                "network": {
                    "allowedDomains": ["github.com"],
                    "deniedDomains": ["evil.example"],
                    "allowLocalBinding": True,
                    "allowUnixSockets": ["~/run/a.sock"],
                    "allowAllUnixSockets": False,
                },
            },
            SOURCE,
        )
        assert converted == {
            "filesystem": {
                "read": {"deny": ["~/secrets"]},
                "write": {"deny": ["**/.env"], "allow": ["."]},
            },
            "network": {
                "allow": ["github.com"],
                "deny": ["evil.example"],
                "localBinding": True,
                "unixSockets": ["~/run/a.sock"],
                "allUnixSockets": False,
            },
        }

    def test_keys_srt_and_claude_applied_go_to_both_extensions(self) -> None:
        converted = convert_srt_fragment(
            {
                "network": {"allowMachLookup": ["com.x"], "httpProxyPort": 3128},
                "enableWeakerNetworkIsolation": True,
                "ignoreViolations": {"*": ["/usr/bin"]},
            },
            SOURCE,
        )
        assert converted["extensions"] == {
            "srt": {
                "network": {"allowMachLookup": ["com.x"], "httpProxyPort": 3128},
                "enableWeakerNetworkIsolation": True,
                "ignoreViolations": {"*": ["/usr/bin"]},
            },
            "claude": {
                "sandbox": {
                    "network": {"allowMachLookup": ["com.x"], "httpProxyPort": 3128},
                    "enableWeakerNetworkIsolation": True,
                    "ignoreViolations": {"*": ["/usr/bin"]},
                }
            },
        }

    def test_srt_only_keys_go_to_the_srt_extension(self) -> None:
        converted = convert_srt_fragment(
            {"allowPty": True, "filesystem": {"allowRead": ["~/pub"]}}, SOURCE
        )
        assert converted == {
            "extensions": {
                "srt": {"allowPty": True, "filesystem": {"allowRead": ["~/pub"]}}
            }
        }

    def test_enabled_true_is_posture_and_dropped(self) -> None:
        assert convert_srt_fragment({"enabled": True}, SOURCE) == {}

    def test_credentials_become_keyed(self) -> None:
        converted = convert_srt_fragment(
            {
                "credentials": {
                    "envVars": [
                        {"name": "A", "mode": "deny"},
                        {"name": "J", "mode": "mask", "injectHosts": ["j.example"]},
                    ]
                }
            },
            SOURCE,
        )
        assert converted["credentials"] == {
            "envVars": {
                "A": {"mode": "deny"},
                "J": {"mode": "mask", "injectHosts": ["j.example"]},
            }
        }

    @pytest.mark.parametrize(
        ("document", "message"),
        [
            ({"enabled": False}, "enabled"),
            ({"network": {"tlsTerminate": {}}}, "tlsTerminate"),
            (
                {"credentials": {"files": [{"path": "~/x", "mode": "deny"}]}},
                "credentials.files",
            ),
            (
                {
                    "credentials": {
                        "envVars": [
                            {"name": "A", "mode": "deny"},
                            {"name": "A", "mode": "deny"},
                        ]
                    }
                },
                "'A'",
            ),
            (
                {
                    "credentials": {
                        "envVars": [{"name": "A", "mode": "mask", "extract": "x"}]
                    }
                },
                "extract",
            ),
        ],
    )
    def test_inexpressible_input_fails_naming_the_fragment(
        self, document: dict, message: str
    ) -> None:
        with pytest.raises(ValueError) as error:
            convert_srt_fragment(document, SOURCE)
        assert SOURCE in str(error.value) and message in str(error.value)


def test_bash_fragment_becomes_commands() -> None:
    assert convert_bash_fragment({"deny": ["sudo"], "ask": ["git push"]}) == {
        "commands": {"deny": ["sudo"], "ask": ["git push"]}
    }


def test_converted_fragments_compile_into_the_4x_policy() -> None:
    srt = convert_srt_fragment(
        {
            "filesystem": {"denyRead": ["~/s"], "allowWrite": ["."]},
            "network": {"allowedDomains": ["j.example"]},
            "credentials": {
                "envVars": [{"name": "J", "mode": "mask", "injectHosts": ["j.example"]}]
            },
        },
        SOURCE,
    )
    fragments = [
        (SourceFragment("read-default", Path("read-default")), READ_DEFAULT_FRAGMENT),
        (SourceFragment("srt", Path(SOURCE)), srt),
        (
            SourceFragment("bash", Path("bash.jsonc")),
            convert_bash_fragment({"deny": ["sudo"]}),
        ),
    ]
    policy = compile_policy("default", fragments, existing=lambda _: False).policy
    assert policy.filesystem.read_default == "allow"
    assert policy.network.mode == "allowlist"
    assert policy.commands.deny == ("sudo",)
    assert policy.credentials == (EnvVarCredential("J", "mask", ("j.example",)),)


def test_plaintext_inject_off_is_the_srt_default_and_dropped() -> None:
    """srt 0.0.83 credentials.allowPlaintextInject defaults to false; twsrt
    never emits the cleartext escape hatch, so false converts to nothing."""
    converted = convert_srt_fragment(
        {
            "credentials": {
                "allowPlaintextInject": False,
                "envVars": [{"name": "A", "mode": "deny"}],
            }
        },
        SOURCE,
    )
    assert converted == {"credentials": {"envVars": {"A": {"mode": "deny"}}}}


def test_plaintext_inject_on_is_refused() -> None:
    with pytest.raises(ValueError) as error:
        convert_srt_fragment({"credentials": {"allowPlaintextInject": True}}, SOURCE)
    assert SOURCE in str(error.value) and "allowPlaintextInject" in str(error.value)


@pytest.mark.parametrize(
    "empty",
    [{"files": []}, {"awsPairs": []}, {"sigv4": {}}],
    ids=lambda e: next(iter(e)),
)
def test_empty_srt_credential_kinds_convert_to_nothing(empty: dict) -> None:
    """srt 0.0.83 credential kinds without a common-schema form: empty is no policy."""
    converted = convert_srt_fragment(
        {"credentials": {**empty, "envVars": [{"name": "A", "mode": "deny"}]}}, SOURCE
    )
    assert converted == {"credentials": {"envVars": {"A": {"mode": "deny"}}}}


def test_file_credentials_with_entries_name_the_replacement() -> None:
    document = {"credentials": {"files": [{"path": "~/.netrc", "mode": "deny"}]}}
    with pytest.raises(ValueError) as error:
        convert_srt_fragment(document, SOURCE)
    message = str(error.value)
    assert SOURCE in message and "credentials.files" in message
    assert "filesystem.read.deny" in message
