"""Compile: compose fragments, add compile-time rules, derive the explicit policy.

FR-022 (composition), FR-024 (read default required), FR-030 (read deny implies
write deny), FR-037 (policy files write-denied, passed in by the loader),
FR-072/FR-073 (canonical document), FR-084 (credentials), FR-085 (inject hosts
allowed), FR-091/FR-092 (network mode).
"""

import json
from pathlib import Path

import pytest

from twsrt.lib.compile import compile_policy
from twsrt.lib.models import SourceFragment
from twsrt.lib.policy import EnvVarCredential, HostRule, PathRule
from twsrt.lib.schema import validate_fragment

BASE = {"filesystem": {"read": {"default": "allow"}}}


def _fragments(*documents: dict) -> list[tuple[SourceFragment, dict]]:
    return [
        (SourceFragment(f"f{index}", Path(f"/cfg/f{index}.jsonc")), document)
        for index, document in enumerate(documents)
    ]


def _compile(*documents: dict, extra: tuple[str, ...] = ()):
    return compile_policy("default", _fragments(*documents), extra)


class TestComposition:
    def test_lists_union_sorted_independent_of_fragment_order(self) -> None:
        a = {"network": {"allow": ["pypi.org"]}}
        b = {"network": {"allow": ["github.com", "pypi.org"]}}
        forward = _compile(BASE, a, b).document
        backward = _compile(b, a, BASE).document
        assert forward == backward
        assert forward["network"]["allow"] == ["github.com", "pypi.org"]

    def test_unequal_read_defaults_fail_naming_both_fragments(self) -> None:
        other = {"filesystem": {"read": {"default": "deny"}}}
        with pytest.raises(ValueError) as error:
            _compile(BASE, other)
        assert "f0.jsonc" in str(error.value) and "f1.jsonc" in str(error.value)

    @pytest.mark.parametrize(
        ("first", "second"),
        [
            (
                {"filesystem": {"read": {"deny": ["~/x"]}}},
                {"filesystem": {"read": {"allow": ["~/x"]}}},
            ),
            (
                {"filesystem": {"write": {"deny": ["~/x"]}}},
                {"filesystem": {"write": {"allow": ["~/x"]}}},
            ),
            (
                {"filesystem": {"read": {"deny": ["~/x"]}}},
                {"filesystem": {"write": {"allow": ["~/x"]}}},
            ),
            (
                {"network": {"allow": ["a.example"]}},
                {"network": {"deny": ["a.example"]}},
            ),
            ({"commands": {"deny": ["rm"]}}, {"commands": {"ask": ["rm"]}}),
            ({"commands": {"allow": ["rm"]}}, {"commands": {"deny": ["rm"]}}),
        ],
    )
    def test_one_value_in_opposing_lists_fails_naming_both_fragments(
        self, first: dict, second: dict
    ) -> None:
        with pytest.raises(ValueError) as error:
            _compile(BASE, first, second)
        assert "f1.jsonc" in str(error.value) and "f2.jsonc" in str(error.value)

    def test_extensions_compose_like_everything_else(self) -> None:
        a = {"extensions": {"claude": {"sandbox": {"ignoreViolations": {"*": ["/x"]}}}}}
        b = {"extensions": {"claude": {"sandbox": {"enableWeakerNestedSandbox": True}}}}
        policy = _compile(BASE, a, b).policy
        assert policy.extensions == {
            "claude": {
                "sandbox": {
                    "ignoreViolations": {"*": ["/x"]},
                    "enableWeakerNestedSandbox": True,
                }
            }
        }

    def test_an_invalid_fragment_fails_with_its_path(self) -> None:
        with pytest.raises(ValueError, match="f1.jsonc"):
            _compile(BASE, {"bogus": 1})


class TestReadDefault:
    def test_absent_in_the_composed_policy_fails(self) -> None:
        with pytest.raises(ValueError, match="read.default"):
            _compile({"network": {"allow": ["a.example"]}})

    def test_present_in_any_fragment_is_enough(self) -> None:
        compiled = _compile(BASE, {"network": {"allow": ["a.example"]}})
        assert compiled.policy.filesystem.read_default == "allow"


class TestCompileTimeRules:
    def test_read_deny_is_also_a_write_deny(self) -> None:
        compiled = _compile(
            {"filesystem": {"read": {"default": "allow", "deny": ["~/secrets"]}}}
        )
        assert compiled.document["filesystem"]["write"]["deny"] == ["~/secrets"]
        assert (
            PathRule("~/secrets", "home", "literal")
            in compiled.policy.filesystem.write_deny
        )

    def test_policy_files_are_write_denied(self) -> None:
        compiled = _compile(BASE, extra=("/cfg/config.toml", "/cfg/f0.jsonc"))
        assert compiled.document["filesystem"]["write"]["deny"] == [
            "/cfg/config.toml",
            "/cfg/f0.jsonc",
        ]


class TestNetworkMode:
    def test_derived_off_without_allowed_hosts(self) -> None:
        compiled = _compile(BASE, {"network": {"deny": ["evil.example"]}})
        assert compiled.policy.network.mode == "off"
        assert compiled.document["network"]["mode"] == "off"

    def test_derived_allowlist_with_allowed_hosts(self) -> None:
        compiled = _compile(BASE, {"network": {"allow": ["**.github.com"]}})
        assert compiled.policy.network.mode == "allowlist"
        assert compiled.policy.network.allow == (
            HostRule("**.github.com", "apex_and_subdomains", "github.com"),
        )

    def test_a_child_may_add_the_first_host_to_a_parent_without_hosts(self) -> None:
        parent = {"network": {"deny": ["evil.example"]}}
        child = {"network": {"allow": ["github.com"]}}
        assert _compile(BASE, parent, child).policy.network.mode == "allowlist"

    def test_stated_off_with_an_allowed_host_fails(self) -> None:
        with pytest.raises(ValueError, match="off"):
            _compile(
                BASE,
                {"network": {"mode": "off"}},
                {"network": {"allow": ["a.example"]}},
            )

    def test_stated_allowlist_without_hosts_fails_naming_off(self) -> None:
        with pytest.raises(ValueError, match="off"):
            _compile(BASE, {"network": {"mode": "allowlist"}})


class TestCredentials:
    MASK = {"mode": "mask", "injectHosts": ["jira.example.com"]}
    ALLOW_JIRA = {"network": {"allow": ["jira.example.com"]}}

    def test_equal_declarations_merge_to_one(self) -> None:
        a = {"credentials": {"envVars": {"JIRA": self.MASK}}}
        b = {"credentials": {"envVars": {"JIRA": dict(self.MASK)}}}
        policy = _compile(BASE, self.ALLOW_JIRA, a, b).policy
        assert policy.credentials == (
            EnvVarCredential("JIRA", "mask", ("jira.example.com",)),
        )

    def test_differing_inject_hosts_fail_without_union(self) -> None:
        a = {"credentials": {"envVars": {"JIRA": self.MASK}}}
        b = {
            "credentials": {
                "envVars": {"JIRA": {"mode": "mask", "injectHosts": ["x.example.com"]}}
            }
        }
        allow = {"network": {"allow": ["jira.example.com", "x.example.com"]}}
        with pytest.raises(ValueError) as error:
            _compile(BASE, allow, a, b)
        assert "f2.jsonc" in str(error.value) and "f3.jsonc" in str(error.value)

    def test_differing_modes_fail(self) -> None:
        a = {"credentials": {"envVars": {"KEY": {"mode": "deny"}}}}
        b = {"credentials": {"envVars": {"KEY": self.MASK}}}
        with pytest.raises(ValueError, match="KEY"):
            _compile(BASE, self.ALLOW_JIRA, a, b)

    @pytest.mark.parametrize(
        ("allowed", "inject"),
        [
            ("jira.example.com", "jira.example.com"),
            ("*.example.com", "jira.example.com"),
            ("**.example.com", "example.com"),
            ("**.example.com", "*.example.com"),
            ("*.example.com", "*.example.com"),
            ("jira.example.com:443", "jira.example.com"),
        ],
    )
    def test_inject_host_covered_by_an_allowed_host(
        self, allowed: str, inject: str
    ) -> None:
        cred = {
            "credentials": {"envVars": {"T": {"mode": "mask", "injectHosts": [inject]}}}
        }
        _compile(BASE, {"network": {"allow": [allowed]}}, cred)

    @pytest.mark.parametrize(
        ("allowed", "inject"),
        [
            ("pypi.org", "jira.example.com"),
            ("*.example.com", "example.com"),
            ("jira.example.com", "*.example.com"),
            ("*.jira.example.com", "*.example.com"),
        ],
    )
    def test_inject_host_not_allowed_fails_naming_variable_and_host(
        self, allowed: str, inject: str
    ) -> None:
        cred = {
            "credentials": {"envVars": {"T": {"mode": "mask", "injectHosts": [inject]}}}
        }
        with pytest.raises(ValueError) as error:
            _compile(BASE, {"network": {"allow": [allowed]}}, cred)
        assert "T" in str(error.value) and inject in str(error.value)


class TestCanonicalDocument:
    def test_key_sorted_strict_json_that_validates_as_a_fragment(self) -> None:
        compiled = _compile(
            {
                "network": {"allow": ["b.example", "a.example"]},
                "filesystem": {"read": {"default": "allow", "deny": ["~/s"]}},
            },
            extra=("/cfg/config.toml",),
        )
        text = compiled.serialize()
        assert text == json.dumps(json.loads(text), indent=2, sort_keys=True) + "\n"
        validate_fragment(compiled.document, "compiled")
